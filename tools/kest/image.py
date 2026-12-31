"""Bootable UEFI GPT USB disk image builder & OVMF UEFI boot verifier (`./kest image`).

Builds a reproducible, non-root UEFI GPT disk image containing:
  - Protective MBR (0xEE / 0x55AA) + primary & backup CRC-32 GPT headers
  - Partition 1: KEST_ESP   (Pure-Python FAT32 ESP: /EFI/BOOT/BOOTX64.EFI UKI or EFI-stub + initrd)
  - Partition 2: KEST_SYS_A (Read-only EROFS /system Slot A)
  - Partition 3: KEST_SYS_B (Reserved EROFS /system Slot B for atomic A/B updates)
  - Partition 4: KEST_DATA  (Persistent ext4 /data partition)

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import socket
import struct
import subprocess
import tempfile
import time
import tomllib
from typing import Any
import zlib

import common
import core as kest_core
import look
import tier2
import tier2_phase1

SECTOR_SIZE = 512
ALIGN_SECTORS = 2048  # 1 MiB
GPT_ENTRY_COUNT = 128
GPT_ENTRY_SIZE = 128
GPT_HEADER_SIZE = 92
GPT_ARRAY_SECTORS = 32
GPT_SIGNATURE = b"EFI PART"
GPT_REVISION_1_0 = 0x0001_0000

# Mixed-endian UEFI GUIDs
GUID_EFI_SYSTEM = bytes(
    [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B]
)
GUID_LINUX_FS = bytes(
    [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4]
)
DEFAULT_DISK_GUID = bytes(
    [0x4B, 0x45, 0x53, 0x54, 0x54, 0x20, 0x4F, 0x53, 0x80, 0x04, 0x54, 0x20, 0x00, 0x00, 0x54, 0x20]
)

DEFAULT_ESP_MB = 64
DEFAULT_SLOT_MB = 96
DEFAULT_DATA_MB = 64

_OVMF_PAIRS: tuple[tuple[str, str], ...] = (
    ("/usr/share/edk2/x64/OVMF_CODE.4m.fd", "/usr/share/edk2/x64/OVMF_VARS.4m.fd"),
    ("/usr/share/OVMF/OVMF_CODE_4M.fd", "/usr/share/OVMF/OVMF_VARS_4M.fd"),
    ("/usr/share/OVMF/OVMF_CODE.fd", "/usr/share/OVMF/OVMF_VARS.fd"),
    ("/usr/share/edk2/ovmf/OVMF_CODE.fd", "/usr/share/edk2/ovmf/OVMF_VARS.fd"),
)

_EFI_STUB_CANDIDATES: tuple[str, ...] = (
    "/usr/lib/systemd/boot/efi/linuxx64.efi.stub",
    "/usr/lib/gummiboot/linuxx64.efi.stub",
)


@dataclass(frozen=True)
class GptPartition:
    name: str
    type_guid: bytes
    part_guid: bytes
    start_lba: int
    end_lba: int

    @property
    def sectors(self) -> int:
        return self.end_lba - self.start_lba + 1

    @property
    def size_bytes(self) -> int:
        return self.sectors * SECTOR_SIZE


@dataclass(frozen=True)
class UefiImagePlan:
    profile: str
    total_sectors: int
    first_usable_lba: int
    last_usable_lba: int
    partitions: tuple[GptPartition, ...]

    @property
    def total_bytes(self) -> int:
        return self.total_sectors * SECTOR_SIZE


def _crc32(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFF_FFFF


def _derive_guid(base: bytes, idx: int) -> bytes:
    b = bytearray(base)
    b[0] = (b[0] + idx + 1) & 0xFF
    b[15] ^= ((idx * 0x3D) + 0x11) & 0xFF
    return bytes(b)


def build_uefi_cmdline(profile: str) -> str:
    """Return the UEFI kernel command line for `profile` (`kvm` harness vs `latitude5420` Core USB)."""
    if profile == "latitude5420":
        return (
            "console=ttyS0,115200 console=tty0 rdinit=/init KEST_CORE=1 KEST_TERM=linux "
            "KEST_SYSTEM_DEV_A=PARTLABEL:KEST_SYS_A KEST_SYSTEM_DEV_B=PARTLABEL:KEST_SYS_B "
            "KEST_DATA_DEV=PARTLABEL:KEST_DATA KEST_DEV_WAIT_MS=10000 "
            "mem_sleep_default=s2idle quiet loglevel=4 no_timer_check random.trust_cpu=on"
        )
    return (
        "console=ttyS0,115200 rdinit=/init KEST_ATTACH_SCX=1 quiet loglevel=3 "
        "no_timer_check random.trust_cpu=on 8250.nr_uarts=1"
    )


def find_ovmf_firmware() -> tuple[Path, Path] | None:
    """Locate host OVMF UEFI `(code_fd, vars_fd)` firmware pair if installed."""
    for code_s, vars_s in _OVMF_PAIRS:
        code_p, vars_p = Path(code_s), Path(vars_s)
        if code_p.is_file() and vars_p.is_file():
            return code_p, vars_p
    return None


def find_efi_stub() -> Path | None:
    """Locate an `x86_64` PE/COFF UEFI Linux stub for UKI bundling if installed."""
    for cand in _EFI_STUB_CANDIDATES:
        p = Path(cand)
        if p.is_file():
            return p
    return None


def build_uki_efi(
    *,
    vmlinuz: Path,
    initrd: Path,
    cmdline: str,
    out_efi: Path,
) -> bool:
    """Bundle `vmlinuz` + `initrd` + `cmdline` into a single UEFI UKI PE/COFF executable."""
    stub = find_efi_stub()
    objcopy = shutil.which("objcopy")
    objdump = shutil.which("objdump")
    if not (stub and objcopy and objdump):
        return False

    dump = common.run([objdump, "-h", str(stub)])
    if dump.returncode != 0:
        return False

    # Find highest section end (VMA + Size) to place appended sections without overlap.
    max_vma = 0
    for line in dump.stdout.splitlines():
        m = re.match(r"^\s*\d+\s+\S+\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s+", line)
        if m:
            sec_size = int(m.group(1), 16)
            sec_vma = int(m.group(2), 16)
            max_vma = max(max_vma, sec_vma + sec_size)
    if max_vma == 0:
        return False

    def _align_4k(addr: int) -> int:
        return (addr + 0xFFF) & ~0xFFF

    cmdline_bytes = cmdline.encode("utf-8") + b"\x00"
    cmdline_file = out_efi.parent / ".kest-cmdline.txt"
    cmdline_file.write_bytes(cmdline_bytes)

    cmdline_vma = _align_4k(max_vma + 0x1000)
    linux_vma = _align_4k(cmdline_vma + len(cmdline_bytes) + 0x1000)
    initrd_vma = _align_4k(linux_vma + vmlinuz.stat().st_size + 0x1000)

    proc = common.run(
        [
            objcopy,
            "--add-section",
            f".cmdline={cmdline_file}",
            "--change-section-vma",
            f".cmdline=0x{cmdline_vma:x}",
            "--add-section",
            f".linux={vmlinuz}",
            "--change-section-vma",
            f".linux=0x{linux_vma:x}",
            "--add-section",
            f".initrd={initrd}",
            "--change-section-vma",
            f".initrd=0x{initrd_vma:x}",
            str(stub),
            str(out_efi),
        ]
    )
    cmdline_file.unlink(missing_ok=True)
    return proc.returncode == 0 and out_efi.is_file()


def _format_83_name(name: str) -> bytes:
    """Encode an ASCII 8.3 FAT filename (e.g., `BOOTX64.EFI` -> `b'BOOTX64 EFI'`)."""
    upper = name.upper()
    if "." in upper:
        stem, ext = upper.split(".", 1)
    else:
        stem, ext = upper, ""
    if not stem or len(stem) > 8 or len(ext) > 3:
        raise ValueError(f"filename not valid 8.3 FAT name: {name!r}")
    return stem.ljust(8).encode("ascii") + ext.ljust(3).encode("ascii")


def _fat32_dir_entry(name_83: bytes, attr: int, first_cluster: int, size: int) -> bytes:
    cl_hi = (first_cluster >> 16) & 0xFFFF
    cl_lo = first_cluster & 0xFFFF
    return struct.pack(
        "<11sBBBHHHHHHHL",
        name_83,
        attr,
        0,
        0,
        0,
        0x5921,
        0x5921,
        cl_hi,
        0,
        0x5921,
        cl_lo,
        size,
    )


def build_fat32_esp(
    esp_img: Path,
    size_bytes: int,
    *,
    boot_efi_bytes: bytes,
    startup_nsh_bytes: bytes,
    initrd_bytes: bytes | None = None,
) -> None:
    """Pure-Python UEFI-compliant FAT32 EFI System Partition formatter & writer.

    Zero external tools (`dosfstools` / `mtools` not required). Writes:
      - `/STARTUP.NSH`
      - `/EFI/BOOT/BOOTX64.EFI`
      - `/EFI/BOOT/STARTUP.NSH`
      - `/EFI/BOOT/INITRD.IMG` (when `initrd_bytes` is provided)
    """
    if size_bytes % SECTOR_SIZE != 0:
        raise ValueError("FAT32 size must be a multiple of 512 bytes")
    total_sectors = size_bytes // SECTOR_SIZE
    reserved_sectors = 32
    num_fats = 2
    spc = 1  # 512-byte clusters -> 64 MiB yields ~129k clusters (> 65,525 FAT32 minimum)

    # Compute sectors per FAT accurately.
    fat_sectors = (total_sectors * 4 + SECTOR_SIZE - 1) // SECTOR_SIZE
    data_start = reserved_sectors + num_fats * fat_sectors
    total_clusters = (total_sectors - data_start) // spc
    if total_clusters < 16:
        raise ValueError("FAT32 image too small")

    fat: list[int] = [0] * (total_clusters + 2)
    fat[0] = 0x0FFF_FFF8
    fat[1] = 0x0FFF_FFFF
    next_cluster = 2

    cluster_data: dict[int, bytes] = {}

    def _alloc_chain(payload: bytes) -> int:
        nonlocal next_cluster
        if not payload:
            return 0
        n_cl = (len(payload) + SECTOR_SIZE - 1) // SECTOR_SIZE
        if next_cluster + n_cl > len(fat):
            raise ValueError("ESP FAT32 out of space for boot payload")
        start = next_cluster
        for i in range(n_cl):
            cl = start + i
            fat[cl] = (cl + 1) if (i + 1 < n_cl) else 0x0FFF_FFFF
            chunk = payload[i * SECTOR_SIZE : (i + 1) * SECTOR_SIZE]
            cluster_data[cl] = chunk.ljust(SECTOR_SIZE, b"\x00")
        next_cluster += n_cl
        return start

    # Reserve clusters 2 (root), 3 (/EFI), 4 (/EFI/BOOT)
    root_cl = next_cluster
    efi_cl = next_cluster + 1
    boot_cl = next_cluster + 2
    fat[root_cl] = 0x0FFF_FFFF
    fat[efi_cl] = 0x0FFF_FFFF
    fat[boot_cl] = 0x0FFF_FFFF
    next_cluster += 3

    startup_cl = _alloc_chain(startup_nsh_bytes)
    boot_efi_cl = _alloc_chain(boot_efi_bytes)
    initrd_cl = _alloc_chain(initrd_bytes) if initrd_bytes else 0

    # Root directory (cluster 2)
    root_dir = bytearray()
    root_dir += _fat32_dir_entry(b"KEST_ESP   ", 0x08, 0, 0)
    root_dir += _fat32_dir_entry(_format_83_name("EFI"), 0x10, efi_cl, 0)
    root_dir += _fat32_dir_entry(_format_83_name("STARTUP.NSH"), 0x20, startup_cl, len(startup_nsh_bytes))
    cluster_data[root_cl] = bytes(root_dir).ljust(SECTOR_SIZE, b"\x00")

    # /EFI directory (cluster 3)
    efi_dir = bytearray()
    efi_dir += _fat32_dir_entry(b".          ", 0x10, efi_cl, 0)
    efi_dir += _fat32_dir_entry(b"..         ", 0x10, 0, 0)
    efi_dir += _fat32_dir_entry(_format_83_name("BOOT"), 0x10, boot_cl, 0)
    cluster_data[efi_cl] = bytes(efi_dir).ljust(SECTOR_SIZE, b"\x00")

    # /EFI/BOOT directory (cluster 4)
    boot_dir = bytearray()
    boot_dir += _fat32_dir_entry(b".          ", 0x10, boot_cl, 0)
    boot_dir += _fat32_dir_entry(b"..         ", 0x10, efi_cl, 0)
    boot_dir += _fat32_dir_entry(_format_83_name("BOOTX64.EFI"), 0x20, boot_efi_cl, len(boot_efi_bytes))
    boot_dir += _fat32_dir_entry(_format_83_name("STARTUP.NSH"), 0x20, startup_cl, len(startup_nsh_bytes))
    if initrd_bytes:
        boot_dir += _fat32_dir_entry(_format_83_name("INITRD.IMG"), 0x20, initrd_cl, len(initrd_bytes))
    cluster_data[boot_cl] = bytes(boot_dir).ljust(SECTOR_SIZE, b"\x00")

    # Boot sector (BPB + FAT32 EBPB)
    bpb = bytearray(SECTOR_SIZE)
    bpb[0:3] = b"\xEB\x58\x90"
    bpb[3:11] = b"KESTFAT3"
    struct.pack_into("<HBHBHHBHHHII", bpb, 11, SECTOR_SIZE, spc, reserved_sectors, num_fats, 0, 0, 0xF8, 0, 63, 255, 0, total_sectors)
    struct.pack_into("<IHHIHH", bpb, 36, fat_sectors, 0, 0, root_cl, 1, 6)
    struct.pack_into("<BBBI11s8s", bpb, 64, 0x80, 0, 0x29, 0x4B455354, b"KEST_ESP   ", b"FAT32   ")
    bpb[510] = 0x55
    bpb[511] = 0xAA

    # FSInfo sector (sector 1)
    fsinfo = bytearray(SECTOR_SIZE)
    struct.pack_into("<I", fsinfo, 0, 0x4161_5252)
    struct.pack_into("<III", fsinfo, 484, 0x6141_7272, total_clusters - (next_cluster - 2), next_cluster)
    struct.pack_into("<I", fsinfo, 508, 0xAA55_0000)

    # Serialize FAT table
    fat_bytes = bytearray(fat_sectors * SECTOR_SIZE)
    for idx, val in enumerate(fat):
        if idx * 4 + 4 <= len(fat_bytes):
            struct.pack_into("<I", fat_bytes, idx * 4, val)

    with esp_img.open("wb") as f:
        f.truncate(size_bytes)
        f.seek(0)
        f.write(bpb)
        f.write(fsinfo)
        f.seek(6 * SECTOR_SIZE)
        f.write(bpb)
        f.write(fsinfo)
        f.seek(reserved_sectors * SECTOR_SIZE)
        f.write(fat_bytes)
        f.write(fat_bytes)
        for cl, data in cluster_data.items():
            sec = data_start + (cl - 2) * spc
            f.seek(sec * SECTOR_SIZE)
            f.write(data)


def plan_uefi_usb_image(
    *,
    profile: str = "latitude5420",
    esp_mb: int = DEFAULT_ESP_MB,
    slot_mb: int = DEFAULT_SLOT_MB,
    data_mb: int = DEFAULT_DATA_MB,
) -> UefiImagePlan:
    """Plan a 1 MiB-aligned GPT layout for a bootable Kest UEFI USB image."""
    if profile not in ("kvm", "latitude5420"):
        raise ValueError(f"unsupported profile: {profile!r}")
    if esp_mb < 16 or slot_mb < 8 or data_mb < 8:
        raise ValueError("partition sizes must be >= 16 MiB (ESP) and >= 8 MiB (slots/data)")

    esp_s = (esp_mb * 1024 * 1024) // SECTOR_SIZE
    slot_s = (slot_mb * 1024 * 1024) // SECTOR_SIZE
    data_s = (data_mb * 1024 * 1024) // SECTOR_SIZE

    p1_start = ALIGN_SECTORS
    p1_end = p1_start + esp_s - 1
    p2_start = p1_end + 1
    p2_end = p2_start + slot_s - 1
    p3_start = p2_end + 1
    p3_end = p3_start + slot_s - 1
    p4_start = p3_end + 1
    p4_end = p4_start + data_s - 1

    total_sectors = p4_end + 1 + ALIGN_SECTORS
    first_usable_lba = 2 + GPT_ARRAY_SECTORS
    last_usable_lba = total_sectors - 1 - GPT_ARRAY_SECTORS - 1

    parts = (
        GptPartition("KEST_ESP", GUID_EFI_SYSTEM, _derive_guid(DEFAULT_DISK_GUID, 0), p1_start, p1_end),
        GptPartition("KEST_SYS_A", GUID_LINUX_FS, _derive_guid(DEFAULT_DISK_GUID, 1), p2_start, p2_end),
        GptPartition("KEST_SYS_B", GUID_LINUX_FS, _derive_guid(DEFAULT_DISK_GUID, 2), p3_start, p3_end),
        GptPartition("KEST_DATA", GUID_LINUX_FS, _derive_guid(DEFAULT_DISK_GUID, 3), p4_start, p4_end),
    )
    return UefiImagePlan(
        profile=profile,
        total_sectors=total_sectors,
        first_usable_lba=first_usable_lba,
        last_usable_lba=last_usable_lba,
        partitions=parts,
    )


def build_protective_mbr(total_sectors: int) -> bytes:
    mbr = bytearray(SECTOR_SIZE)
    size_lba = min(max(total_sectors - 1, 1), 0xFFFF_FFFF)
    mbr[446:462] = struct.pack("<B3sB3sII", 0x00, b"\x00\x02\x00", 0xEE, b"\xFF\xFF\xFF", 1, size_lba)
    mbr[510] = 0x55
    mbr[511] = 0xAA
    return bytes(mbr)


def encode_gpt_entries(partitions: tuple[GptPartition, ...]) -> bytes:
    buf = bytearray(GPT_ENTRY_COUNT * GPT_ENTRY_SIZE)
    for i, part in enumerate(partitions):
        off = i * GPT_ENTRY_SIZE
        buf[off : off + 16] = part.type_guid
        buf[off + 16 : off + 32] = part.part_guid
        struct.pack_into("<QQQ", buf, off + 32, part.start_lba, part.end_lba, 0)
        name_u16 = part.name.encode("utf-16le")[:72]
        buf[off + 56 : off + 56 + len(name_u16)] = name_u16
    return bytes(buf)


def build_gpt_header(
    plan: UefiImagePlan,
    *,
    my_lba: int,
    alternate_lba: int,
    entries_lba: int,
    entries_crc: int,
) -> bytes:
    hdr = bytearray(SECTOR_SIZE)
    struct.pack_into(
        "<8sIIIIQQQQ16sQIII",
        hdr,
        0,
        GPT_SIGNATURE,
        GPT_REVISION_1_0,
        GPT_HEADER_SIZE,
        0,
        0,
        my_lba,
        alternate_lba,
        plan.first_usable_lba,
        plan.last_usable_lba,
        DEFAULT_DISK_GUID,
        entries_lba,
        GPT_ENTRY_COUNT,
        GPT_ENTRY_SIZE,
        entries_crc,
    )
    crc = _crc32(bytes(hdr[:GPT_HEADER_SIZE]))
    struct.pack_into("<I", hdr, 16, crc)
    return bytes(hdr)


def validate_gpt_disk(img_path: Path) -> dict[str, Any]:
    """Verify protective MBR and primary + backup GPT headers/CRC-32s on `img_path`."""
    size = img_path.stat().st_size
    if size < (ALIGN_SECTORS + 64) * SECTOR_SIZE or size % SECTOR_SIZE != 0:
        raise ValueError(f"invalid disk image size: {size}")
    total_sectors = size // SECTOR_SIZE

    with img_path.open("rb") as f:
        mbr = f.read(SECTOR_SIZE)
        if mbr[510:512] != b"\x55\xAA" or mbr[450] != 0xEE:
            raise ValueError("invalid protective MBR signature or partition type")

        prim_hdr = f.read(SECTOR_SIZE)
        prim_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_SIZE)

        backup_entries_off = (total_sectors - 1 - GPT_ARRAY_SECTORS) * SECTOR_SIZE
        f.seek(backup_entries_off)
        back_entries = f.read(GPT_ARRAY_SECTORS * SECTOR_SIZE)
        back_hdr = f.read(SECTOR_SIZE)

    for label, hdr, entries in (("primary", prim_hdr, prim_entries), ("backup", back_hdr, back_entries)):
        if hdr[:8] != GPT_SIGNATURE:
            raise ValueError(f"{label} GPT missing EFI PART signature")
        rec_hdr_crc = struct.unpack_from("<I", hdr, 16)[0]
        scratch = bytearray(hdr[:GPT_HEADER_SIZE])
        scratch[16:20] = b"\x00\x00\x00\x00"
        if _crc32(bytes(scratch)) != rec_hdr_crc:
            raise ValueError(f"{label} GPT header CRC-32 mismatch")
        rec_ent_crc = struct.unpack_from("<I", hdr, 88)[0]
        if _crc32(entries) != rec_ent_crc:
            raise ValueError(f"{label} GPT partition entries CRC-32 mismatch")

    return {"valid": True, "size_bytes": size, "total_sectors": total_sectors}


def assemble_uefi_disk_image(
    out_path: Path,
    plan: UefiImagePlan,
    *,
    vmlinuz: Path | None = None,
    initrd: Path | None = None,
    system_erofs: Path | None = None,
    data_ext4: Path | None = None,
) -> dict[str, Any]:
    """Atomically assemble and validate a complete UEFI GPT disk image at `out_path`."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{out_path.name}.", suffix=".tmp", dir=str(out_path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        entries = encode_gpt_entries(plan.partitions)
        entries_crc = _crc32(entries)
        last_lba = plan.total_sectors - 1
        backup_entries_lba = last_lba - GPT_ARRAY_SECTORS

        mbr = build_protective_mbr(plan.total_sectors)
        prim_hdr = build_gpt_header(plan, my_lba=1, alternate_lba=last_lba, entries_lba=2, entries_crc=entries_crc)
        back_hdr = build_gpt_header(
            plan,
            my_lba=last_lba,
            alternate_lba=1,
            entries_lba=backup_entries_lba,
            entries_crc=entries_crc,
        )

        cmdline = build_uefi_cmdline(plan.profile)

        with tempfile.TemporaryDirectory(prefix="kest-img-stage-", dir="/tmp") as td:
            td_path = Path(td)
            esp_img = td_path / "esp.fat32"
            uki_used = False
            boot_efi_bytes = b"KEST-EFI-STUB-PLACEHOLDER"
            initrd_bytes: bytes | None = None

            if vmlinuz and vmlinuz.is_file() and initrd and initrd.is_file():
                raw_initrd = initrd.read_bytes()
                effective_initrd = initrd
                if not raw_initrd.startswith(b"\x28\xb5\x2f\xfd"):
                    zst = tier2.compress_zstd_bytes(raw_initrd, level=3)
                    if zst is not None and len(zst) < len(raw_initrd):
                        zst_path = td_path / "initrd.cpio.zst"
                        zst_path.write_bytes(zst)
                        effective_initrd = zst_path
                uki_path = td_path / "BOOTX64.EFI"
                if build_uki_efi(
                    vmlinuz=vmlinuz,
                    initrd=effective_initrd,
                    cmdline=cmdline,
                    out_efi=uki_path,
                ):
                    boot_efi_bytes = uki_path.read_bytes()
                    uki_used = True
                else:
                    boot_efi_bytes = vmlinuz.read_bytes()
                    initrd_bytes = effective_initrd.read_bytes()
            elif vmlinuz and vmlinuz.is_file():
                boot_efi_bytes = vmlinuz.read_bytes()

            if uki_used:
                startup_nsh = b"\\EFI\\BOOT\\BOOTX64.EFI\r\n"
            else:
                startup_nsh = f"\\EFI\\BOOT\\BOOTX64.EFI initrd=\\EFI\\BOOT\\INITRD.IMG {cmdline}\r\n".encode("ascii")

            build_fat32_esp(
                esp_img,
                plan.partitions[0].size_bytes,
                boot_efi_bytes=boot_efi_bytes,
                startup_nsh_bytes=startup_nsh,
                initrd_bytes=initrd_bytes,
            )

            with tmp_path.open("wb") as out:
                out.truncate(plan.total_bytes)
                out.seek(0)
                out.write(mbr)
                out.write(prim_hdr)
                out.write(entries)

                out.seek(plan.partitions[0].start_lba * SECTOR_SIZE)
                out.write(esp_img.read_bytes())

                if system_erofs and system_erofs.is_file():
                    erofs_bytes = system_erofs.read_bytes()
                    if len(erofs_bytes) > plan.partitions[1].size_bytes:
                        raise ValueError("EROFS /system image exceeds Slot A partition size")
                    out.seek(plan.partitions[1].start_lba * SECTOR_SIZE)
                    out.write(erofs_bytes)

                if data_ext4 and data_ext4.is_file():
                    data_bytes = data_ext4.read_bytes()
                    if len(data_bytes) > plan.partitions[3].size_bytes:
                        raise ValueError("ext4 /data image exceeds KEST_DATA partition size")
                    out.seek(plan.partitions[3].start_lba * SECTOR_SIZE)
                    out.write(data_bytes)

                out.seek(backup_entries_lba * SECTOR_SIZE)
                out.write(entries)
                out.write(back_hdr)
                out.flush()
                os.fsync(out.fileno())

        validation = validate_gpt_disk(tmp_path)
        sha = hashlib.sha256()
        with tmp_path.open("rb") as f:
            while chunk := f.read(1024 * 1024):
                sha.update(chunk)
        digest = sha.hexdigest()
        os.replace(tmp_path, out_path)
        sha_path = out_path.with_suffix(out_path.suffix + ".sha256")
        sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8")

        return {
            "ok": True,
            "path": str(out_path),
            "sha256": digest,
            "sha256_file": str(sha_path),
            "profile": plan.profile,
            "size_bytes": plan.total_bytes,
            "esp_fat32": True,
            "uki": uki_used,
            "validation": validation,
            "partitions": [
                {"name": p.name, "start_lba": p.start_lba, "end_lba": p.end_lba, "size_mb": p.size_bytes // (1024 * 1024)}
                for p in plan.partitions
            ],
        }
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def verify_uefi_boot(
    img_path: Path, *, timeout_s: float = 25.0, readonly: bool = True
) -> dict[str, Any]:
    """Boot `img_path` through real QEMU OVMF UEFI firmware (NO `-kernel`/`-initrd`) and verify handoff."""
    ovmf = find_ovmf_firmware()
    if ovmf is None:
        raise RuntimeError("OVMF UEFI firmware not found on host")
    code_fd, vars_src = ovmf
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise RuntimeError("qemu-system-x86_64 not found in PATH")

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="kest-uefi-boot-", dir="/tmp") as td:
        vars_copy = Path(td) / "OVMF_VARS.fd"
        shutil.copyfile(vars_src, vars_copy)

        ro_flag = ",readonly=on" if readonly else ""
        cmd = [
            qemu,
            "-machine",
            "q35,accel=kvm:tcg",
            "-cpu",
            "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "qemu64",
            "-m",
            "512M",
            "-display",
            "none",
            "-nodefaults",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={code_fd}",
            "-drive",
            f"if=pflash,format=raw,file={vars_copy}",
            "-drive",
            f"if=virtio,format=raw{ro_flag},file={img_path}",
            "-device",
            "virtio-gpu-pci,xres=640,yres=480",
            "-serial",
            "stdio",
        ]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdout is not None and proc.stdin is not None
        buf = bytearray()
        saw_init = False
        sched_ext = ""
        try:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                rem = max(0.05, deadline - time.monotonic())
                rlist, _, _ = select.select([proc.stdout], [], [], min(0.25, rem))
                if rlist:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    text = buf.decode("utf-8", errors="replace")
                    m = re.search(r"sched_ext=(\S+)", text)
                    if m:
                        sched_ext = m.group(1)
                    if "KEST_INIT_READY" in text:
                        saw_init = True
                        break
                elif proc.poll() is not None:
                    break

            boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            if saw_init:
                # Request clean poweroff over serial.
                try:
                    proc.stdin.write(b"poweroff\n")
                    proc.stdin.flush()
                    proc.wait(timeout=5.0)
                except Exception:
                    proc.kill()
                    proc.wait(timeout=2.0)
                return {
                    "passed": True,
                    "boot_ms": boot_ms,
                    "ovmf_code": str(code_fd),
                    "saw_init_ready": True,
                    "sched_ext": sched_ext,
                }

            transcript = buf.decode("utf-8", errors="replace")[-1200:]
            raise RuntimeError(
                f"OVMF UEFI boot timed out after {timeout_s:.1f}s "
                f"(init={saw_init}); serial tail:\n{transcript}"
            )
        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass


def verify_uefi_install(
    live_img: Path, *, target_mb: int = 384, timeout_s: float = 45.0
) -> dict[str, Any]:
    """End-to-end OVMF UEFI install proof: boot live USB -> `kest-install` onto blank NVMe -> boot NVMe alone."""
    ovmf = find_ovmf_firmware()
    if ovmf is None:
        raise RuntimeError("OVMF UEFI firmware not found on host")
    code_fd, vars_src = ovmf
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise RuntimeError("qemu-system-x86_64 not found in PATH")

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="kest-uefi-install-", dir="/tmp") as td:
        td_path = Path(td)
        vars_copy = td_path / "OVMF_VARS.fd"
        shutil.copyfile(vars_src, vars_copy)
        nvme_img = td_path / "target-nvme.img"
        with nvme_img.open("wb") as f:
            f.truncate(target_mb * 1024 * 1024)

        cmd = [
            qemu,
            "-machine",
            "q35,accel=kvm:tcg",
            "-cpu",
            "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "qemu64",
            "-m",
            "512M",
            "-display",
            "none",
            "-nodefaults",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={code_fd}",
            "-drive",
            f"if=pflash,format=raw,file={vars_copy}",
            "-drive",
            f"if=virtio,format=raw,readonly=on,file={live_img}",
            "-drive",
            f"if=virtio,format=raw,file={nvme_img}",
            "-device",
            "virtio-gpu-pci,xres=640,yres=480",
            "-serial",
            "stdio",
        ]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdout is not None and proc.stdin is not None
        buf = bytearray()
        sent_install = False
        install_line = ""
        try:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                rem = max(0.05, deadline - time.monotonic())
                rlist, _, _ = select.select([proc.stdout], [], [], min(0.25, rem))
                if rlist:
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        break
                    buf.extend(chunk)
                    text = buf.decode("utf-8", errors="replace")
                    if not sent_install and "KEST_INIT_READY" in text:
                        sent_install = True
                        proc.stdin.write(
                            b"PTY_EXEC /bin/kest-install --install /dev/vdb --source /dev/vda --yes\n"
                        )
                        proc.stdin.flush()
                    if sent_install:
                        for raw_ln in text.splitlines(keepends=True):
                            if not raw_ln.endswith("\n"):
                                continue
                            s = raw_ln.strip()
                            if s.startswith("PTY_OK "):
                                if "INSTALL_OK" in s:
                                    install_line = s
                                    break
                                raise RuntimeError(f"Guest kest-install unexpected PTY reply: {s}")
                            if s.startswith("ERR pty:") or ("error: install failed" in s):
                                raise RuntimeError(f"Guest kest-install failed: {s}")
                        if install_line:
                            break
                elif proc.poll() is not None:
                    break

            if not install_line or "gpt_verified=true" not in install_line:
                tail = buf.decode("utf-8", errors="replace")[-1200:]
                raise RuntimeError(f"OVMF live install did not complete; serial tail:\n{tail}")

            try:
                proc.stdin.write(b"poweroff\n")
                proc.stdin.flush()
                proc.wait(timeout=5.0)
            except Exception:
                proc.kill()
                proc.wait(timeout=2.0)
        finally:
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
            for stream in (proc.stdin, proc.stdout):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass

        install_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        validate_gpt_disk(nvme_img)
        # Detach live USB completely and cold-boot OVMF UEFI directly off the installed NVMe disk!
        installed_boot = verify_uefi_boot(nvme_img, timeout_s=25.0, readonly=False)
        return {
            "passed": True,
            "target_mb": target_mb,
            "install_ms": install_ms,
            "install_output": install_line,
            "installed_boot": installed_boot,
        }


def add_subparser(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p = subparsers.add_parser(
        "image",
        help="Build a bootable UEFI GPT USB disk image (ESP + A/B EROFS + /data).",
    )
    p.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Repository root directory.",
    )
    p.add_argument(
        "--profile",
        choices=("kvm", "latitude5420"),
        default="latitude5420",
        help="Target hardware profile (default: latitude5420).",
    )
    p.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Output .img file path (defaults to .cache/kest/kest-<profile>.img).",
    )
    p.add_argument("--verify-uefi", action="store_true", help="Boot the built .img under real QEMU OVMF UEFI firmware.")
    p.add_argument(
        "--verify-install",
        action="store_true",
        help="End-to-end OVMF UEFI install test: boot live USB -> kest-install onto blank disk -> boot installed disk alone.",
    )
    p.add_argument("--dry-run", action="store_true", help="Print planned GPT layout without writing disk image.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")


def collect_firmware_files(
    manifest_path: Path,
    *,
    fw_roots: tuple[Path, ...] = (Path("/lib/firmware"), Path("/usr/lib/firmware")),
) -> list[tuple[str, Path]]:
    """Resolve real firmware blobs matching `kernel/latitude5420.toml` `required_globs`."""
    if not manifest_path.is_file():
        return []
    manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    globs = manifest.get("firmware", {}).get("required_globs", [])
    fw_root = next((r for r in fw_roots if r.is_dir()), None)
    if fw_root is None:
        return []
    seen: dict[str, Path] = {}
    for pattern in globs:
        for match in sorted(fw_root.glob(pattern)):
            if match.is_file():
                rel = match.relative_to(fw_root).as_posix()
                seen.setdefault(rel, match)
    return sorted(seen.items())


def _send_qmp_keys(qmp: tier2.QmpClient, text: str) -> None:
    """Type ASCII shell command text into QEMU's virtual keyboard via QMP `send-key`."""
    shift_map = {
        "!": "1", "@": "2", "#": "3", "$": "4", "%": "5", "^": "6", "&": "7", "*": "8",
        "(": "9", ")": "0", "_": "minus", "+": "equal", ":": "semicolon", "\"": "apostrophe",
        "<": "comma", ">": "dot", "?": "slash", "|": "backslash",
    }
    plain_map = {
        " ": "spc", "\n": "ret", "-": "minus", "=": "equal", "/": "slash", ".": "dot",
        ",": "comma", ";": "semicolon", "'": "apostrophe", "\\": "backslash",
    }
    for ch in text:
        if "a" <= ch <= "z" or "0" <= ch <= "9":
            keys = [{"type": "qcode", "data": ch}]
        elif "A" <= ch <= "Z":
            keys = [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": ch.lower()}]
        elif ch in plain_map:
            keys = [{"type": "qcode", "data": plain_map[ch]}]
        elif ch in shift_map:
            keys = [{"type": "qcode", "data": "shift"}, {"type": "qcode", "data": shift_map[ch]}]
        else:
            raise ValueError(f"Unsupported QMP key character: {ch!r}")
        qmp.command("send-key", {"keys": keys, "hold-time": 10})
        time.sleep(0.02)


def _ppm_non_black_pixels(ppm_path: Path) -> int:
    """Count non-black RGB pixels in a binary P6 PPM framebuffer screendump."""
    raw = ppm_path.read_bytes()
    if not raw.startswith(b"P6"):
        raise ValueError("screendump is not a binary P6 PPM")
    header_end = 0
    tokens = 0
    i = 0
    n = len(raw)
    while i < n and tokens < 4:
        while i < n and raw[i] in b" \t\r\n":
            i += 1
        if i < n and raw[i:i + 1] == b"#":
            while i < n and raw[i:i + 1] != b"\n":
                i += 1
            continue
        start = i
        while i < n and raw[i] not in b" \t\r\n":
            i += 1
        if i == start:
            break
        tokens += 1
        if tokens == 4:
            header_end = i + 1
    if tokens < 4 or header_end >= n:
        raise ValueError("truncated P6 PPM header")
    body = raw[header_end:]
    lit = 0
    for idx in range(0, len(body) - 2, 3):
        if body[idx] | body[idx + 1] | body[idx + 2]:
            lit += 1
    return lit


def _verify_usb_data_partition_proof(usb_img: Path, plan: UefiImagePlan) -> dict[str, str]:
    """Slice `KEST_DATA` from `usb_img`, verify clean ext4 unmount, and read guest-written proofs."""
    data_part = next((p for p in plan.partitions if p.name == "KEST_DATA"), None)
    if data_part is None:
        raise RuntimeError("KEST_DATA partition missing from UEFI image plan")
    e2fsck = shutil.which("e2fsck") or "/sbin/e2fsck"
    debugfs = shutil.which("debugfs") or "/sbin/debugfs"
    with tempfile.TemporaryDirectory(prefix="kest-usb-proof-", dir="/tmp") as td:
        part_file = Path(td) / "data.ext4"
        with usb_img.open("rb") as src, part_file.open("wb") as dst:
            src.seek(data_part.start_lba * SECTOR_SIZE)
            remaining = data_part.size_bytes
            while remaining > 0:
                chunk = src.read(min(1024 * 1024, remaining))
                if not chunk:
                    raise RuntimeError("unexpected EOF reading KEST_DATA from USB image")
                dst.write(chunk)
                remaining -= len(chunk)

        fsck = common.run([e2fsck, "-fn", str(part_file)])
        if fsck.returncode != 0:
            raise RuntimeError(f"KEST_DATA ext4 unclean after poweroff: {(fsck.stderr or fsck.stdout).strip()}")

        def read_guest(path: str) -> str:
            res = common.run([debugfs, "-R", f"cat {path}", str(part_file)])
            if res.returncode != 0:
                raise RuntimeError(f"debugfs failed reading {path}: {(res.stderr or res.stdout).strip()}")
            return res.stdout

        boot_proof = read_guest("/home/dev/.usb_boot_proof")
        hw_proof = read_guest("/home/dev/.usb_hw_proof")
        initialized = read_guest("/home/dev/.local/share/kest/initialized")
        for req in ("mode=persistent", "sched_ext=enabled:kest_scx", "profile_generation=1"):
            if req not in boot_proof:
                raise RuntimeError(f"missing {req!r} in guest USB diag proof:\n{boot_proof}")
        if not hw_proof.strip():
            raise RuntimeError("guest /lib/modules & /lib/firmware proof is empty")
        if initialized.strip() != "1":
            raise RuntimeError(f"unexpected guest login initialized marker: {initialized!r}")
        return {"diag": boot_proof.strip(), "hw": hw_proof.strip()}


def verify_uefi_core_usb_boot(
    img_path: Path, *, timeout_s: float = 35.0
) -> dict[str, Any]:
    """Boot the bare-metal Core USB image over virtual USB 3 (xHCI) under OVMF UEFI, verify tty0 GOP + keyboard proof."""
    ovmf = find_ovmf_firmware()
    if ovmf is None:
        raise RuntimeError("OVMF UEFI firmware not found on host")
    code_fd, vars_src = ovmf
    qemu = shutil.which("qemu-system-x86_64")
    if not qemu:
        raise RuntimeError("qemu-system-x86_64 not found in PATH")
    plan = plan_uefi_usb_image(profile="latitude5420")

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="kest-uefi-usb-", dir="/tmp") as td:
        td_path = Path(td)
        vars_copy = td_path / "OVMF_VARS.fd"
        shutil.copyfile(vars_src, vars_copy)
        usb_copy = td_path / "usb.img"
        shutil.copyfile(img_path, usb_copy)
        qmp_sock = td_path / "qmp.sock"
        dump_ppm = td_path / "tty0.ppm"

        cmd = [
            qemu,
            "-machine",
            "q35,accel=kvm:tcg",
            "-cpu",
            "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "qemu64",
            "-m",
            "512M",
            "-display",
            "none",
            "-nodefaults",
            "-no-reboot",
            "-drive",
            f"if=pflash,format=raw,readonly=on,file={code_fd}",
            "-drive",
            f"if=pflash,format=raw,file={vars_copy}",
            "-device",
            "qemu-xhci,id=xhci",
            "-drive",
            f"if=none,id=usbdisk,format=raw,file={usb_copy}",
            "-device",
            "usb-storage,bus=xhci.0,drive=usbdisk,bootindex=1",
            "-device",
            "usb-kbd,bus=xhci.0",
            "-device",
            "VGA,vgamem_mb=16",
            "-serial",
            "stdio",
            "-qmp",
            f"unix:{qmp_sock},server=on,wait=off",
        ]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        assert proc.stdout is not None
        buf = bytearray()
        qmp: tier2.QmpClient | None = None
        raw_sock: socket.socket | None = None
        try:
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline and not qmp_sock.exists():
                if proc.poll() is not None:
                    raise RuntimeError(f"QEMU exited before QMP socket opened (rc={proc.returncode})")
                time.sleep(0.05)
            if not qmp_sock.exists():
                raise RuntimeError("Timed out waiting for QEMU QMP socket")
            raw_sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            raw_sock.settimeout(10.0)
            raw_sock.connect(str(qmp_sock))
            qmp = tier2.QmpClient(raw_sock, timeout_s=10.0)
            raw_sock = None  # owned by qmp

            saw_kernel = False
            kernel_seen_at: float | None = None
            stdout_eof = False
            lit_pixels = 0
            attempts = 0
            next_send_at = t0 + 4.5
            proof_cmd = (
                "kest diag > /data/home/dev/.usb_boot_proof && "
                "ls /lib/modules /lib/firmware > /data/home/dev/.usb_hw_proof && "
                "tput clear >/dev/null && kest poweroff\n"
            )
            while time.monotonic() < deadline:
                if not stdout_eof:
                    rlist, _, _ = select.select([proc.stdout], [], [], 0.25)
                    if rlist:
                        chunk = os.read(proc.stdout.fileno(), 4096)
                        if not chunk:
                            stdout_eof = True
                        else:
                            buf.extend(chunk)
                            text = buf.decode("utf-8", errors="replace")
                            if not saw_kernel and (
                                "starting Boot" in text
                                or "Linux version" in text
                                or "simple-framebuffer" in text
                            ):
                                saw_kernel = True
                                kernel_seen_at = time.perf_counter()
                                next_send_at = max(next_send_at, kernel_seen_at + 3.5)
                else:
                    time.sleep(0.1)
                if proc.poll() is not None:
                    break
                now = time.perf_counter()
                if saw_kernel and attempts < 3 and now >= next_send_at:
                    qmp.command("screendump", {"filename": str(dump_ppm)})
                    if dump_ppm.is_file():
                        lit_pixels = _ppm_non_black_pixels(dump_ppm)
                    if lit_pixels > 500:
                        _send_qmp_keys(qmp, proof_cmd)
                        attempts += 1
                    next_send_at = time.perf_counter() + 4.0

            serial_text = buf.decode("utf-8", errors="replace")
            for bad in ("Kernel panic", "BUG:"):
                if bad in serial_text:
                    raise RuntimeError(f"Bare-metal Core USB boot failed ({bad}); serial:\n{serial_text[-1200:]}")
            if not saw_kernel:
                raise RuntimeError(f"OVMF never handed off to Kest UKI; serial:\n{serial_text[-1200:]}")
            rc = proc.poll()
            if rc != 0:
                raise RuntimeError(
                    f"Bare-metal Core USB boot did not power off cleanly via keyboard shell "
                    f"(rc={rc}, lit_pixels={lit_pixels}, attempts={attempts}); serial:\n{serial_text[-1200:]}"
                )
            if lit_pixels <= 500:
                raise RuntimeError(f"UEFI GOP tty0 framebuffer appeared blank (lit_pixels={lit_pixels})")

            _verify_usb_data_partition_proof(usb_copy, plan)
            return {
                "passed": True,
                "boot_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "ovmf_code": str(code_fd),
                "usb3_xhci": True,
                "tty0_lit_pixels": lit_pixels,
                "keyboard_poweroff": attempts > 0,
            }
        finally:
            if qmp is not None:
                qmp.close()
            if raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=2.0)
                except Exception:
                    pass
            try:
                proc.stdout.close()
            except OSError:
                pass


def build_system_erofs_image(
    out_erofs: Path,
    *,
    profile: str,
    modules_dir: Path | None,
    manifest_path: Path | None,
    binaries: dict[str, Path] | None = None,
    base_stage: Path | None = None,
) -> dict[str, Any]:
    """Build the read-only `/system` EROFS image containing Core userland, Kest binaries, `.ko` modules & firmware."""
    mkfs = shutil.which("mkfs.erofs")
    if not mkfs:
        raise RuntimeError("mkfs.erofs (erofs-utils) not found in PATH")
    strip_bin = shutil.which("strip")

    module_count = 0
    firmware_count = 0
    with tempfile.TemporaryDirectory(prefix="kest-sys-erofs-", dir="/tmp") as td:
        if base_stage is not None:
            stage = base_stage
        else:
            stage = Path(td) / "system"
            (stage / "etc").mkdir(parents=True, mode=0o755)
            (stage / "bin").mkdir(parents=True, mode=0o755)
            (stage / "etc" / "kest-release").write_text(f"Kest OS 0.1 ({profile})\n", encoding="utf-8")

            for name, bin_path in sorted((binaries or {}).items()):
                if bin_path.is_file():
                    dst = stage / "bin" / name
                    shutil.copyfile(bin_path, dst)
                    dst.chmod(0o755)

        # Core initrd symlinks /lib -> usr/lib -> /system/usr/lib, so place modules & firmware
        # under usr/lib when extending a Core base_stage (and under lib for standalone kvm harness).
        lib_prefix = (stage / "usr" / "lib") if base_stage is not None else (stage / "lib")
        prev_umask = os.umask(0o022)
        try:
            if modules_dir and modules_dir.is_dir():
                src_lib_mod = modules_dir / "lib" / "modules"
                if src_lib_mod.is_dir():
                    for src in sorted(src_lib_mod.rglob("*")):
                        if not src.is_file():
                            continue
                        rel = src.relative_to(modules_dir / "lib")
                        dst = lib_prefix / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(src, dst)
                        dst.chmod(0o644)
                        if src.suffix == ".ko":
                            module_count += 1
                            if strip_bin:
                                common.run([strip_bin, "--strip-debug", str(dst)])

            if profile == "latitude5420" and manifest_path is not None:
                for rel_fw, src_fw in collect_firmware_files(manifest_path):
                    dst = lib_prefix / "firmware" / rel_fw
                    dst.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(src_fw, dst)
                    dst.chmod(0o644)
                    firmware_count += 1

            for d in (lib_prefix / "modules", lib_prefix / "firmware"):
                if d.is_dir():
                    d.chmod(0o755)
                    for item in sorted(d.rglob("*")):
                        if item.is_dir():
                            item.chmod(0o755)
        finally:
            os.umask(prev_umask)

        out_erofs.parent.mkdir(parents=True, exist_ok=True)
        proc = common.run(
            [
                mkfs,
                "--all-root",
                "-T",
                "0",
                "-U",
                "00000000-0000-0000-0000-000000000000",
                "-zlz4hc",
                "--quiet",
                str(out_erofs),
                str(stage),
            ]
        )
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.erofs failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")

    return {
        "path": str(out_erofs),
        "size_bytes": out_erofs.stat().st_size,
        "module_count": module_count,
        "firmware_count": firmware_count,
    }


def cmd_image(
    root: Path,
    *,
    profile: str = "latitude5420",
    out_path: Path | None = None,
    verify_uefi: bool = False,
    verify_install: bool = False,
    dry_run: bool = False,
    as_json: bool = False,
) -> int:
    root = root.resolve()
    plan = plan_uefi_usb_image(profile=profile)
    target = out_path or (root / ".cache" / "kest" / f"kest-{profile}.img")

    if profile == "latitude5420":
        manifest_path = root / "kernel" / "latitude5420.toml"
        if manifest_path.is_file():
            _ = tomllib.loads(manifest_path.read_text(encoding="utf-8"))

    if profile == "latitude5420" and verify_install and not dry_run:
        raise ValueError(
            "--verify-install uses the serial KVM harness; run `./kest image --profile kvm --verify-uefi --verify-install`"
        )

    if dry_run:
        payload = {
            "ok": True,
            "dry_run": True,
            "profile": plan.profile,
            "target": str(target),
            "size_bytes": plan.total_bytes,
            "partitions": [
                {"name": p.name, "start_lba": p.start_lba, "end_lba": p.end_lba, "size_mb": p.size_bytes // (1024 * 1024)}
                for p in plan.partitions
            ],
        }
        if as_json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Kest UEFI USB Image Plan (profile={plan.profile}, size={plan.total_bytes // (1024 * 1024)} MiB)")
            for i, p in enumerate(plan.partitions, 1):
                print(f"  p{i}: {p.name:10} LBA {p.start_lba:8}..={p.end_lba:<8} ({p.size_bytes // (1024 * 1024)} MiB)")
        return 0

    kernel_info = tier2.query_kernel_info(root)
    modules_dir = Path(kernel_info["modules_dir"]) if kernel_info.get("modules_dir") else None
    manifest_path = root / "kernel" / "latitude5420.toml"

    with tempfile.TemporaryDirectory(prefix="kest-img-build-", dir="/tmp") as td:
        td_path = Path(td)
        erofs_path = td_path / "system-a.erofs"

        if profile == "latitude5420":
            core_stage = td_path / "core-system"
            core_info = kest_core.stage_core_system_tree(root, td_path / "core-work", core_stage)
            initrd_path = kest_core.pack_core_initrd(
                core_info["bins"]["kest-init"],
                core_info["version"],
                td_path / "core.initrd",
            )
            erofs_meta = build_system_erofs_image(
                erofs_path,
                profile=profile,
                modules_dir=modules_dir,
                manifest_path=manifest_path,
                base_stage=core_stage,
            )
            data_path = td_path / "data.ext4"
            mkfs_env = dict(os.environ, E2FSPROGS_FAKE_TIME=str(core_info["epoch"]))
            disk_uuid = core_info["disk_uuid"]
            subprocess.run(
                [
                    "mkfs.ext4",
                    "-F",
                    "-q",
                    "-U",
                    disk_uuid,
                    "-L",
                    "KEST_DATA",
                    "-E",
                    f"hash_seed={disk_uuid},lazy_itable_init=0,lazy_journal_init=0",
                    str(data_path),
                    f"{DEFAULT_DATA_MB}M",
                ],
                env=mkfs_env,
                check=True,
            )
        else:
            init_bin, _ = tier2.build_kest_init(root)
            cli_bin, _ = tier2.build_kest_cli(root)
            install_bin, _ = tier2.build_kest_installer(root)
            cache_dir = tier2.workspace_cache_root(root)
            initrd_info = look.pack_look_initrd(
                init_bin,
                cache_dir / "initrds",
                extra_bins={
                    "kest": cli_bin,
                    "kest-install": install_bin,
                },
            )
            initrd_path = Path(initrd_info["path"])
            erofs_meta = build_system_erofs_image(
                erofs_path,
                profile=profile,
                modules_dir=modules_dir,
                manifest_path=None,
                binaries={
                    "kest-init": init_bin,
                    "kest": cli_bin,
                    "kest-install": install_bin,
                },
            )
            data_path = tier2_phase1.create_ext4_image(td_path / "data.ext4", size_mb=16)

        result = assemble_uefi_disk_image(
            target,
            plan,
            vmlinuz=Path(kernel_info["vmlinuz"]),
            initrd=initrd_path,
            system_erofs=erofs_path,
            data_ext4=data_path,
        )
        result["system_erofs"] = {
            "size_bytes": erofs_meta["size_bytes"],
            "module_count": erofs_meta["module_count"],
            "firmware_count": erofs_meta["firmware_count"],
        }

    if verify_uefi:
        if profile == "latitude5420":
            result["uefi_boot"] = verify_uefi_core_usb_boot(target)
        else:
            result["uefi_boot"] = verify_uefi_boot(target)
    if verify_install:
        result["uefi_install"] = verify_uefi_install(target)

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        erofs_mb = result["system_erofs"]["size_bytes"] / (1024 * 1024)
        print(
            f"Built bootable UEFI image: {result['path']} "
            f"({result['size_bytes'] // (1024 * 1024)} MiB, uki={result['uki']}, "
            f"/system EROFS={erofs_mb:.1f} MiB, modules={result['system_erofs']['module_count']}, "
            f"firmware={result['system_erofs']['firmware_count']})"
        )
        print(f"SHA-256: {result['sha256']}")
        if "uefi_boot" in result:
            ub = result["uefi_boot"]
            if ub.get("usb3_xhci"):
                print(
                    f"OVMF UEFI USB 3 Core Boot: PASS ({ub['boot_ms']} ms, "
                    f"tty0_lit_pixels={ub['tty0_lit_pixels']}, keyboard_poweroff={ub['keyboard_poweroff']})"
                )
            else:
                scx_info = ub.get("sched_ext") or "unknown"
                print(
                    f"OVMF UEFI Boot: PASS ({ub['boot_ms']} ms -> "
                    f"KEST_INIT_READY, sched_ext={scx_info})"
                )
        if "uefi_install" in result:
            inst = result["uefi_install"]
            ib = inst["installed_boot"]
            print(
                f"OVMF UEFI Install: PASS (installed to {inst['target_mb']} MiB blank disk in "
                f"{inst['install_ms']} ms -> cold booted installed disk in {ib['boot_ms']} ms, "
                f"sched_ext={ib.get('sched_ext') or 'unknown'})"
            )
        print(f"Flash to USB: sudo dd if={result['path']} of=/dev/sdX bs=4M status=progress conv=fsync")
    return 0
