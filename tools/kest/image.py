"""Bootable UEFI GPT USB disk image builder (`./kest image`).

Builds a reproducible, non-root UEFI GPT disk image containing:
  - Protective MBR (0xEE / 0x55AA) + primary & backup CRC-32 GPT headers
  - Partition 1: KEST_ESP   (EFI System Partition: EFI-stub vmlinuz + initrd + startup.nsh)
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
import shutil
import struct
import tempfile
import tomllib
from typing import Any
import zlib

import common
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
DEFAULT_SLOT_MB = 64
DEFAULT_DATA_MB = 64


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

    # Add trailing 1 MiB for backup GPT array + header.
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


def _populate_esp_fat32(
    esp_img: Path,
    size_bytes: int,
    *,
    vmlinuz: Path | None,
    initrd: Path | None,
    profile: str,
) -> bool:
    """Create a FAT32 ESP image and populate EFI-stub kernel + initrd when host tools exist."""
    with esp_img.open("wb") as f:
        f.truncate(size_bytes)

    mkfs_vfat = shutil.which("mkfs.vfat") or shutil.which("mkfs.fat")
    if not mkfs_vfat:
        return False
    proc = common.run([mkfs_vfat, "-F", "32", "-n", "KEST_ESP", str(esp_img)])
    if proc.returncode != 0:
        return False

    mmd = shutil.which("mmd")
    mcopy = shutil.which("mcopy")
    if mmd and mcopy:
        common.run([mmd, "-i", str(esp_img), "::/EFI", "::/EFI/BOOT"])
        cmdline = "initrd=\\EFI\\BOOT\\initrd.cpio quiet loglevel=3 KEST_DESKTOP_INTERACTIVE=1"
        if profile == "latitude5420":
            cmdline += " mem_sleep_default=s2idle"
        startup = esp_img.parent / "startup.nsh"
        startup.write_text(f"\\EFI\\BOOT\\BOOTX64.EFI {cmdline}\n", encoding="utf-8")
        common.run([mcopy, "-i", str(esp_img), str(startup), "::/EFI/BOOT/startup.nsh"])
        if vmlinuz and vmlinuz.is_file():
            common.run([mcopy, "-i", str(esp_img), str(vmlinuz), "::/EFI/BOOT/BOOTX64.EFI"])
        if initrd and initrd.is_file():
            common.run([mcopy, "-i", str(esp_img), str(initrd), "::/EFI/BOOT/initrd.cpio"])
    return True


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

        with tempfile.TemporaryDirectory(prefix="kest-img-stage-", dir="/tmp") as td:
            td_path = Path(td)
            esp_img = td_path / "esp.fat32"
            fat_populated = _populate_esp_fat32(
                esp_img,
                plan.partitions[0].size_bytes,
                vmlinuz=vmlinuz,
                initrd=initrd,
                profile=plan.profile,
            )

            with tmp_path.open("wb") as out:
                out.truncate(plan.total_bytes)
                out.seek(0)
                out.write(mbr)
                out.write(prim_hdr)
                out.write(entries)

                # Write partition payloads at exact LBA offsets.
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
            "esp_fat32": fat_populated,
            "validation": validation,
            "partitions": [
                {"name": p.name, "start_lba": p.start_lba, "end_lba": p.end_lba, "size_mb": p.size_bytes // (1024 * 1024)}
                for p in plan.partitions
            ],
        }
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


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
    p.add_argument("--dry-run", action="store_true", help="Print planned GPT layout without writing disk image.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")


def cmd_image(
    root: Path,
    *,
    profile: str = "latitude5420",
    out_path: Path | None = None,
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
    desktop_bin, _ = tier2.build_kest_desktop(root)
    cache_dir = tier2.workspace_cache_root(root)
    initrd_info = look.pack_look_initrd(desktop_bin, cache_dir / "initrds")

    with tempfile.TemporaryDirectory(prefix="kest-img-build-", dir="/tmp") as td:
        td_path = Path(td)
        erofs_path, _ = tier2_phase1.create_erofs_image(
            td_path / "system-a.erofs",
            {"etc/kest-release": f"Kest OS 0.1 ({profile})\n".encode("utf-8")},
        )
        data_path = tier2_phase1.create_ext4_image(td_path / "data.ext4", size_mb=16)
        result = assemble_uefi_disk_image(
            target,
            plan,
            vmlinuz=Path(kernel_info["vmlinuz"]),
            initrd=Path(initrd_info["path"]),
            system_erofs=erofs_path,
            data_ext4=data_path,
        )

    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(f"Built bootable UEFI image: {result['path']} ({result['size_bytes'] // (1024 * 1024)} MiB)")
        print(f"SHA-256: {result['sha256']}")
        print(f"Flash to USB: sudo dd if={result['path']} of=/dev/sdX bs=4M status=progress conv=fsync")
    return 0
