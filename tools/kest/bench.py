#!/usr/bin/env python3
"""Tier 3 head-to-head benchmarks (`./kest bench`) & boot profiler (`./kest profile boot`).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import contextlib
from dataclasses import dataclass
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import select
import shutil
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import time
import tomllib
from typing import Any, Callable, Sequence
import urllib.error
import urllib.parse
import urllib.request

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import common  # noqa: E402
import tier2  # noqa: E402

UBUNTU_LOCK_PATH = _THIS_DIR / "ubuntu.lock"
RIVAL_SCHEMA_VERSION = "2"
BENCH_SCHEMA_VERSION = "2"
PROFILE_SCHEMA_VERSION = "2"

SUPPORTED_ARCHES = frozenset({"x86_64"})
DEFAULT_BENCH_VM_MEM_MB = 512
DEFAULT_BENCH_VM_SMP = 2
MIN_RUNS = 1
MAX_RUNS = 100

ISO_SECTOR_SIZE = 2048
ISO_MIN_SECTORS = 32  # 64 KiB minimum for ISO 9660 / libarchive interoperability

KEST_BENCH_APPEND = (
    "console=ttyS0 quiet loglevel=3 no_timer_check random.trust_cpu=on "
    "8250.nr_uarts=1 panic_on_warn=1 panic=-1 rdinit=/init"
)
KEST_PROFILE_APPEND = "console=ttyS0 printk.time=1 loglevel=7 panic_on_warn=1 panic=-1 rdinit=/init"

KEST_BOOT_PATH_DESC = "direct -kernel + initrd + virtio-blk EROFS -> PID 1 ready (KEST_INIT_READY)"
UBUNTU_BOOT_PATH_DESC = "SeaBIOS + GRUB + virtio-blk qcow2 -> systemd multi-user.target (UBUNTU_BENCH_READY)"
TIMESTAMP_RESOLUTION_NOTE = (
    "Host wall-clock timestamps are recorded per non-blocking serial recv() chunk arrival "
    "(sub-millisecond at arrival; lines coalesced in one UART/socket read share that chunk timestamp). "
    "Kernel monotonic timestamps come directly from Linux printk.time=1."
)

_PRINTK_RE = re.compile(r"\[\s*(\d+)\.(\d+)\]\s*(.*)$")
_ANSI_ESC_RE = re.compile(r"\x1b(?:\[[0-9;?]*[A-Za-z]|c)")
_KEST_READY_RE = re.compile(r"^KEST_INIT_READY(?:\s|$)")
_KEST_MEMINFO_RE = re.compile(
    r"(?:^|[^A-Za-z0-9_])KEST_MEMINFO\s+"
    r"mem_total_kb=(\d+)\s+"
    r"mem_avail_kb=(\d+)\s+"
    r"mem_used_kb=(\d+)(?:\s|$)"
)
_KEST_DESKTOP_READY_RE = re.compile(r"(?:^|[^A-Za-z0-9_])KEST_DESKTOP_READY\s+")
_BENCH_FRAMES_RE = re.compile(
    r"^BENCH_FRAMES_OK\s+"
    r"frames=(\d+)\s+"
    r"p50_us=(\d+)\s+"
    r"p95_us=(\d+)\s+"
    r"p99_us=(\d+)\s+"
    r"max_us=(\d+)\s+"
    r"theme_switch_us=(\d+)"
    r"(?:\s+raster_p50_us=(\d+)\s+raster_p99_us=(\d+))?"
    r"(?:\s+damage_p50_us=(\d+))?(?:\s|$)"
)
_BENCH_CORE_RE = re.compile(
    r"^BENCH_CORE_OK\s+"
    r"ipc_iters=(\d+)\s+"
    r"ipc_p50_ns=(\d+)\s+"
    r"ipc_p99_ns=(\d+)\s+"
    r"state_iters=(\d+)\s+"
    r"state_p50_us=(\d+)\s+"
    r"state_p99_us=(\d+)\s+"
    r"sched_jitter_p50_us=(\d+)\s+"
    r"sched_jitter_p99_us=(\d+)\s+"
    r"sched_ext=(\S+)(?:\s|$)"
)
_BENCH_SCX_RE = re.compile(
    r"^BENCH_SCX_OK\s+"
    r"sched_ext=(\S+)\s+"
    r"eevdf_p50_us=(\d+)\s+"
    r"eevdf_p99_us=(\d+)\s+"
    r"scx_p50_us=(\d+)\s+"
    r"scx_p99_us=(\d+)(?:\s|$)"
)
_UBUNTU_PROVISION_RE = re.compile(r"^UBUNTU_PROVISION_COMPLETE(?:\s|$)")
_UBUNTU_READY_RE = re.compile(
    r"^UBUNTU_BENCH_READY\s+"
    r"mem_total_kb=(\d+)\s+"
    r"mem_avail_kb=(\d+)\s+"
    r"mem_used_kb=(\d+)\s+"
    r"kernel_uptime_ms=(\d+)(?:\s|$)"
)
_PROC_STATUS_KB_RE = re.compile(r"^([A-Za-z0-9_]+):\s+(\d+)\s+kB$")

# Provisioning payloads baked into the pure-Python ISO 9660 CIDATA seed.
UBUNTU_META_DATA = (
    "instance-id: kest-bench-ubuntu-2404\n"
    "local-hostname: kest-bench-ubuntu\n"
)

UBUNTU_USER_DATA = """\
#cloud-config
write_files:
  - path: /usr/local/sbin/kest-bench-ready.sh
    permissions: "0755"
    content: |
      #!/bin/sh
      set -eu
      mem_total_kb=$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo)
      mem_avail_kb=$(awk '/^MemAvailable:/ {print $2; exit}' /proc/meminfo)
      mem_used_kb=$((mem_total_kb - mem_avail_kb))
      uptime_ms=$(awk '{printf "%.0f", $1 * 1000}' /proc/uptime)
      printf 'UBUNTU_BENCH_READY mem_total_kb=%s mem_avail_kb=%s mem_used_kb=%s kernel_uptime_ms=%s\\n' \\
        "$mem_total_kb" "$mem_avail_kb" "$mem_used_kb" "$uptime_ms" > /dev/ttyS0
      sleep 2
      exec /bin/systemctl poweroff -f
  - path: /etc/systemd/system/kest-bench-ready.service
    permissions: "0644"
    content: |
      [Unit]
      Description=Kest Benchmark Ready Signal
      After=multi-user.target

      [Service]
      Type=oneshot
      ExecStart=/usr/local/sbin/kest-bench-ready.sh

      [Install]
      WantedBy=multi-user.target
runcmd:
  - systemctl daemon-reload
  - systemctl enable kest-bench-ready.service
  - touch /etc/cloud/cloud-init.disabled
  - sync
  - sh -c 'echo UBUNTU_PROVISION_COMPLETE > /dev/ttyS0'
  - systemctl poweroff
"""


# ---------------------------------------------------------------------------
# Pure-Python ISO 9660 + Rock Ridge `CIDATA` NoCloud seed generator
# ---------------------------------------------------------------------------


def _both16(value: int) -> bytes:
    return struct.pack("<H", value) + struct.pack(">H", value)


def _both32(value: int) -> bytes:
    return struct.pack("<I", value) + struct.pack(">I", value)


def _rr_px(mode: int, nlink: int, ino: int) -> bytes:
    return b"PX" + bytes((44, 1)) + _both32(mode) + _both32(nlink) + _both32(0) + _both32(0) + _both32(ino)


def _rr_er() -> bytes:
    ext_id = b"RRIP_1991A"
    ext_des = b"THE ROCK RIDGE INTERCHANGE PROTOCOL"
    ext_src = b"POSIX"
    hdr = bytes((8 + len(ext_id) + len(ext_des) + len(ext_src), 1, len(ext_id), len(ext_des), len(ext_src), 1))
    return b"ER" + hdr + ext_id + ext_des + ext_src


def _iso_dir_record(
    ident: bytes, lba: int, size: int, flags: int, system_use: bytes = b""
) -> bytes:
    body = bytearray([0])  # Extended attribute record length
    body.extend(_both32(lba))
    body.extend(_both32(size))
    body.extend(bytes((126, 1, 1, 0, 0, 0, 0)))  # 2026-01-01 00:00:00 UTC
    body.append(flags)
    body.append(0)  # File unit size
    body.append(0)  # Interleave gap size
    body.extend(_both16(1))  # Volume sequence number
    body.append(len(ident))
    body.extend(ident)
    if len(ident) % 2 == 0:
        body.append(0)
    body.extend(system_use)
    if (len(body) + 1) % 2 != 0:
        body.append(0)
    rec_len = len(body) + 1
    if rec_len > 255:
        raise ValueError(f"ISO 9660 directory record exceeds 255 bytes ({rec_len})")
    return bytes((rec_len,)) + bytes(body)


def _iso9660_level1_ident(name: str) -> bytes:
    cleaned = re.sub(r"[^A-Z0-9_.]", "_", name.upper())
    return (cleaned + ";1").encode("ascii")


def build_cidata_iso(files: dict[str, bytes], *, volume_id: str = "CIDATA") -> bytes:
    """Build a standards-compliant ECMA-119 / Rock Ridge ISO 9660 image for NoCloud."""
    if not volume_id or len(volume_id) > 32 or not volume_id.isascii():
        raise ValueError(f"invalid ISO volume_id: {volume_id!r}")
    if not files:
        raise ValueError("build_cidata_iso requires at least one file")

    ordered: list[tuple[bytes, str, bytes]] = []
    seen_idents: set[bytes] = set()
    for name, data in files.items():
        if not name or "/" in name or "\\" in name or "\x00" in name or not name.isascii():
            raise ValueError(f"invalid ISO filename: {name!r}")
        if name in (".", "..") or len(name) > 64:
            raise ValueError(f"invalid ISO filename: {name!r}")
        iso_ident = _iso9660_level1_ident(name)
        if iso_ident in seen_idents:
            raise ValueError(f"colliding ISO 9660 identifier for {name!r}: {iso_ident!r}")
        seen_idents.add(iso_ident)
        ordered.append((iso_ident, name, data))
    ordered.sort(key=lambda item: item[0])

    root_lba = 20
    next_lba = 21
    data_sectors: list[bytes] = []
    dir_entries = bytearray()
    # Root "." with standards-compliant SUSP SP + Rock Ridge PX + ER (RRIP_1991A), and ".." with PX.
    root_su = b"SP\x07\x01\xbe\xef\x00" + _rr_px(0o040555, 2, 1) + _rr_er()
    dir_entries.extend(_iso_dir_record(b"\x00", root_lba, ISO_SECTOR_SIZE, 0x02, root_su))
    dir_entries.extend(_iso_dir_record(b"\x01", root_lba, ISO_SECTOR_SIZE, 0x02, _rr_px(0o040555, 2, 1)))

    for ino, (iso_ident, orig_name, payload) in enumerate(ordered, start=2):
        n_sectors = max(1, (len(payload) + ISO_SECTOR_SIZE - 1) // ISO_SECTOR_SIZE)
        nm_bytes = orig_name.encode("ascii")
        rr_su = _rr_px(0o100444, 1, ino) + b"NM" + bytes((5 + len(nm_bytes), 1, 0)) + nm_bytes
        dir_entries.extend(_iso_dir_record(iso_ident, next_lba, len(payload), 0x00, rr_su))
        data_sectors.append(payload.ljust(n_sectors * ISO_SECTOR_SIZE, b"\x00"))
        next_lba += n_sectors

    if len(dir_entries) > ISO_SECTOR_SIZE:
        raise ValueError("root directory exceeds one 2048-byte ISO sector")
    root_sector = bytes(dir_entries).ljust(ISO_SECTOR_SIZE, b"\x00")
    total_sectors = max(ISO_MIN_SECTORS, next_lba)
    pad_tail = b"\x00" * ((total_sectors - next_lba) * ISO_SECTOR_SIZE)

    pvd = bytearray(ISO_SECTOR_SIZE)
    pvd[0] = 0x01
    pvd[1:6] = b"CD001"
    pvd[6] = 0x01
    pvd[8:40] = b"LINUX".ljust(32, b" ")
    pvd[40:72] = volume_id.encode("ascii").ljust(32, b" ")
    pvd[80:88] = _both32(total_sectors)
    pvd[120:124] = _both16(1)
    pvd[124:128] = _both16(1)
    pvd[128:132] = _both16(ISO_SECTOR_SIZE)
    pvd[132:140] = _both32(10)
    pvd[140:144] = struct.pack("<I", 18)
    pvd[148:152] = struct.pack(">I", 19)
    pvd[156:190] = _iso_dir_record(b"\x00", root_lba, ISO_SECTOR_SIZE, 0x02)
    pvd[190:813] = b" " * (813 - 190)
    pvd[813:830] = b"2026010100000000\x00"
    pvd[830:847] = b"2026010100000000\x00"
    pvd[847:864] = b"0000000000000000\x00"
    pvd[864:881] = b"2026010100000000\x00"
    pvd[881] = 0x01

    vdst = bytearray(ISO_SECTOR_SIZE)
    vdst[0] = 0xFF
    vdst[1:6] = b"CD001"
    vdst[6] = 0x01

    pt_l = struct.pack("<BBIHBB", 1, 0, root_lba, 1, 0, 0).ljust(ISO_SECTOR_SIZE, b"\x00")
    pt_m = struct.pack(">BBIHBB", 1, 0, root_lba, 1, 0, 0).ljust(ISO_SECTOR_SIZE, b"\x00")
    return b"".join(
        (b"\x00" * (16 * ISO_SECTOR_SIZE), bytes(pvd), bytes(vdst), pt_l, pt_m, root_sector, *data_sectors, pad_tail)
    )


# ---------------------------------------------------------------------------
# Lockfile validation, HTTPS-only redirects & content-addressed rival cache
# ---------------------------------------------------------------------------


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def validate_image_url(url: str, *, allow_insecure_http: bool = False) -> str:
    parsed = urllib.parse.urlsplit(url)
    allowed_schemes = ("https", "http") if allow_insecure_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise ValueError(
            f"ubuntu.url must use {'/'.join(allowed_schemes)}:// with a valid host, got {url!r}"
        )
    if parsed.query or parsed.fragment:
        raise ValueError(f"ubuntu.url must not contain query or fragment components: {url!r}")
    decoded_path = urllib.parse.unquote(parsed.path)
    segments = [seg for seg in decoded_path.split("/") if seg]
    if any(seg in (".", "..") or "\\" in seg for seg in segments):
        raise ValueError(f"ubuntu.url path contains traversal segment: {url!r}")
    raw_name = parsed.path.rsplit("/", 1)[-1]
    if (
        not raw_name
        or raw_name in (".", "..")
        or not re.fullmatch(r"[A-Za-z0-9._-]+", raw_name)
    ):
        raise ValueError(f"invalid image filename derived from URL {url!r}: {raw_name!r}")
    return raw_name


class _HttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce HTTPS (or allowed scheme in tests) on every HTTP redirect target."""

    def __init__(self, *, allow_insecure_http: bool = False) -> None:
        super().__init__()
        self._allowed = ("https", "http") if allow_insecure_http else ("https",)

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        parsed = urllib.parse.urlsplit(resolved)
        if parsed.scheme not in self._allowed or not parsed.netloc:
            raise ValueError(
                f"refusing redirect to non-{'/'.join(self._allowed)} URL: {resolved!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def load_ubuntu_lock(
    lock_path: Path = UBUNTU_LOCK_PATH, *, allow_insecure_http: bool = False
) -> dict[str, str]:
    if not lock_path.is_file():
        raise FileNotFoundError(f"missing ubuntu lockfile: {lock_path}")
    raw = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    tbl = raw.get("ubuntu")
    if not isinstance(tbl, dict):
        raise ValueError(f"{lock_path} must define an [ubuntu] table")
    for field in ("release", "build", "arch", "url", "sha256"):
        if field not in tbl or not isinstance(tbl[field], str) or not tbl[field].strip():
            raise ValueError(f"{lock_path}: missing or invalid ubuntu.{field}")
    arch = tbl["arch"].strip()
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(
            f"{lock_path}: unsupported ubuntu.arch {arch!r} (supported: {sorted(SUPPORTED_ARCHES)})"
        )
    url = tbl["url"].strip()
    validate_image_url(url, allow_insecure_http=allow_insecure_http)
    sha = tbl["sha256"].strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError(f"{lock_path}: ubuntu.sha256 must be 64 hex chars, got {sha!r}")
    return {
        "release": tbl["release"].strip(),
        "build": tbl["build"].strip(),
        "arch": arch,
        "url": url,
        "sha256": sha,
    }


def rivals_cache_root() -> Path:
    return tier2.global_cache_root() / "rivals"


def compute_rival_hash(
    lock: dict[str, str],
    *,
    meta_data: str = UBUNTU_META_DATA,
    user_data: str = UBUNTU_USER_DATA,
) -> str:
    payload = {
        "schema": RIVAL_SCHEMA_VERSION,
        "lock": {
            "release": lock["release"],
            "build": lock["build"],
            "arch": lock["arch"],
            "url": lock["url"],
            "sha256": lock["sha256"],
        },
        "meta_data_sha256": hashlib.sha256(meta_data.encode("utf-8")).hexdigest(),
        "user_data_sha256": hashlib.sha256(user_data.encode("utf-8")).hexdigest(),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]


def _download_target_and_lock(lock: dict[str, str], rivals_root: Path, *, allow_insecure_http: bool = False) -> tuple[Path, Path]:
    filename = validate_image_url(lock["url"], allow_insecure_http=allow_insecure_http)
    expected_sha = lock["sha256"]
    keyed_name = f"{expected_sha}-{filename}"
    return (
        rivals_root / "downloads" / keyed_name,
        rivals_root / ".locks" / f"download-{keyed_name}.lock",
    )


def ensure_ubuntu_download(
    lock: dict[str, str],
    rivals_root: Path,
    *,
    allow_insecure_http: bool = False,
) -> tuple[Path, bool]:
    """Download & SHA-256-verify pinned Ubuntu image keyed by `<sha256>-<filename>` under `flock`."""
    downloads_dir = rivals_root / "downloads"
    locks_dir = rivals_root / ".locks"
    downloads_dir.mkdir(parents=True, exist_ok=True)
    locks_dir.mkdir(parents=True, exist_ok=True)

    url = lock["url"]
    expected_sha = lock["sha256"]
    target, lock_file = _download_target_and_lock(lock, rivals_root, allow_insecure_http=allow_insecure_http)

    # Fast shared-lock read path for concurrent readers.
    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
        if target.is_file() and sha256_file(target) == expected_sha:
            return target, True

    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if target.is_file():
            actual = sha256_file(target)
            if actual == expected_sha:
                return target, True
            print(
                f"[kest-bench] warning: cached download {target.name} failed SHA-256 "
                f"(expected {expected_sha}, got {actual}); re-downloading",
                file=sys.stderr,
            )
            target.unlink(missing_ok=True)

        part_path = downloads_dir / f".{target.name}.part.{os.getpid()}"
        opener = urllib.request.build_opener(_HttpsRedirectHandler(allow_insecure_http=allow_insecure_http))
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kest-bench/2"})
            hasher = hashlib.sha256()
            with opener.open(req, timeout=120) as resp, part_path.open("wb") as out:
                while chunk := resp.read(1024 * 1024):
                    out.write(chunk)
                    hasher.update(chunk)
            actual = hasher.hexdigest()
            if actual != expected_sha:
                raise RuntimeError(
                    f"SHA-256 mismatch for {url}: expected {expected_sha}, got {actual}"
                )
            os.replace(part_path, target)
        except urllib.error.HTTPError as exc:
            part_path.unlink(missing_ok=True)
            code, reason = exc.code, exc.reason
            exc.close()
            raise RuntimeError(f"HTTP {code} downloading {url}: {reason}") from None
        except BaseException:
            part_path.unlink(missing_ok=True)
            raise
    return target, False


@dataclass(frozen=True)
class RivalImageInfo:
    rival_hash: str
    artifact_dir: Path
    base_qcow2: Path
    meta_path: Path
    lock_file: Path
    cache_hit: bool
    source_bytes: int
    base_qcow2_bytes: int
    base_qcow2_sha256: str
    virtual_bytes: int
    actual_bytes: int
    provision_ms: float | None
    lock: dict[str, str]


def _qemu_img_info(img_path: Path) -> dict[str, Any]:
    proc = common.run(["qemu-img", "info", "--output=json", str(img_path)])
    if proc.returncode != 0:
        raise RuntimeError(f"qemu-img info failed for {img_path}: {(proc.stderr or proc.stdout).strip()}")
    return json.loads(proc.stdout)


def _validate_cached_rival(
    *,
    artifact_dir: Path,
    lock_file: Path,
    rhash: str,
    lock: dict[str, str],
) -> RivalImageInfo | None:
    """Validate cached `base.qcow2` + `meta.json` including full `base_qcow2_sha256` integrity."""
    base_qcow2 = artifact_dir / "base.qcow2"
    meta_path = artifact_dir / "meta.json"
    if not (base_qcow2.is_file() and meta_path.is_file()):
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[kest-bench] warning: unreadable rival metadata in {artifact_dir} ({exc}); re-provisioning",
            file=sys.stderr,
        )
        return None
    if not isinstance(meta, dict):
        print(f"[kest-bench] warning: invalid rival metadata in {artifact_dir}; re-provisioning", file=sys.stderr)
        return None
    if (
        meta.get("schema") != RIVAL_SCHEMA_VERSION
        or meta.get("rival_hash") != rhash
        or meta.get("source_sha256") != lock["sha256"]
        or meta.get("base_qcow2_bytes") != base_qcow2.stat().st_size
    ):
        print(f"[kest-bench] warning: rival metadata mismatch in {artifact_dir}; re-provisioning", file=sys.stderr)
        return None
    expected_base_sha = meta.get("base_qcow2_sha256")
    if not isinstance(expected_base_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", expected_base_sha):
        print(f"[kest-bench] warning: missing base_qcow2_sha256 in {artifact_dir}; re-provisioning", file=sys.stderr)
        return None
    actual_base_sha = sha256_file(base_qcow2)
    if actual_base_sha != expected_base_sha:
        print(
            f"[kest-bench] warning: cached base.qcow2 SHA-256 mismatch in {artifact_dir} "
            f"(expected {expected_base_sha}, got {actual_base_sha}); re-provisioning",
            file=sys.stderr,
        )
        return None
    return RivalImageInfo(
        rival_hash=rhash,
        artifact_dir=artifact_dir,
        base_qcow2=base_qcow2,
        meta_path=meta_path,
        lock_file=lock_file,
        cache_hit=True,
        source_bytes=int(meta["source_bytes"]),
        base_qcow2_bytes=int(meta["base_qcow2_bytes"]),
        base_qcow2_sha256=actual_base_sha,
        virtual_bytes=int(meta["virtual_bytes"]),
        actual_bytes=int(meta["actual_bytes"]),
        provision_ms=float(meta["provision_ms"]) if meta.get("provision_ms") is not None else None,
        lock=lock,
    )


# ---------------------------------------------------------------------------
# Timestamped serial console, `/proc/<pid>/status` RSS sampler, KVM launcher
# ---------------------------------------------------------------------------


def sample_proc_memory_kb(pid: int) -> dict[str, int]:
    """Read `VmRSS`, `RssAnon`, `RssFile`, `RssShmem`, `VmSize` (KiB) from `/proc/<pid>/status`."""
    status_path = Path(f"/proc/{pid}/status")
    text = status_path.read_text(encoding="utf-8")
    wanted = {"VmRSS", "RssAnon", "RssFile", "RssShmem", "VmSize"}
    out: dict[str, int] = {}
    for line in text.splitlines():
        m = _PROC_STATUS_KB_RE.match(line)
        if m and m.group(1) in wanted:
            out[m.group(1)] = int(m.group(2))
    if "VmRSS" not in out:
        raise RuntimeError(f"VmRSS missing from {status_path}")
    return out


def bench_vm_config(*, kest_disk_kind: str = "EROFS") -> dict[str, Any]:
    return {
        "machine": "pc",
        "accel": "kvm",
        "cpu": "host",
        "smp": DEFAULT_BENCH_VM_SMP,
        "mem_mb": DEFAULT_BENCH_VM_MEM_MB,
        "nographic": True,
        "no_reboot": True,
        "devices": ["isa-serial", "rng-random:/dev/urandom", "virtio-rng-pci", "virtio-blk-pci"],
        "boot_paths": {
            "kest": KEST_BOOT_PATH_DESC.replace("EROFS", kest_disk_kind),
            "ubuntu": UBUNTU_BOOT_PATH_DESC,
        },
    }


def _bench_base_qemu_cmd(ser_sock: Path, qmp_sock: Path) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-machine", "pc,accel=kvm",
        "-cpu", "host",
        "-smp", str(DEFAULT_BENCH_VM_SMP),
        "-m", f"{DEFAULT_BENCH_VM_MEM_MB}M",
        "-nographic",
        "-no-reboot",
        "-monitor", "none",
        "-serial", "none",
        "-nic", "none",
        "-chardev", f"socket,id=ser0,path={ser_sock},server=off",
        "-device", "isa-serial,chardev=ser0",
        "-object", "rng-random,filename=/dev/urandom,id=rng0",
        "-device", "virtio-rng-pci,rng=rng0",
        "-qmp", f"unix:{qmp_sock},server=off",
    ]


class TimestampedSerial:
    """Non-blocking Unix serial console recording `(wall_ms, line)` at chunk arrival.

    Note on resolution: wall-clock timestamps are captured once per `recv(4096)`
    read from QEMU's isa-serial socket. Multiple lines coalesced in a single
    read share that chunk's arrival timestamp, while Linux `printk.time=1`
    provides per-line kernel monotonic timestamps.
    """

    def __init__(self, conn: socket.socket, t0: float) -> None:
        self._conn = conn
        self._conn.setblocking(False)
        self._t0 = t0
        self._transcript = bytearray()
        self._line_buf = bytearray()
        self._lines: list[tuple[float, str]] = []
        self.eof_seen = False

    def transcript(self) -> str:
        return self._transcript.decode("utf-8", errors="replace")

    def lines(self) -> list[tuple[float, str]]:
        return list(self._lines)

    def send_line(self, text: str) -> None:
        data = (text.rstrip("\r\n") + "\n").encode("utf-8")
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            _, writable, _ = select.select([], [self._conn], [], 5.0)
            if not writable:
                raise TimeoutError("timed out writing to serial socket")
            n = self._conn.send(view[sent:])
            if n == 0:
                raise BrokenPipeError("serial socket closed during write")
            sent += n

    def _finish_eof(self) -> None:
        self.eof_seen = True
        if self._line_buf:
            now_ms = (time.perf_counter() - self._t0) * 1000.0
            line = bytes(self._line_buf).rstrip(b"\r").decode("utf-8", errors="replace")
            self._lines.append((round(now_ms, 3), line))
            self._line_buf.clear()

    def _ingest(self, chunk: bytes, now_ms: float) -> None:
        self._transcript.extend(chunk)
        self._line_buf.extend(chunk)
        while (nl := self._line_buf.find(b"\n")) != -1:
            raw_line = bytes(self._line_buf[:nl])
            del self._line_buf[: nl + 1]
            self._lines.append((round(now_ms, 3), raw_line.rstrip(b"\r").decode("utf-8", errors="replace")))

    def poll_once(self, wait_s: float = 0.05) -> bool:
        if self.eof_seen or self._conn.fileno() < 0:
            return False
        try:
            ready, _, _ = select.select([self._conn], [], [], max(0.0, wait_s))
        except (OSError, ValueError):
            return False
        if not ready:
            return False
        try:
            chunk = self._conn.recv(4096)
        except (ConnectionResetError, BrokenPipeError):
            self._finish_eof()
            return False
        except (OSError, ValueError):
            return False
        if not chunk:
            self._finish_eof()
            return False
        now_ms = (time.perf_counter() - self._t0) * 1000.0
        self._ingest(chunk, now_ms)
        return True

    def drain_buffered(self) -> None:
        while self.poll_once(0.0):
            pass

    def drain_to_eof(self, *, timeout_s: float = 3.0, raise_on_timeout: bool = True) -> None:
        deadline = time.perf_counter() + timeout_s
        while not self.eof_seen and time.perf_counter() < deadline:
            self.poll_once(min(0.02, max(0.0, deadline - time.perf_counter())))
        if not self.eof_seen and raise_on_timeout:
            raise TimeoutError(f"timed out after {timeout_s:.1f}s draining serial console to EOF")

    def wait_for_line(
        self,
        predicate: Callable[[str], bool],
        *,
        timeout_s: float,
        proc: subprocess.Popen[bytes],
    ) -> tuple[float, str]:
        deadline = time.perf_counter() + timeout_s
        idx = 0
        while True:
            while idx < len(self._lines):
                wall_ms, line = self._lines[idx]
                idx += 1
                if found := tier2.detect_kernel_failures(line):
                    self.drain_buffered()
                    raise tier2.KernelCrashError(
                        f"kernel failure detected: {', '.join(found)}",
                        matched_patterns=found,
                        serial_text=self.transcript(),
                    )
                if predicate(line):
                    return wall_ms, line
            if self.eof_seen or proc.poll() is not None:
                self.drain_to_eof(timeout_s=0.5, raise_on_timeout=False)
                text = self.transcript()
                if found := tier2.detect_kernel_failures(text):
                    raise tier2.KernelCrashError(
                        f"kernel failure detected: {', '.join(found)}",
                        matched_patterns=found,
                        serial_text=text,
                    )
                raise RuntimeError(
                    f"VM exited prematurely (rc={proc.poll()}) before ready marker\n--- serial tail ---\n{text[-1500:]}"
                )
            rem = deadline - time.perf_counter()
            if rem <= 0:
                self.drain_buffered()
                text = self.transcript()
                if found := tier2.detect_kernel_failures(text):
                    raise tier2.KernelCrashError(
                        f"kernel failure detected: {', '.join(found)}",
                        matched_patterns=found,
                        serial_text=text,
                    )
                raise TimeoutError(
                    f"timed out after {timeout_s:.1f}s waiting for guest marker\n--- serial tail ---\n{text[-1500:]}"
                )
            self.poll_once(min(0.02, rem))

    def close(self) -> None:
        self._conn.close()


def _shutdown_and_verify_vm(
    proc: subprocess.Popen[bytes],
    serial: TimestampedSerial,
    qmp: tier2.QmpClient,
    cmd: list[str],
    *,
    label: str,
    quit_timeout_s: float = 10.0,
) -> str:
    """Cleanly stop VM via QMP, require rc==0 and full EOF drain, and scan complete serial transcript."""
    try:
        qmp.command("quit")
    except Exception as exc:
        stderr_text = tier2._terminate_qemu_process(proc)
        serial.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
        full_text = serial.transcript()
        if found := tier2.detect_kernel_failures(full_text):
            raise tier2.KernelCrashError(
                f"{label} kernel failure on QMP quit: {', '.join(found)}",
                matched_patterns=found,
                serial_text=full_text,
                qemu_cmd=cmd,
                stderr_text=stderr_text,
            ) from exc
        raise RuntimeError(f"{label} QMP quit failed: {exc}") from exc

    try:
        rc = proc.wait(timeout=quit_timeout_s)
    except subprocess.TimeoutExpired as exc:
        stderr_text = tier2._terminate_qemu_process(proc)
        serial.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
        raise TimeoutError(f"{label} QEMU did not exit within {quit_timeout_s:.1f}s after QMP quit: {stderr_text}") from exc

    serial.drain_to_eof(timeout_s=3.0, raise_on_timeout=True)
    stderr_text = tier2._terminate_qemu_process(proc)
    full_text = serial.transcript()
    if found := tier2.detect_kernel_failures(full_text):
        raise tier2.KernelCrashError(
            f"{label} kernel failure detected: {', '.join(found)}",
            matched_patterns=found,
            serial_text=full_text,
            qemu_cmd=cmd,
            stderr_text=stderr_text,
        )
    if rc != 0:
        raise RuntimeError(f"{label} QEMU exited with non-zero status {rc}: {stderr_text.strip()}")
    return full_text


def _launch_bench_vm(
    stack: contextlib.ExitStack,
    extra_args: Sequence[str],
    *,
    prefix: str = "kest-bench-",
    timeout_s: float = 15.0,
) -> tuple[subprocess.Popen[bytes], TimestampedSerial, tier2.QmpClient, list[str], float]:
    td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=prefix, dir="/tmp")))
    ser_sock, qmp_sock = td_path / "ser.sock", td_path / "qmp.sock"
    cmd = _bench_base_qemu_cmd(ser_sock, qmp_sock) + list(extra_args)
    ser_srv = tier2._bind_unix_listener(ser_sock, timeout_s=timeout_s)
    qmp_srv = tier2._bind_unix_listener(qmp_sock, timeout_s=timeout_s)
    try:
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stack.callback(tier2._terminate_qemu_process, proc)

        ser_conn, _ = ser_srv.accept()
        serial = TimestampedSerial(ser_conn, t0)
        stack.callback(serial.close)

        qmp_conn, _ = qmp_srv.accept()
        stack.callback(qmp_conn.close)
    finally:
        ser_srv.close()
        qmp_srv.close()

    qmp = tier2.QmpClient(qmp_conn, timeout_s=timeout_s)
    stack.callback(qmp.close)
    return proc, serial, qmp, cmd, t0


def ensure_rival_image(
    lock: dict[str, str],
    *,
    rivals_root: Path | None = None,
    slot_pool: tier2.MemorySlotPool | None = None,
    allow_insecure_http: bool = False,
    provision_timeout_s: float = 180.0,
) -> RivalImageInfo:
    """Ensure content-addressed, integrity-checked `base.qcow2` exists under `~/.cache/kest/rivals/<hash>/`."""
    root = rivals_root or rivals_cache_root()
    locks_dir = root / ".locks"
    locks_dir.mkdir(parents=True, exist_ok=True)

    rhash = compute_rival_hash(lock)
    artifact_dir = root / rhash
    lock_file = locks_dir / f"rival-{rhash}.lock"

    # Concurrent-reader-safe shared lock check first.
    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
        if (cached := _validate_cached_rival(artifact_dir=artifact_dir, lock_file=lock_file, rhash=rhash, lock=lock)) is not None:
            return cached

    # Cache miss or corruption: acquire exclusive lock (waits for all LOCK_SH readers to exit!).
    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if (cached := _validate_cached_rival(artifact_dir=artifact_dir, lock_file=lock_file, rhash=rhash, lock=lock)) is not None:
            return cached

        source_img, _ = ensure_ubuntu_download(lock, root, allow_insecure_http=allow_insecure_http)
        _, dl_lock_file = _download_target_and_lock(lock, root, allow_insecure_http=allow_insecure_http)
        pool = slot_pool or tier2.MemorySlotPool(
            max_slots=tier2.compute_slot_count(vm_mem_mb=DEFAULT_BENCH_VM_MEM_MB)
        )

        staging = Path(tempfile.mkdtemp(prefix=f".staging-{rhash}-", dir=str(root)))
        try:
            staged_qcow2 = staging / "base.qcow2"
            with dl_lock_file.open("a+") as dlf:
                fcntl.flock(dlf.fileno(), fcntl.LOCK_SH)
                source_bytes = source_img.stat().st_size
                shutil.copyfile(source_img, staged_qcow2)
            staged_sha = sha256_file(staged_qcow2)
            if staged_sha != lock["sha256"]:
                raise RuntimeError(
                    f"staged Ubuntu image SHA-256 mismatch (expected {lock['sha256']}, got {staged_sha})"
                )

            seed_iso = staging / "seed.iso"
            seed_iso.write_bytes(
                build_cidata_iso(
                    {
                        "meta-data": UBUNTU_META_DATA.encode("utf-8"),
                        "user-data": UBUNTU_USER_DATA.encode("utf-8"),
                    },
                    volume_id="CIDATA",
                )
            )

            t_prov = time.perf_counter()
            with contextlib.ExitStack() as stack:
                stack.enter_context(pool.acquire())
                extra = [
                    "-drive", f"id=hd0,file={staged_qcow2},if=none,format=qcow2",
                    "-device", "virtio-blk-pci,drive=hd0",
                    "-drive", f"id=cidata,file={seed_iso},if=none,format=raw,readonly=on",
                    "-device", "virtio-blk-pci,drive=cidata",
                ]
                proc, serial, _qmp, cmd, _t0 = _launch_bench_vm(
                    stack, extra, prefix="kest-ubuntu-prov-", timeout_s=30.0
                )
                serial.wait_for_line(
                    lambda ln: _UBUNTU_PROVISION_RE.match(ln.strip()) is not None,
                    timeout_s=provision_timeout_s,
                    proc=proc,
                )
                # Wait for clean `systemctl poweroff` so ext4 unmounts cleanly.
                deadline = time.perf_counter() + 45.0
                while proc.poll() is None and time.perf_counter() < deadline:
                    serial.poll_once(0.05)
                if proc.poll() is None:
                    raise TimeoutError("Ubuntu provisioning VM did not power off cleanly after UBUNTU_PROVISION_COMPLETE")
                rc = proc.wait(timeout=5.0)
                serial.drain_to_eof(timeout_s=3.0, raise_on_timeout=True)
                stderr_text = tier2._terminate_qemu_process(proc)
                full_text = serial.transcript()
                if found := tier2.detect_kernel_failures(full_text):
                    raise tier2.KernelCrashError(
                        f"Ubuntu provisioning kernel failure: {', '.join(found)}",
                        matched_patterns=found,
                        serial_text=full_text,
                        qemu_cmd=cmd,
                        stderr_text=stderr_text,
                    )
                if rc != 0:
                    raise RuntimeError(f"Ubuntu provisioning QEMU exited {rc}: {stderr_text.strip()}")
            provision_ms = round((time.perf_counter() - t_prov) * 1000.0, 2)

            seed_iso.unlink(missing_ok=True)
            img_info = _qemu_img_info(staged_qcow2)
            base_bytes = staged_qcow2.stat().st_size
            base_sha = sha256_file(staged_qcow2)
            virtual_bytes = int(img_info.get("virtual-size", 0))
            actual_bytes = int(img_info.get("actual-size", base_bytes))
            staged_qcow2.chmod(0o444)

            meta = {
                "schema": RIVAL_SCHEMA_VERSION,
                "rival_hash": rhash,
                "release": lock["release"],
                "build": lock["build"],
                "arch": lock["arch"],
                "source_url": lock["url"],
                "source_sha256": lock["sha256"],
                "source_bytes": source_bytes,
                "base_qcow2_bytes": base_bytes,
                "base_qcow2_sha256": base_sha,
                "virtual_bytes": virtual_bytes,
                "actual_bytes": actual_bytes,
                "provision_ms": provision_ms,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            tier2.atomic_write_text(staging / "meta.json", json.dumps(meta, indent=2, sort_keys=True) + "\n")

            # Safe under LOCK_EX: no concurrent reader holds LOCK_SH on this rival hash.
            if artifact_dir.exists():
                shutil.rmtree(artifact_dir)
            os.replace(staging, artifact_dir)
            return RivalImageInfo(
                rival_hash=rhash,
                artifact_dir=artifact_dir,
                base_qcow2=artifact_dir / "base.qcow2",
                meta_path=artifact_dir / "meta.json",
                lock_file=lock_file,
                cache_hit=False,
                source_bytes=source_bytes,
                base_qcow2_bytes=base_bytes,
                base_qcow2_sha256=base_sha,
                virtual_bytes=virtual_bytes,
                actual_bytes=actual_bytes,
                provision_ms=provision_ms,
                lock=lock,
            )
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise


# ---------------------------------------------------------------------------
# Live KVM benchmark runners (Kest & Ubuntu 24.04 on identical KVM hardware)
# ---------------------------------------------------------------------------


def run_kest_cold_boot(
    vmlinuz: Path,
    initrd: Path,
    slot_pool: tier2.MemorySlotPool,
    *,
    disk_path: Path | None = None,
    append: str = KEST_BENCH_APPEND,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Run one Kest cold boot under identical KVM hardware (including virtio-blk) and sample RSS."""
    with contextlib.ExitStack() as stack:
        stack.enter_context(slot_pool.acquire())
        extra = [
            "-kernel", str(vmlinuz),
            "-initrd", str(initrd),
            "-append", append,
        ]
        if disk_path is not None:
            extra.extend(
                [
                    "-drive", f"id=hd0,file={disk_path},if=none,format=raw,readonly=on",
                    "-device", "virtio-blk-pci,drive=hd0",
                ]
            )
        proc, serial, qmp, cmd, _t0 = _launch_bench_vm(stack, extra, prefix="kest-boot-")
        ready_wall_ms, _ = serial.wait_for_line(
            lambda ln: _KEST_READY_RE.match(ln.strip()) is not None,
            timeout_s=timeout_s,
            proc=proc,
        )
        mem_kb = sample_proc_memory_kb(proc.pid)
        full_text = _shutdown_and_verify_vm(proc, serial, qmp, cmd, label="Kest")
        lines = serial.lines()
        guest_total_mb: float | None = None
        guest_used_mb: float | None = None
        for _ts, ln in lines:
            m = _KEST_MEMINFO_RE.search(_ANSI_ESC_RE.sub("", ln).strip())
            if m is not None:
                guest_total_mb = round(int(m.group(1)) / 1024.0, 2)
                guest_used_mb = round(int(m.group(3)) / 1024.0, 2)
                break
        return {
            "boot_ms": round(ready_wall_ms, 2),
            "host_rss_mb": round(mem_kb["VmRSS"] / 1024.0, 2),
            "host_rss_anon_mb": round(mem_kb.get("RssAnon", 0) / 1024.0, 2),
            "guest_mem_total_mb": guest_total_mb,
            "guest_mem_used_mb": guest_used_mb,
            "lines": lines,
            "serial_text": full_text,
        }


def run_kest_desktop_bench(
    root: Path,
    vmlinuz: Path,
    slot_pool: tier2.MemorySlotPool,
    *,
    frames: int = 60,
    timeout_s: float = 30.0,
) -> dict[str, Any]:
    """Boot Kest desktop in KVM (virtio-gpu-pci) and measure cold boot + p50/p95/p99 frame latency."""
    desktop_bin, _ = tier2.build_kest_desktop(root)
    cache_dir = tier2.workspace_cache_root(root)
    desktop_initrd = tier2.pack_initrd(desktop_bin, cache_dir / "initrds", compress="zstd")
    with contextlib.ExitStack() as stack:
        stack.enter_context(slot_pool.acquire())
        extra = [
            "-kernel", str(vmlinuz),
            "-initrd", str(desktop_initrd["path"]),
            "-append", KEST_BENCH_APPEND,
            "-device", "virtio-gpu-pci",
        ]
        proc, serial, qmp, cmd, _t0 = _launch_bench_vm(stack, extra, prefix="kest-desktop-bench-")
        ready_wall_ms, _ = serial.wait_for_line(
            lambda ln: _KEST_DESKTOP_READY_RE.search(_ANSI_ESC_RE.sub("", ln).strip()) is not None,
            timeout_s=timeout_s,
            proc=proc,
        )
        serial.wait_for_line(
            lambda ln: _KEST_READY_RE.match(ln.strip()) is not None,
            timeout_s=timeout_s,
            proc=proc,
        )
        mem_kb = sample_proc_memory_kb(proc.pid)
        serial.send_line(f"BENCH_FRAMES {frames}")
        _, bench_line = serial.wait_for_line(
            lambda ln: _BENCH_FRAMES_RE.match(ln.strip()) is not None
            or ln.strip().startswith("ERR bench:"),
            timeout_s=timeout_s,
            proc=proc,
        )
        m = _BENCH_FRAMES_RE.match(bench_line.strip())
        if m is None:
            raise RuntimeError(f"Kest desktop frame benchmark failed: {bench_line.strip()}")

        serial.send_line("BENCH_CORE 200")
        _, core_line = serial.wait_for_line(
            lambda ln: _BENCH_CORE_RE.match(ln.strip()) is not None
            or ln.strip().startswith("ERR bench:"),
            timeout_s=timeout_s,
            proc=proc,
        )
        cm = _BENCH_CORE_RE.match(core_line.strip())
        if cm is None:
            raise RuntimeError(f"Kest core latency benchmark failed: {core_line.strip()}")

        serial.send_line("BENCH_SCX")
        _, scx_line = serial.wait_for_line(
            lambda ln: _BENCH_SCX_RE.match(ln.strip()) is not None
            or ln.strip().startswith("ERR bench:")
            or ln.strip().startswith("ERR scx:"),
            timeout_s=timeout_s,
            proc=proc,
        )
        sm = _BENCH_SCX_RE.match(scx_line.strip())
        if sm is None or sm.group(1) != "enabled:kest_scx":
            raise RuntimeError(f"Kest sched_ext benchmark failed: {scx_line.strip()}")
        _shutdown_and_verify_vm(proc, serial, qmp, cmd, label="KestDesktop")
        return {
            "desktop_boot_ms": round(ready_wall_ms, 2),
            "host_rss_mb": round(mem_kb["VmRSS"] / 1024.0, 2),
            "frames": int(m.group(1)),
            "p50_us": int(m.group(2)),
            "p95_us": int(m.group(3)),
            "p99_us": int(m.group(4)),
            "max_us": int(m.group(5)),
            "theme_switch_us": int(m.group(6)),
            "raster_p50_us": int(m.group(7)) if m.group(7) is not None else None,
            "raster_p99_us": int(m.group(8)) if m.group(8) is not None else None,
            "damage_p50_us": int(m.group(9)) if m.group(9) is not None else None,
            "core": {
                "ipc_iters": int(cm.group(1)),
                "ipc_p50_ns": int(cm.group(2)),
                "ipc_p99_ns": int(cm.group(3)),
                "state_iters": int(cm.group(4)),
                "state_p50_us": int(cm.group(5)),
                "state_p99_us": int(cm.group(6)),
                "sched_jitter_p50_us": int(cm.group(7)),
                "sched_jitter_p99_us": int(cm.group(8)),
                "sched_ext": cm.group(9),
            },
            "scx": {
                "sched_ext": sm.group(1),
                "eevdf_p50_us": int(sm.group(2)),
                "eevdf_p99_us": int(sm.group(3)),
                "scx_p50_us": int(sm.group(4)),
                "scx_p99_us": int(sm.group(5)),
            },
        }


def run_ubuntu_cold_boot(
    base_qcow2: Path,
    slot_pool: tier2.MemorySlotPool,
    *,
    lock_file: Path | None = None,
    expected_sha256: str | None = None,
    timeout_s: float = 90.0,
) -> dict[str, Any]:
    """Run one Ubuntu 24.04 cold boot on a fresh ephemeral overlay under LOCK_SH and full health checks."""
    with contextlib.ExitStack() as stack:
        if lock_file is not None:
            lf = stack.enter_context(lock_file.open("a+"))
            fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
        if expected_sha256 is not None:
            actual_sha = sha256_file(base_qcow2)
            if actual_sha != expected_sha256:
                raise RuntimeError(
                    f"Ubuntu base.qcow2 SHA-256 changed under execution lock "
                    f"(expected {expected_sha256}, got {actual_sha})"
                )

        overlay_dir = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kest-ubuntu-run-", dir="/tmp")))
        overlay_qcow2 = overlay_dir / "run.qcow2"
        create_proc = common.run(
            ["qemu-img", "create", "-f", "qcow2", "-b", str(base_qcow2), "-F", "qcow2", str(overlay_qcow2)]
        )
        if create_proc.returncode != 0:
            raise RuntimeError(
                f"qemu-img create overlay failed: {(create_proc.stderr or create_proc.stdout).strip()}"
            )

        stack.enter_context(slot_pool.acquire())
        extra = [
            "-drive", f"id=hd0,file={overlay_qcow2},if=none,format=qcow2",
            "-device", "virtio-blk-pci,drive=hd0",
        ]
        proc, serial, qmp, cmd, _t0 = _launch_bench_vm(stack, extra, prefix="kest-ubuntu-boot-")
        ready_wall_ms, ready_line = serial.wait_for_line(
            lambda ln: _UBUNTU_READY_RE.match(ln.strip()) is not None,
            timeout_s=timeout_s,
            proc=proc,
        )
        mem_kb = sample_proc_memory_kb(proc.pid)
        m = _UBUNTU_READY_RE.match(ready_line.strip())
        assert m is not None
        guest_total_kb = int(m.group(1))
        guest_avail_kb = int(m.group(2))
        guest_used_kb = int(m.group(3))
        guest_uptime_ms = int(m.group(4))

        _shutdown_and_verify_vm(proc, serial, qmp, cmd, label="Ubuntu 24.04")
        return {
            "boot_ms": round(ready_wall_ms, 2),
            "kernel_uptime_ms": float(guest_uptime_ms),
            "host_rss_mb": round(mem_kb["VmRSS"] / 1024.0, 2),
            "host_rss_anon_mb": round(mem_kb.get("RssAnon", 0) / 1024.0, 2),
            "guest_mem_total_mb": round(guest_total_kb / 1024.0, 2),
            "guest_mem_avail_mb": round(guest_avail_kb / 1024.0, 2),
            "guest_mem_used_mb": round(guest_used_kb / 1024.0, 2),
        }


# ---------------------------------------------------------------------------
# Boot profiler (`./kest profile boot`)
# ---------------------------------------------------------------------------

# Authentic chronological stage markers matching Linux 6.18.71 boot sequence.
# No proxy substitutions (no 8250 serial under virtio_drivers, no devtmpfs under initramfs_unpack).
PROFILE_STAGE_SPECS: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("kernel_entry", (re.compile(r"Linux version\s+"),)),
    (
        "acpi_pci",
        (
            re.compile(r"ACPI:\s+Core revision"),
            re.compile(r"ACPI:\s+Interpreter enabled"),
            re.compile(r"PCI:\s+Using configuration type"),
            re.compile(r"PCI:\s+Probing PCI hardware"),
            re.compile(r"pci_bus 0000:00:"),
        ),
    ),
    (
        "initramfs_unpack",
        (
            re.compile(r"Unpacking initramfs"),
            re.compile(r"Trying to unpack rootfs image as initramfs"),
            re.compile(r"Freeing initrd memory"),
        ),
    ),
    (
        "virtio_drivers",
        (
            re.compile(r"\bvirtio_blk\b"),
            re.compile(r"\bvirtio_rng\b"),
            re.compile(r"\bvirtio[-_ ]pci\b"),
            re.compile(r"\bvirtio_net\b"),
            re.compile(r"\bvirtio\d+:"),
        ),
    ),
    ("pid1_exec", (re.compile(r"Run /init as init process"),)),
    ("pid1_ready", (_KEST_READY_RE,)),
)


def parse_printk_line(line: str) -> tuple[float | None, str]:
    """Return `(kernel_ms, message)` from a Linux `printk.time=1` line, or `(None, cleaned)`."""
    cleaned = _ANSI_ESC_RE.sub("", line)
    m = _PRINTK_RE.search(cleaned)
    if not m:
        return None, cleaned
    sec_s, frac_s, msg = m.group(1), m.group(2), m.group(3)
    return round(float(f"{sec_s}.{frac_s}") * 1000.0, 3), msg


def parse_boot_profile(timestamped_lines: Sequence[tuple[float, str]]) -> dict[str, Any]:
    """Extract chronological boot stages + non-negative deltas from `(wall_ms, line)` pairs.

    Wall-clock timestamps have serial chunk-arrival granularity; kernel timestamps
    are parsed from Linux `printk.time=1`. Fails hard on any kernel failure marker
    or missing `kernel_entry` / exact `KEST_INIT_READY` line.
    """
    full_text = "\n".join(line for _, line in timestamped_lines)
    if found := tier2.detect_kernel_failures(full_text):
        raise tier2.KernelCrashError(
            f"kernel failure detected in boot profile: {', '.join(found)}",
            matched_patterns=found,
            serial_text=full_text,
        )

    parsed_lines: list[tuple[float, float | None, str, str]] = []
    for wall_ms, raw_line in timestamped_lines:
        k_ms, msg = parse_printk_line(raw_line)
        parsed_lines.append((round(float(wall_ms), 2), k_ms, msg, raw_line))

    def find_earliest_from(
        patterns: Sequence[re.Pattern[str]], start_idx: int, *, match_stripped: bool = False
    ) -> tuple[int, tuple[float, float | None, str, str]] | None:
        for i in range(start_idx, len(parsed_lines)):
            candidate = parsed_lines[i][3].strip() if match_stripped else parsed_lines[i][3]
            for pat in patterns:
                if pat.search(candidate):
                    return i, parsed_lines[i]
        return None

    hits: dict[str, tuple[int, tuple[float, float | None, str, str]]] = {}
    cursor = 0
    for stage_name, patterns in PROFILE_STAGE_SPECS:
        hit = find_earliest_from(
            patterns,
            cursor,
            match_stripped=(stage_name == "pid1_ready"),
        )
        if hit is not None:
            hit_idx, entry = hit
            hits[stage_name] = (hit_idx, entry)
            cursor = hit_idx + 1

    if "kernel_entry" not in hits:
        raise RuntimeError("boot profile missing required Linux version (kernel_entry) line")
    if "pid1_ready" not in hits:
        raise RuntimeError("boot profile missing required exact KEST_INIT_READY marker")

    stages: list[dict[str, Any]] = [
        {
            "stage": "qemu_launch",
            "wall_ms": 0.0,
            "delta_wall_ms": 0.0,
            "kernel_ms": 0.0,
            "delta_kernel_ms": 0.0,
            "line": "qemu-system-x86_64 launch",
        }
    ]

    prev_wall = 0.0
    prev_kernel: float | None = 0.0
    for stage_name, _ in PROFILE_STAGE_SPECS:
        hit = hits.get(stage_name)
        if hit is None:
            stages.append(
                {
                    "stage": stage_name,
                    "wall_ms": None,
                    "delta_wall_ms": None,
                    "kernel_ms": None,
                    "delta_kernel_ms": None,
                    "line": None,
                }
            )
            continue
        _, (wall_ms, k_ms, _msg, raw_line) = hit
        delta_wall = round(max(0.0, wall_ms - prev_wall), 2)
        delta_kernel = (
            round(max(0.0, k_ms - prev_kernel), 3)
            if (k_ms is not None and prev_kernel is not None)
            else None
        )
        stages.append(
            {
                "stage": stage_name,
                "wall_ms": wall_ms,
                "delta_wall_ms": delta_wall,
                "kernel_ms": k_ms,
                "delta_kernel_ms": delta_kernel,
                "line": raw_line,
            }
        )
        prev_wall = max(prev_wall, wall_ms)
        if k_ms is not None:
            prev_kernel = max(prev_kernel, k_ms) if prev_kernel is not None else k_ms

    return {
        "total_boot_ms": hits["pid1_ready"][1][0],
        "stages": stages,
    }


# ---------------------------------------------------------------------------
# Workspace & build metrics (isolated copy + `--locked`, zero error swallowing)
# ---------------------------------------------------------------------------


def _copy_isolated_workspace(root: Path, dest: Path) -> None:
    """Copy Cargo manifests and `crates/` into an isolated temp workspace without touching `target/`."""
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("Cargo.toml", "Cargo.lock"):
        src = root / name
        if src.is_file():
            shutil.copy2(src, dest / name)
    cargo_cfg = root / ".cargo"
    if cargo_cfg.is_dir():
        shutil.copytree(cargo_cfg, dest / ".cargo")
    crates_src = root / "crates"
    if crates_src.is_dir():
        shutil.copytree(
            crates_src,
            dest / "crates",
            ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
        )


def collect_workspace_bench_metrics(root: Path) -> dict[str, Any]:
    """Measure live LOC, deps (failing loudly on metadata errors), isolated clean & genuine incremental build."""
    env = common.toolchain_env()
    root_toml = root / "Cargo.toml"
    if not root_toml.is_file():
        raise FileNotFoundError(f"missing workspace Cargo.toml: {root_toml}")

    meta_proc = common.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1", "--manifest-path", str(root_toml)],
        cwd=root,
        env=env,
    )
    if meta_proc.returncode != 0:
        raise RuntimeError(
            f"cargo metadata --locked --no-deps failed:\n{(meta_proc.stderr or meta_proc.stdout).strip()}"
        )
    try:
        meta_no_deps = json.loads(meta_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"cargo metadata returned invalid JSON: {exc}") from exc

    crate_dirs = common.collect_all_crate_dirs(root, meta_no_deps)
    total_loc = sum(common.count_rust_loc(d) for d in crate_dirs if not d.is_symlink())
    dep_summary = common.collect_dependency_summary(root, meta_no_deps, env)
    if dep_summary.errors or dep_summary.transitive_third_party_ids is None:
        detail = "; ".join(dep_summary.errors) if dep_summary.errors else "transitive dependency list unavailable"
        raise RuntimeError(f"dependency summary failed (zero silent fallback): {detail}")

    with tempfile.TemporaryDirectory(prefix="kest-bench-build-") as td:
        td_path = Path(td)
        iso_ws = td_path / "ws"
        iso_target = td_path / "target"
        _copy_isolated_workspace(root, iso_ws)

        build_env = dict(env)
        build_env["CARGO_TARGET_DIR"] = str(iso_target)

        # 1. Clean workspace build in isolated target/
        t_clean = time.perf_counter()
        clean_proc = common.run(["cargo", "build", "--workspace", "--locked"], cwd=iso_ws, env=build_env)
        clean_build_s = round(time.perf_counter() - t_clean, 3)
        if clean_proc.returncode != 0:
            raise RuntimeError(
                f"clean cargo build --workspace --locked failed:\n{(clean_proc.stderr or clean_proc.stdout).strip()}"
            )

        # 2. Warm `--all-targets` metadata in isolated target/, then modify one source file in the isolated copy
        #    and time a genuine incremental re-check without touching the real repository or target/.
        warm_proc = common.run(
            ["cargo", "check", "--workspace", "--all-targets", "--locked"], cwd=iso_ws, env=build_env
        )
        if warm_proc.returncode != 0:
            raise RuntimeError(
                f"warm cargo check --workspace --all-targets --locked failed:\n{(warm_proc.stderr or warm_proc.stdout).strip()}"
            )

        probe_file = iso_ws / "crates" / "kest-init" / "src" / "main.rs"
        if not probe_file.is_file():
            rs_candidates = sorted((iso_ws / "crates").rglob("src/*.rs"))
            if not rs_candidates:
                raise FileNotFoundError(f"no Rust source file found in isolated workspace {iso_ws}")
            probe_file = rs_candidates[0]
        with probe_file.open("a", encoding="utf-8") as f:
            f.write("\n// kest bench incremental probe\n")

        t_inc = time.perf_counter()
        inc_proc = common.run(
            ["cargo", "check", "--workspace", "--all-targets", "--locked"], cwd=iso_ws, env=build_env
        )
        incremental_build_s = round(time.perf_counter() - t_inc, 3)
        if inc_proc.returncode != 0:
            raise RuntimeError(
                f"incremental cargo check --workspace --all-targets --locked failed:\n{(inc_proc.stderr or inc_proc.stdout).strip()}"
            )

    return {
        "crate_count": len(crate_dirs),
        "total_kest_loc": total_loc,
        "direct_crate_count": len(dep_summary.direct_third_party),
        "transitive_crate_count": len(dep_summary.transitive_third_party_ids),
        "incremental_build_s": incremental_build_s,
        "clean_build_s": clean_build_s,
    }


# ---------------------------------------------------------------------------
# Statistics, host metadata & crisp table formatters
# ---------------------------------------------------------------------------


def compute_stats(samples: Sequence[float]) -> dict[str, Any]:
    if not samples:
        raise ValueError("compute_stats requires at least one sample")
    vals = [round(float(x), 2) for x in samples]
    return {
        "median": round(float(statistics.median(vals)), 2),
        "min": round(min(vals), 2),
        "max": round(max(vals), 2),
        "runs": len(vals),
        "samples": vals,
    }


def _git_revision(root: Path) -> str:
    proc = common.run(["git", "rev-parse", "--short=12", "HEAD"], cwd=root)
    return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else "unknown"


def _cpu_model() -> str:
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "unknown"


def collect_host_metadata() -> dict[str, Any]:
    return {
        "cpu_model": _cpu_model(),
        "cpu_count": os.cpu_count() or 1,
        "kvm_available": os.access("/dev/kvm", os.R_OK | os.W_OK),
        "qemu_version": tier2._qemu_version(),
        "kernel_release": platform.release(),
        "arch": platform.machine(),
    }


def _fmt_ratio(kest_val: float, ubuntu_val: float, *, unit: str = "") -> str:
    if kest_val <= 0 or ubuntu_val <= 0:
        return "n/a"
    factor = ubuntu_val / kest_val
    pct = ((kest_val - ubuntu_val) / ubuntu_val) * 100.0
    if factor >= 1.0:
        return f"{factor:.1f}x smaller ({pct:+.1f}%)" if unit == "MB" else f"{factor:.1f}x faster ({pct:+.1f}%)"
    inv = kest_val / ubuntu_val
    return f"{inv:.1f}x larger ({pct:+.1f}%)" if unit == "MB" else f"{inv:.1f}x slower ({pct:+.1f}%)"


def format_bench_table(report: dict[str, Any]) -> str:
    """Format a crisp, honest terminal comparison table (`Metric | Kest | Ubuntu 24.04 | Delta`)."""
    k = report["kest"]
    u = report["ubuntu"]
    ws = report["workspace"]
    runs = report["runs"]
    boot_paths = report["vm_config"]["boot_paths"]

    rows = [
        (
            f"Cold boot to ready (median, n={runs})",
            f"{k['cold_boot_ms']['median']:.1f} ms ({k['cold_boot_ms']['min']:.0f}-{k['cold_boot_ms']['max']:.0f})",
            f"{u['cold_boot_ms']['median']:.1f} ms ({u['cold_boot_ms']['min']:.0f}-{u['cold_boot_ms']['max']:.0f})",
            _fmt_ratio(k["cold_boot_ms"]["median"], u["cold_boot_ms"]["median"], unit="ms"),
        ),
        (
            "Host QEMU VmRSS (at ready)",
            f"{k['host_rss_mb']['median']:.1f} MB",
            f"{u['host_rss_mb']['median']:.1f} MB",
            _fmt_ratio(k["host_rss_mb"]["median"], u["host_rss_mb"]["median"], unit="MB"),
        ),
        (
            "Host QEMU RssAnon (at ready)",
            f"{k['host_rss_anon_mb']['median']:.1f} MB",
            f"{u['host_rss_anon_mb']['median']:.1f} MB",
            _fmt_ratio(k["host_rss_anon_mb"]["median"], u["host_rss_anon_mb"]["median"], unit="MB"),
        ),
        (
            "Guest MemUsed (MemTotal-Avail)",
            (
                f"{k['guest_mem_used_mb']['median']:.1f} MB"
                if k.get("guest_mem_used_mb") is not None
                else "n/a (Phase 1)"
            ),
            f"{u['guest_mem_used_mb']['median']:.1f} MB",
            (
                _fmt_ratio(
                    k["guest_mem_used_mb"]["median"],
                    u["guest_mem_used_mb"]["median"],
                    unit="MB",
                )
                if k.get("guest_mem_used_mb") is not None
                else "guest-reported (Ubuntu only)"
            ),
        ),
        (
            "Base image size (compressed/packed)",
            f"{k['base_image_mb']:.2f} MB",
            f"{u['source_image_mb']:.2f} MB",
            _fmt_ratio(k["base_image_mb"], u["source_image_mb"], unit="MB"),
        ),
        (
            "Prepared disk size (actual / virtual)",
            f"{k['erofs_mb']:.2f} MB EROFS" if k.get("erofs_mb") is not None else "n/a",
            f"{u['prepared_actual_mb']:.1f} / {u['prepared_virtual_mb']:.0f} MB",
            "immutable read-only base",
        ),
    ]

    headers = ("Metric", "Kest", "Ubuntu 24.04", "Delta")
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(4)]

    def fmt_row(cols: tuple[str, str, str, str]) -> str:
        return " | ".join(cols[i].ljust(widths[i]) for i in range(4))

    sep = "-+-".join("-" * w for w in widths)
    rival_note = "cache hit" if u["cache_hit"] else f"provisioned in {u['provision_ms']:.0f}ms"
    lines = [
        f"Kest vs Ubuntu {u['release']} ({u['build']}) — rev {report['git_rev']} | "
        f"KVM {report['vm_config']['smp']} vCPU, {report['vm_config']['mem_mb']}M RAM, virtio-blk + virtio-rng | "
        f"rival {u['rival_hash'][:12]} ({rival_note})",
        f"  Kest boot path:   {boot_paths['kest']}",
        f"  Ubuntu boot path: {boot_paths['ubuntu']}",
        "",
        fmt_row(headers),
        sep,
        *(fmt_row(r) for r in rows),
        "",
        "Workspace & Build (Kest, isolated copy + --locked):",
        f"  incremental_build_s:    {ws['incremental_build_s']:.3f} s  (1-file edit -> cargo check --workspace --all-targets --locked)",
        f"  clean_build_s:          {ws['clean_build_s']:.3f} s  (isolated CARGO_TARGET_DIR -> cargo build --workspace --locked)",
        f"  total_kest_loc:         {ws['total_kest_loc']} LOC across {ws['crate_count']} crate(s)",
        f"  dependencies:           {ws['direct_crate_count']} direct / {ws['transitive_crate_count']} transitive",
    ]
    desk = report.get("desktop")
    if isinstance(desk, dict):
        lines.extend(
            [
                "",
                "Desktop & Compositor (Kest KVM, virtio-gpu-pci):",
                f"  desktop_cold_boot_ms:   {desk['desktop_boot_ms']:.1f} ms  (KEST_DESKTOP_READY)",
                f"  desktop_host_rss_mb:    {desk['host_rss_mb']:.1f} MB",
                f"  frame_latency_us (n={desk['frames']}): "
                f"p50={desk['p50_us']} us | p95={desk['p95_us']} us | "
                f"p99={desk['p99_us']} us | max={desk['max_us']} us",
                *(
                    [
                        f"  cpu_raster_us (n={desk['frames']}):    "
                        f"p50={desk['raster_p50_us']} us | p99={desk['raster_p99_us']} us  "
                        f"(pure 1280x800 CPU raster, no DRM vblank)"
                    ]
                    if desk.get("raster_p50_us") is not None
                    and desk.get("raster_p99_us") is not None
                    else []
                ),
                *(
                    [
                        f"  damage_frame_us (n={desk['frames']}):  "
                        f"p50={desk['damage_p50_us']} us  (160x32 partial damage + DRM scanout)"
                    ]
                    if desk.get("damage_p50_us") is not None
                    else []
                ),
                f"  live_theme_switch_us:   {desk['theme_switch_us']} us  (0 restarts, StateStore + render)",
            ]
        )
        core = desk.get("core")
        if isinstance(core, dict):
            lines.extend(
                [
                    "",
                    "Core OS Latency (Kest KVM, IPC / StateStore / sched_ext):",
                    f"  ipc_rtt_ns (n={core['ipc_iters']}):     "
                    f"p50={core['ipc_p50_ns']} ns ({core['ipc_p50_ns'] / 1000.0:.2f} us) | "
                    f"p99={core['ipc_p99_ns']} ns ({core['ipc_p99_ns'] / 1000.0:.2f} us)",
                    f"  statestore_commit_us (n={core['state_iters']}): "
                    f"p50={core['state_p50_us']} us | p99={core['state_p99_us']} us  (CRC32 + A/B atomic fsync)",
                    f"  sched_1ms_jitter_us:    "
                    f"p50={core['sched_jitter_p50_us']} us | p99={core['sched_jitter_p99_us']} us  "
                    f"(sched_ext={core['sched_ext']})",
                ]
            )
        scx = desk.get("scx")
        if isinstance(scx, dict):
            scx_p99 = scx["scx_p99_us"]
            eevdf_p99 = scx["eevdf_p99_us"]
            if eevdf_p99 > scx_p99 > 0:
                gain = f" ({eevdf_p99 / scx_p99:.1f}x lower p99)"
            elif scx_p99 > eevdf_p99 > 0:
                gain = f" ({scx_p99 / eevdf_p99:.1f}x higher p99)"
            elif eevdf_p99 == scx_p99:
                gain = " (equal p99)"
            else:
                gain = ""
            lines.extend(
                [
                    "",
                    f"sched_ext Contended Interactive Jitter (interactive burst vs CPU hogs, {scx['sched_ext']}):",
                    f"  EEVDF (default):        p50={scx['eevdf_p50_us']} us | p99={eevdf_p99} us",
                    f"  kest_scx (BPF DSQ):     p50={scx['scx_p50_us']} us | p99={scx_p99} us{gain}",
                ]
            )
    return "\n".join(lines)


def format_profile_table(report: dict[str, Any]) -> str:
    """Format a crisp boot profiler stage timeline table."""
    rows: list[tuple[str, str, str, str, str]] = []
    for st in report["stages"]:
        wall = f"{st['wall_ms']['median']:.1f}" if st["wall_ms"] is not None else "n/a"
        delta = f"+{st['delta_wall_ms']['median']:.1f}" if st["delta_wall_ms"] is not None else "n/a"
        kern = f"{st['kernel_ms']['median']:.2f}" if st["kernel_ms"] is not None else "—"
        rng = (
            f"{st['wall_ms']['min']:.1f}-{st['wall_ms']['max']:.1f}"
            if st["wall_ms"] is not None
            else "n/a"
        )
        rows.append((st["stage"], wall, delta, kern, rng))

    headers = ("Stage", "Wall (ms)", "Delta (ms)", "Kernel (ms)", "Range (ms)")
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(5)]

    def fmt_row(cols: tuple[str, str, str, str, str]) -> str:
        return " | ".join(cols[i].ljust(widths[i]) if i == 0 else cols[i].rjust(widths[i]) for i in range(5))

    sep = "-+-".join("-" * w for w in widths)
    total = report["total_boot_ms"]
    lines = [
        f"Kest Boot Profile (n={report['runs']}) — rev {report['git_rev']} | "
        f"kernel {report['kernel']['version']} | "
        f"total {total['median']:.1f} ms (min {total['min']:.1f}, max {total['max']:.1f})",
        "",
        fmt_row(headers),
        sep,
        *(fmt_row(r) for r in rows),
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Command handlers (`cmd_bench`, `cmd_profile`) & CLI subparsers
# ---------------------------------------------------------------------------


def _require_kvm_tools(*, need_qemu_img: bool = False) -> None:
    if not shutil.which("qemu-system-x86_64"):
        raise RuntimeError("qemu-system-x86_64 not found in PATH")
    if need_qemu_img and not shutil.which("qemu-img"):
        raise RuntimeError("qemu-img not found in PATH")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("/dev/kvm is not accessible; KVM is required for Tier 3 benchmarks")


def _write_optional_out(out_path: Path | None, data: dict[str, Any]) -> None:
    if out_path is not None:
        tier2.atomic_write_text(out_path, json.dumps(data, indent=2, sort_keys=False) + "\n")


def _emit_error(prefix: str, msg: str, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"passed": False, "error": msg}, indent=2))
    else:
        print(f"{prefix}: FAIL ({msg})", file=sys.stderr)
    return 1


def _validate_runs(runs: int) -> str | None:
    if isinstance(runs, bool) or not isinstance(runs, int) or runs < MIN_RUNS or runs > MAX_RUNS:
        return f"--runs must be between {MIN_RUNS} and {MAX_RUNS}, got {runs!r}"
    return None


def _select_kest_virtio_disk(erofs_info: dict[str, Any] | None, initrd_info: dict[str, Any]) -> tuple[Path, str]:
    if erofs_info is not None:
        return Path(erofs_info["path"]), "EROFS"
    return Path(initrd_info["path"]), "raw-initrd"


def cmd_bench(
    root: Path,
    *,
    suite: str = "all",
    runs: int = 3,
    as_json: bool = False,
    out_path: Path | None = None,
    lock_path: Path = UBUNTU_LOCK_PATH,
) -> int:
    """Run Tier 3 head-to-head Kest vs pinned Ubuntu 24.04 KVM benchmarks."""
    if err := _validate_runs(runs):
        return _emit_error("kest bench", err, as_json=as_json)
    root = root.resolve()
    try:
        _require_kvm_tools(need_qemu_img=True)
        lock = load_ubuntu_lock(lock_path)
        kernel_info = tier2.query_kernel_info(root)
        init_bin, init_build_ms = tier2.build_kest_init(root)
        cache_dir = tier2.workspace_cache_root(root)
        initrd_info = tier2.pack_initrd(init_bin, cache_dir / "initrds", compress="zstd")
        erofs_info = tier2.pack_erofs_slice(init_bin, cache_dir / "erofs", release_tag=initrd_info["release"])
        kest_disk, kest_disk_kind = _select_kest_virtio_disk(erofs_info, initrd_info)

        slot_pool = tier2.MemorySlotPool(
            max_slots=tier2.compute_slot_count(vm_mem_mb=DEFAULT_BENCH_VM_MEM_MB)
        )
        rival = ensure_rival_image(lock, slot_pool=slot_pool)

        vmlinuz = Path(kernel_info["vmlinuz"])
        initrd = Path(initrd_info["path"])

        kest_runs = [run_kest_cold_boot(vmlinuz, initrd, slot_pool, disk_path=kest_disk) for _ in range(runs)]
        # Hold LOCK_SH continuously across digest revalidation and all Ubuntu benchmark runs.
        with rival.lock_file.open("a+") as rival_lf:
            fcntl.flock(rival_lf.fileno(), fcntl.LOCK_SH)
            actual_base_sha = sha256_file(rival.base_qcow2)
            if actual_base_sha != rival.base_qcow2_sha256:
                raise RuntimeError(
                    f"Ubuntu base.qcow2 SHA-256 changed before execution "
                    f"(expected {rival.base_qcow2_sha256}, got {actual_base_sha})"
                )
            ubuntu_runs = [
                run_ubuntu_cold_boot(rival.base_qcow2, slot_pool)
                for _ in range(runs)
            ]
        workspace_metrics = collect_workspace_bench_metrics(root)

        vmlinuz_bytes = int(kernel_info["vmlinuz_bytes"])
        initrd_bytes = int(initrd_info["bytes"])
        kest_base_bytes = vmlinuz_bytes + initrd_bytes
        kest_base_mb = round(kest_base_bytes / (1024.0 * 1024.0), 2)
        erofs_mb = round(int(erofs_info["bytes"]) / (1024.0 * 1024.0), 2) if erofs_info else None

        kest_boot_stats = compute_stats([r["boot_ms"] for r in kest_runs])
        kest_rss_stats = compute_stats([r["host_rss_mb"] for r in kest_runs])
        kest_anon_stats = compute_stats([r["host_rss_anon_mb"] for r in kest_runs])
        kest_guest_used_vals = [r["guest_mem_used_mb"] for r in kest_runs if r.get("guest_mem_used_mb") is not None]
        kest_guest_used_stats = compute_stats(kest_guest_used_vals) if kest_guest_used_vals else None
        kest_guest_total_mb = next(
            (r["guest_mem_total_mb"] for r in kest_runs if r.get("guest_mem_total_mb") is not None),
            None,
        )
        desktop_metrics = run_kest_desktop_bench(root, vmlinuz, slot_pool)

        ubuntu_boot_stats = compute_stats([r["boot_ms"] for r in ubuntu_runs])
        ubuntu_uptime_stats = compute_stats([r["kernel_uptime_ms"] for r in ubuntu_runs])
        ubuntu_rss_stats = compute_stats([r["host_rss_mb"] for r in ubuntu_runs])
        ubuntu_anon_stats = compute_stats([r["host_rss_anon_mb"] for r in ubuntu_runs])
        ubuntu_guest_used_stats = compute_stats([r["guest_mem_used_mb"] for r in ubuntu_runs])

        source_mb = round(rival.source_bytes / (1024.0 * 1024.0), 2)
        prepared_actual_mb = round(rival.actual_bytes / (1024.0 * 1024.0), 2)
        prepared_virtual_mb = round(rival.virtual_bytes / (1024.0 * 1024.0), 2)

        def safe_ratio(num: float, den: float) -> float | None:
            return round(num / den, 2) if den > 0 else None

        report: dict[str, Any] = {
            "schema": BENCH_SCHEMA_VERSION,
            "suite": suite,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "git_rev": _git_revision(root),
            "runs": runs,
            "host": collect_host_metadata(),
            "vm_config": bench_vm_config(kest_disk_kind=kest_disk_kind),
            "kest": {
                "kernel_version": kernel_info["version"],
                "kernel_hash": kernel_info["hash"],
                "vmlinuz_bytes": vmlinuz_bytes,
                "initrd_bytes": initrd_bytes,
                "erofs_bytes": int(erofs_info["bytes"]) if erofs_info else None,
                "base_image_bytes": kest_base_bytes,
                "base_image_mb": kest_base_mb,
                "erofs_mb": erofs_mb,
                "init_build_ms": init_build_ms,
                "cold_boot_ms": kest_boot_stats,
                "host_rss_mb": kest_rss_stats,
                "host_rss_anon_mb": kest_anon_stats,
                "guest_mem_used_mb": kest_guest_used_stats,
                "guest_mem_total_mb": kest_guest_total_mb,
            },
            "desktop": desktop_metrics,
            "ubuntu": {
                "release": lock["release"],
                "build": lock["build"],
                "arch": lock["arch"],
                "rival_hash": rival.rival_hash,
                "base_qcow2_sha256": rival.base_qcow2_sha256,
                "cache_hit": rival.cache_hit,
                "provision_ms": rival.provision_ms,
                "source_bytes": rival.source_bytes,
                "source_image_mb": source_mb,
                "base_qcow2_bytes": rival.base_qcow2_bytes,
                "prepared_actual_mb": prepared_actual_mb,
                "prepared_virtual_mb": prepared_virtual_mb,
                "cold_boot_ms": ubuntu_boot_stats,
                "kernel_uptime_ms": ubuntu_uptime_stats,
                "host_rss_mb": ubuntu_rss_stats,
                "host_rss_anon_mb": ubuntu_anon_stats,
                "guest_mem_used_mb": ubuntu_guest_used_stats,
                "guest_mem_total_mb": ubuntu_runs[0]["guest_mem_total_mb"],
            },
            "ratios": {
                "boot_speedup_x": safe_ratio(ubuntu_boot_stats["median"], kest_boot_stats["median"]),
                "host_rss_reduction_x": safe_ratio(ubuntu_rss_stats["median"], kest_rss_stats["median"]),
                "host_rss_anon_reduction_x": safe_ratio(ubuntu_anon_stats["median"], kest_anon_stats["median"]),
                "guest_mem_reduction_x": (
                    safe_ratio(ubuntu_guest_used_stats["median"], kest_guest_used_stats["median"])
                    if kest_guest_used_stats is not None
                    else None
                ),
                "base_image_reduction_x": safe_ratio(source_mb, kest_base_mb),
            },
            "workspace": workspace_metrics,
        }

        _write_optional_out(out_path, report)
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print(format_bench_table(report))
        return 0
    except Exception as exc:
        return _emit_error("kest bench", str(exc), as_json=as_json)


def cmd_profile(
    root: Path,
    *,
    target: str = "boot",
    runs: int = 3,
    as_json: bool = False,
    out_path: Path | None = None,
) -> int:
    """Run Kest boot profiler (`./kest profile boot`) across `runs` KVM cold boots."""
    if target != "boot":
        return _emit_error("kest profile", f"unsupported profile target {target!r}; supported: boot", as_json=as_json)
    if err := _validate_runs(runs):
        return _emit_error("kest profile", err, as_json=as_json)

    root = root.resolve()
    try:
        _require_kvm_tools(need_qemu_img=False)
        kernel_info = tier2.query_kernel_info(root)
        init_bin, _ = tier2.build_kest_init(root)
        cache_dir = tier2.workspace_cache_root(root)
        initrd_info = tier2.pack_initrd(init_bin, cache_dir / "initrds")
        erofs_info = tier2.pack_erofs_slice(init_bin, cache_dir / "erofs", release_tag=initrd_info["release"])
        kest_disk, kest_disk_kind = _select_kest_virtio_disk(erofs_info, initrd_info)

        slot_pool = tier2.MemorySlotPool(
            max_slots=tier2.compute_slot_count(vm_mem_mb=DEFAULT_BENCH_VM_MEM_MB)
        )

        vmlinuz = Path(kernel_info["vmlinuz"])
        initrd = Path(initrd_info["path"])

        raw_runs: list[dict[str, Any]] = []
        for _ in range(runs):
            boot = run_kest_cold_boot(
                vmlinuz,
                initrd,
                slot_pool,
                disk_path=kest_disk,
                append=KEST_PROFILE_APPEND,
                timeout_s=15.0,
            )
            parsed = parse_boot_profile(boot["lines"])
            raw_runs.append(parsed)

        stage_names = ["qemu_launch", *(name for name, _ in PROFILE_STAGE_SPECS)]
        agg_stages: list[dict[str, Any]] = []
        for idx, name in enumerate(stage_names):
            wall_vals = [r["stages"][idx]["wall_ms"] for r in raw_runs if r["stages"][idx]["wall_ms"] is not None]
            delta_wall_vals = [
                r["stages"][idx]["delta_wall_ms"] for r in raw_runs if r["stages"][idx]["delta_wall_ms"] is not None
            ]
            kernel_vals = [r["stages"][idx]["kernel_ms"] for r in raw_runs if r["stages"][idx]["kernel_ms"] is not None]
            sample_line = next((r["stages"][idx]["line"] for r in raw_runs if r["stages"][idx]["line"]), None)
            agg_stages.append(
                {
                    "stage": name,
                    "wall_ms": compute_stats(wall_vals) if wall_vals else None,
                    "delta_wall_ms": compute_stats(delta_wall_vals) if delta_wall_vals else None,
                    "kernel_ms": compute_stats(kernel_vals) if kernel_vals else None,
                    "sample_line": sample_line,
                }
            )

        report: dict[str, Any] = {
            "schema": PROFILE_SCHEMA_VERSION,
            "target": target,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "git_rev": _git_revision(root),
            "runs": runs,
            "timestamp_resolution": TIMESTAMP_RESOLUTION_NOTE,
            "host": collect_host_metadata(),
            "vm_config": bench_vm_config(kest_disk_kind=kest_disk_kind),
            "kernel": {
                "version": kernel_info["version"],
                "hash": kernel_info["hash"],
                "append": KEST_PROFILE_APPEND,
            },
            "total_boot_ms": compute_stats([r["total_boot_ms"] for r in raw_runs]),
            "stages": agg_stages,
            "raw_runs": raw_runs,
        }

        _write_optional_out(out_path, report)
        if as_json:
            print(json.dumps(report, indent=2))
        else:
            print(format_profile_table(report))
        return 0
    except Exception as exc:
        return _emit_error("kest profile", str(exc), as_json=as_json)


def add_bench_subparser(subparsers: Any) -> argparse.ArgumentParser:
    p = subparsers.add_parser(
        "bench",
        help="Tier 3 head-to-head KVM benchmarks vs pinned Ubuntu 24.04 LTS.",
    )
    p.add_argument("suite", nargs="?", default="all", choices=("all",), help="Benchmark suite (default: all).")
    p.add_argument("--runs", type=int, default=3, help="Number of cold-boot runs per OS (1-100, default: 3).")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")
    p.add_argument("--out", type=Path, default=None, help="Optional path to write JSON report.")
    p.add_argument("--root", type=Path, default=common.REPO_ROOT, help="Workspace root directory.")
    return p


def add_profile_subparser(subparsers: Any) -> argparse.ArgumentParser:
    p = subparsers.add_parser(
        "profile",
        help="Machine-readable Kest boot stage profiler (`./kest profile boot`).",
    )
    p.add_argument("target", nargs="?", default="boot", choices=("boot",), help="Profile target (default: boot).")
    p.add_argument("--runs", type=int, default=3, help="Number of cold-boot runs to profile (1-100, default: 3).")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")
    p.add_argument("--out", type=Path, default=None, help="Optional path to write JSON report.")
    p.add_argument("--root", type=Path, default=common.REPO_ROOT, help="Workspace root directory.")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bench.py",
        description="Tier 3 Kest vs Ubuntu 24.04 benchmarks and boot profiler.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    add_bench_subparser(sub)
    add_profile_subparser(sub)
    args = parser.parse_args(argv)

    if args.command == "bench":
        return cmd_bench(
            args.root.resolve(),
            suite=args.suite,
            runs=args.runs,
            as_json=args.as_json,
            out_path=args.out,
        )
    if args.command == "profile":
        return cmd_profile(
            args.root.resolve(),
            target=args.target,
            runs=args.runs,
            as_json=args.as_json,
            out_path=args.out,
        )
    parser.print_help(sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
