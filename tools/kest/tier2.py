#!/usr/bin/env python3
"""Tier 2 direct-boot KVM, VM snapshot forking, and crash diagnostics (`./kest test`).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor, as_completed
import contextlib
from dataclasses import dataclass, field
import datetime
import fcntl
import fnmatch
import hashlib
import importlib
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Sequence

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import checks  # noqa: E402
import common  # noqa: E402

TIER2_SCHEMA_VERSION = "2"
PACK_BUDGET_MS = 200.0
COLD_BOOT_BUDGET_MS = 1000.0
DEFAULT_VM_MEM_MB = 128
MAX_CMD_BYTES = 1024
MAX_SYM_EXTENT = 0x100000
_U32_MAX = 0xFFFFFFFF
_TEXT_SYM_TYPES = frozenset({"T", "t", "W", "w"})

KERNEL_FAILURE_PATTERNS: tuple[str, ...] = (
    "Kernel panic",
    "Oops:",
    "BUG:",
    "BUG: KASAN",
    "KASAN:",
    "KCSAN:",
    "UBSAN:",
    "WARNING:",
    "Call Trace:",
    "general protection fault",
    "RIP: 0010:",
    "Attempted to kill init",
    "KEST_INIT_ERROR",
    "possible recursive locking detected",
    "possible circular locking dependency",
    "INFO: possible irq lock inversion",
    "inconsistent lock state",
    "EXT4-fs error",
    r"EXT4-fs.*warning: mounting (?:unchecked fs|fs with errors)",
    "Aborting journal on device",
    "JBD2:.*error",
    r"erofs(?: \(device [^)]*\))?:.*(?:error|failed|cannot|invalid|corrupt)",
    "Buffer I/O error",
    "I/O error, dev ",
)
_COMPILED_KERNEL_FAILURE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (pat, re.compile(pat)) for pat in KERNEL_FAILURE_PATTERNS
)

_HEX_ADDR_PATTERNS = (
    re.compile(r"RIP:\s*0010:(?:0x)?([0-9a-fA-F]{16})"),
    re.compile(r"\[<(?:0x)?(ffff[0-9a-fA-F]{12})>\]"),
)
_CALL_TRACE_SYM_RE = re.compile(
    r"^\s*(?:\[\s*[0-9.]+\]\s*)?(?:RIP:\s*0010:)?(?:\?\s+)?"
    r"([A-Za-z_][A-Za-z0-9_.]*)\+0x([0-9a-fA-F]+)(?:/0x([0-9a-fA-F]+))?"
)
_ENTROPY_LINE_RE = re.compile(r"^ENTROPY ([0-9a-f]{32})$")


def detect_kernel_failures(serial_text: str) -> list[str]:
    """Return every kernel failure marker found in serial output (preserving order)."""
    return [pat for pat, rx in _COMPILED_KERNEL_FAILURE_PATTERNS if rx.search(serial_text)]


def global_cache_root() -> Path:
    base = os.environ.get("KEST_CACHE_DIR")
    return Path(base).expanduser().resolve() if base else (Path.home() / ".cache" / "kest")


def workspace_cache_root(root: Path) -> Path:
    return root / ".cache" / "kest"


def atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def atomic_write_text(path: Path, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Pure-Python SVR4 `newc` cpio initrd & deterministic EROFS packer (<200ms)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CpioEntry:
    name: str
    data: bytes
    mode: int
    rdevmajor: int = 0
    rdevminor: int = 0


def _check_u32(label: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > _U32_MAX:
        raise ValueError(f"cpio field {label} out of u32 range: {value!r}")
    return value


def build_newc_bytes(entries: Sequence[CpioEntry]) -> bytes:
    """Build a deterministic, bounds-checked SVR4 `newc` cpio initramfs archive."""
    chunks: list[bytes] = []
    ino = 1

    def pad4(length: int) -> bytes:
        return b"\x00" * ((4 - (length & 3)) & 3)

    def append_entry(entry: CpioEntry) -> None:
        nonlocal ino
        if "\x00" in entry.name:
            raise ValueError(f"cpio entry name contains embedded NUL: {entry.name!r}")
        name_bytes = entry.name.encode("utf-8") + b"\x00"
        mode = _check_u32("mode", entry.mode)
        maj = _check_u32("rdevmajor", entry.rdevmajor)
        mino = _check_u32("rdevminor", entry.rdevminor)
        fsize = _check_u32("filesize", len(entry.data))
        nsize = _check_u32("namesize", len(name_bytes))
        nlink = _check_u32("nlink", 2 if (mode & 0o170000) == 0o040000 else 1)
        cur_ino = _check_u32("ino", ino)
        hdr = (
            f"070701{cur_ino:08X}{mode:08X}{0:08X}{0:08X}{nlink:08X}{0:08X}"
            f"{fsize:08X}{0:08X}{0:08X}{maj:08X}{mino:08X}{nsize:08X}{0:08X}"
        ).encode("ascii")
        ino += 1
        chunks.extend((hdr, name_bytes, pad4(len(hdr) + len(name_bytes))))
        if entry.data:
            chunks.extend((entry.data, pad4(len(entry.data))))

    for entry in entries:
        append_entry(entry)
    append_entry(CpioEntry("TRAILER!!!", b"", 0))
    return b"".join(chunks)


def compress_zstd_bytes(data: bytes, *, level: int = 3) -> bytes | None:
    """Deterministically compress bytes with `zstd` (single-threaded) if installed."""
    zstd = shutil.which("zstd")
    if not zstd:
        return None
    try:
        proc = subprocess.run(
            [zstd, f"-{level}", "-T1", "--no-progress", "-c"],
            input=data,
            capture_output=True,
            check=False,
        )
    except OSError:
        return None
    if proc.returncode != 0 or not proc.stdout:
        return None
    return proc.stdout


def pack_initrd(
    init_bin: Path,
    out_dir: Path,
    *,
    release_tag: str | None = None,
    compress: str | None = None,
) -> dict[str, Any]:
    """Pack a content-addressed initramfs (`initrd-<sha>.cpio[.zst]`) in <200ms."""
    if not init_bin.is_file():
        raise FileNotFoundError(f"kest-init binary not found: {init_bin}")
    t0 = time.perf_counter()
    init_bytes = init_bin.read_bytes()
    if not init_bytes:
        raise ValueError(f"kest-init binary is empty: {init_bin}")

    bin_hash = hashlib.sha256(init_bytes).hexdigest()[:12]
    release = (release_tag or f"kest-0.1.0-{bin_hash}").strip()
    entries = (
        CpioEntry("init", init_bytes, 0o100755),
        CpioEntry("dev", b"", 0o040755),
        CpioEntry("dev/console", b"", 0o020600, rdevmajor=5, rdevminor=1),
        CpioEntry("dev/null", b"", 0o020666, rdevmajor=1, rdevminor=3),
        CpioEntry("dev/urandom", b"", 0o020666, rdevmajor=1, rdevminor=9),
        CpioEntry("dev/hwrng", b"", 0o020666, rdevmajor=10, rdevminor=183),
        CpioEntry("etc", b"", 0o040755),
        CpioEntry("etc/kest-release", (release + "\n").encode("utf-8"), 0o100644),
    )
    raw_payload = build_newc_bytes(entries)
    compression = "none"
    suffix = ".cpio"
    payload = raw_payload
    if compress == "zstd":
        compressed = compress_zstd_bytes(raw_payload, level=3)
        if compressed is not None:
            payload = compressed
            compression = "zstd"
            suffix = ".cpio.zst"
    elif compress is not None:
        raise ValueError(f"unsupported initrd compression: {compress!r}")

    initrd_sha = hashlib.sha256(payload).hexdigest()
    out_path = out_dir / f"initrd-{initrd_sha[:16]}{suffix}"
    if not (out_path.is_file() and out_path.stat().st_size == len(payload)):
        atomic_write_bytes(out_path, payload)
    return {
        "path": str(out_path),
        "bytes": len(payload),
        "uncompressed_bytes": len(raw_payload),
        "compression": compression,
        "sha256": initrd_sha,
        "pack_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "release": release,
        "init_bytes": len(init_bytes),
    }


def pack_erofs_slice(init_bin: Path, out_dir: Path, *, release_tag: str) -> dict[str, Any] | None:
    """Pack a deterministic, content-addressed EROFS slice via `mkfs.erofs` if installed."""
    mkfs = shutil.which("mkfs.erofs")
    if not mkfs:
        return None
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="kest-erofs-") as td:
        stage = Path(td) / "stage"
        (stage / "etc").mkdir(parents=True, mode=0o755)
        (stage / "etc" / "kest-release").write_text(release_tag.strip() + "\n", encoding="utf-8")
        shutil.copy2(init_bin, stage / "init")
        (stage / "init").chmod(0o755)
        tmp_img = Path(td) / "rootfs.erofs"
        proc = common.run(
            [mkfs, "--all-root", "-T", "0", "-U", "00000000-0000-0000-0000-000000000000", "--quiet", str(tmp_img), str(stage)]
        )
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.erofs failed: {(proc.stderr or proc.stdout).strip()}")
        data = tmp_img.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    out_path = out_dir / f"rootfs-{sha[:16]}.erofs"
    if not (out_path.is_file() and out_path.stat().st_size == len(data)):
        atomic_write_bytes(out_path, data)
    return {"path": str(out_path), "bytes": len(data), "sha256": sha, "pack_ms": round((time.perf_counter() - t0) * 1000.0, 2)}


def build_musl_bin(root: Path, package: str, bin_name: str) -> tuple[Path, float]:
    """Build a static x86_64-unknown-linux-musl binary and resolve executable path from Cargo JSON."""
    t0 = time.perf_counter()
    cmd = [
        "cargo", "build", "--release", "--target", "x86_64-unknown-linux-musl",
        "-p", package, "--bin", bin_name, "--message-format=json",
    ]
    if (root / "Cargo.lock").is_file():
        cmd.append("--locked")
    proc = common.run(cmd, cwd=root, env=common.toolchain_env())
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build {package}/{bin_name} (musl) failed:\n{(proc.stderr or proc.stdout).strip()}")

    exe_path: Path | None = None
    for line in proc.stdout.splitlines():
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        if (
            msg.get("reason") == "compiler-artifact"
            and isinstance(msg.get("target"), dict)
            and msg["target"].get("name") == bin_name
            and isinstance(msg.get("executable"), str)
            and msg["executable"]
        ):
            exe_path = Path(msg["executable"])
    if exe_path is None or not exe_path.is_file():
        raise FileNotFoundError(f"cargo build did not report a {bin_name} executable artifact")
    return exe_path, elapsed_ms


def build_kest_init(root: Path) -> tuple[Path, float]:
    """Build static `kest-init` (musl) and resolve executable path from Cargo JSON output."""
    return build_musl_bin(root, "kest-init", "kest-init")


def build_kest_desktop(root: Path) -> tuple[Path, float]:
    """Build static `kest-desktop` (musl) and resolve executable path from Cargo JSON output."""
    return build_musl_bin(root, "kest-desktop", "kest-desktop")


def build_kest_cli(root: Path) -> tuple[Path, float]:
    """Build static `kest` CLI (musl) and resolve executable path from Cargo JSON output."""
    return build_musl_bin(root, "kest-cli", "kest")


def build_kest_wl_client(root: Path) -> tuple[Path, float]:
    """Build static `kest-wl-client` (musl) standalone Wayland client binary."""
    return build_musl_bin(root, "kest-desktop", "kest-wl-client")


def build_kest_installer(root: Path) -> tuple[Path, float]:
    """Build static `kest-install` (musl) UEFI GPT + A/B NVMe installer binary."""
    return build_musl_bin(root, "kest-installer", "kest-install")


# ---------------------------------------------------------------------------
# Cgroup-aware `flock` host memory-slot arbitration
# ---------------------------------------------------------------------------


def _proc_meminfo_available_mb(meminfo_path: Path = Path("/proc/meminfo")) -> int | None:
    try:
        text = meminfo_path.read_text(encoding="utf-8")
    except OSError:
        return None
    avail_kb = total_kb = None
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].isdigit():
            if line.startswith("MemAvailable:"):
                avail_kb = int(parts[1])
            elif line.startswith("MemTotal:"):
                total_kb = int(parts[1])
    chosen = avail_kb if avail_kb is not None else total_kb
    return chosen // 1024 if chosen is not None else None


def _parse_self_cgroup_v2_relpath(proc_cgroup: Path = Path("/proc/self/cgroup")) -> str | None:
    try:
        text = proc_cgroup.read_text(encoding="utf-8")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("0::"):
            rel = line[3:].strip().lstrip("/")
            return rel
    return None


def _cgroup_available_mb(
    cgroup_dir: Path = Path("/sys/fs/cgroup"),
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> int | None:
    if not cgroup_dir.is_dir():
        return None
    root_resolved = cgroup_dir.resolve()
    rel = _parse_self_cgroup_v2_relpath(proc_cgroup)
    if rel:
        candidate = (cgroup_dir / rel).resolve()
        try:
            candidate.relative_to(root_resolved)
            cur_dir = candidate if candidate.is_dir() else root_resolved
        except ValueError:
            cur_dir = root_resolved
    else:
        cur_dir = root_resolved

    limits_mb: list[int] = []
    while True:
        try:
            raw_max = (cur_dir / "memory.max").read_text(encoding="utf-8").strip()
        except OSError:
            raw_max = ""
        if raw_max.isdigit():
            cur_bytes = 0
            try:
                raw_cur = (cur_dir / "memory.current").read_text(encoding="utf-8").strip()
                if raw_cur.isdigit():
                    cur_bytes = int(raw_cur)
            except OSError:
                pass
            limits_mb.append(max(0, (int(raw_max) - cur_bytes) // (1024 * 1024)))
        if cur_dir == root_resolved or cur_dir.parent == cur_dir:
            break
        cur_dir = cur_dir.parent
    return min(limits_mb) if limits_mb else None


def compute_slot_count(
    vm_mem_mb: int = DEFAULT_VM_MEM_MB,
    *,
    meminfo_path: Path = Path("/proc/meminfo"),
    cgroup_dir: Path = Path("/sys/fs/cgroup"),
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> int:
    """Compute safe concurrent KVM slot count from `KEST_MEM_SLOTS`, nested cgroup v2, and host RAM."""
    override = os.environ.get("KEST_MEM_SLOTS")
    if override is not None:
        try:
            val = int(override.strip())
        except ValueError as exc:
            raise ValueError(f"KEST_MEM_SLOTS must be a positive integer, got {override!r}") from exc
        if val < 1:
            raise ValueError(f"KEST_MEM_SLOTS must be >= 1, got {val}")
        return val

    cpu_cap = min(max(os.cpu_count() or 4, 1), 16)
    candidates = [
        mb
        for mb in (_proc_meminfo_available_mb(meminfo_path), _cgroup_available_mb(cgroup_dir, proc_cgroup))
        if mb is not None
    ]
    if not candidates:
        return min(4, cpu_cap)

    avail_mb = min(candidates)
    reserve_mb = min(avail_mb // 4, 1024) if avail_mb < 4096 else max(1024, avail_mb // 4)
    usable_mb = max(0, avail_mb - reserve_mb)
    return max(1, min(usable_mb // max(vm_mem_mb * 2, 256), cpu_cap))


class MemorySlotLease:
    """An exclusively locked `flock` memory slot."""

    def __init__(self, slot_id: int, lock_path: Path, fd: int) -> None:
        self.slot_id = slot_id
        self.lock_path = lock_path
        self._fd: int | None = fd

    def release(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def __enter__(self) -> MemorySlotLease:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


class MemorySlotPool:
    """Cross-process and cross-thread `flock` memory-slot pool for concurrent VMs."""

    def __init__(self, slot_dir: Path | None = None, max_slots: int | None = None) -> None:
        self.slot_dir = slot_dir or (global_cache_root() / "mem-slots")
        self.max_slots = max_slots if max_slots is not None else compute_slot_count()
        if self.max_slots < 1:
            raise ValueError(f"max_slots must be >= 1, got {self.max_slots}")
        self.slot_dir.mkdir(parents=True, exist_ok=True)

    def acquire(self, timeout_s: float = 60.0) -> MemorySlotLease:
        deadline = time.monotonic() + timeout_s
        start_idx = os.getpid() % self.max_slots
        while True:
            for offset in range(self.max_slots):
                slot_id = (start_idx + offset) % self.max_slots
                lock_path = self.slot_dir / f"slot-{slot_id}.lock"
                fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o644)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return MemorySlotLease(slot_id, lock_path, fd)
                except BlockingIOError:
                    os.close(fd)
                except BaseException:
                    os.close(fd)
                    raise
            if time.monotonic() >= deadline:
                raise TimeoutError(f"timed out after {timeout_s:.1f}s waiting for a free KVM memory slot (max_slots={self.max_slots})")
            time.sleep(0.01)


# ---------------------------------------------------------------------------
# Extent-bounded `System.map` symbolizer & `.cache/kest/crash.log` writer
# ---------------------------------------------------------------------------


class KernelSymbolMap:
    """Extent-bounded kernel symbolizer backed by `System.map`."""

    def __init__(self, raw_entries: list[tuple[int, str, str]], *, max_extent: int = MAX_SYM_EXTENT) -> None:
        raw_entries.sort(key=lambda item: item[0])
        self._addrs = [item[0] for item in raw_entries]
        n = len(raw_entries)
        upper = [0] * n
        next_addr: int | None = None
        for i in range(n - 1, -1, -1):
            addr = raw_entries[i][0]
            if i + 1 < n and raw_entries[i + 1][0] > addr:
                next_addr = raw_entries[i + 1][0]
            cap = addr + max_extent
            upper[i] = min(next_addr, cap) if next_addr is not None else cap

        self._entries = [(addr, upper[i], st, name) for i, (addr, st, name) in enumerate(raw_entries)]
        self._by_name: dict[str, tuple[int, int, str]] = {}
        for addr, end_addr, st, name in self._entries:
            if st not in _TEXT_SYM_TYPES:
                continue
            prev = self._by_name.get(name)
            if prev is None or (prev[2] not in ("T", "t") and st in ("T", "t")):
                self._by_name[name] = (addr, end_addr, st)

        text_addrs = [addr for addr, _, st, _ in self._entries if st in _TEXT_SYM_TYPES]
        self._range_start = text_addrs[0] if text_addrs else 0
        self._range_end = (text_addrs[-1] + max_extent) if text_addrs else 0

    @classmethod
    def from_file(cls, path: Path) -> KernelSymbolMap:
        entries: list[tuple[int, str, str]] = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3:
                try:
                    entries.append((int(parts[0], 16), parts[1], parts[2]))
                except ValueError:
                    continue
        return cls(entries)

    def resolve_address(self, addr: int) -> str | None:
        if not self._entries or self._range_end <= self._range_start or addr < self._range_start or addr >= self._range_end:
            return None
        idx = bisect_right(self._addrs, addr) - 1
        if idx < 0:
            return None
        base, end_addr, st, name = self._entries[idx]
        if st not in _TEXT_SYM_TYPES or addr < base or addr >= end_addr:
            return None
        return f"{name}+0x{addr - base:x} ({st}, base=0x{base:016x})"

    def resolve_symbol_offset(self, name: str, offset: int, *, declared_size: int | None = None) -> tuple[int, str] | None:
        hit = self._by_name.get(name)
        if hit is None or offset < 0:
            return None
        base, end_addr, st = hit
        if offset >= (end_addr - base) or (declared_size is not None and offset > declared_size):
            return None
        resolved_addr = base + offset
        return resolved_addr, f"{name}+0x{offset:x} -> 0x{resolved_addr:016x} ({st}, base=0x{base:016x})"


def symbolize_serial_output(serial_text: str, sym_map: KernelSymbolMap | None) -> tuple[list[str], int]:
    """Extract and symbolize kernel trace frames. Returns `(formatted_frames, resolved_count)`."""
    if sym_map is None:
        return [], 0
    frames: list[str] = []
    resolved_count = 0
    seen: set[str] = set()

    for line in serial_text.splitlines():
        if m := _CALL_TRACE_SYM_RE.match(line):
            name, offset, size_hex = m.group(1), int(m.group(2), 16), m.group(3)
            key = f"sym:{name}+0x{offset:x}"
            if key not in seen:
                seen.add(key)
                suffix = f"/0x{size_hex}" if size_hex else ""
                res = sym_map.resolve_symbol_offset(name, offset, declared_size=int(size_hex, 16) if size_hex else None)
                if res is not None:
                    resolved_count += 1
                    frames.append(f"{name}+0x{offset:x}{suffix} => {res[1]}")
                else:
                    frames.append(f"{name}+0x{offset:x}{suffix} => <unresolved (outside System.map extent)>")

        for rx in _HEX_ADDR_PATTERNS:
            for match in rx.finditer(line):
                addr = int(match.group(1), 16)
                key = f"addr:0x{addr:016x}"
                if key in seen:
                    continue
                seen.add(key)
                desc = sym_map.resolve_address(addr)
                if desc is not None:
                    resolved_count += 1
                    frames.append(f"0x{addr:016x} => {desc}")
                else:
                    frames.append(f"0x{addr:016x} => <unresolved (outside System.map range)>")

    return frames, resolved_count


def _format_crash_section(
    *,
    test_name: str,
    reason: str,
    matched_patterns: list[str],
    qemu_cmd: list[str],
    serial_text: str,
    stderr_text: str,
    sym_map: KernelSymbolMap | None,
) -> tuple[list[str], int]:
    frames, resolved_count = symbolize_serial_output(serial_text, sym_map)
    lines = [
        f"test: {test_name}",
        f"reason: {reason}",
        f"matched_patterns: {', '.join(matched_patterns) if matched_patterns else 'none'}",
        f"qemu_cmd: {' '.join(qemu_cmd)}",
        "",
        f"=== Symbolized Kernel Frames ({resolved_count} resolved) ===",
        *(f"  #{i:02d} {f}" for i, f in enumerate(frames, start=1)),
    ]
    if not frames:
        lines.append("  (no kernel symbol frames extracted)")
    lines.extend(["", "=== Serial Output ===", serial_text.rstrip() or "(empty)"])
    if stderr_text.strip():
        lines.extend(["", "=== QEMU Stderr ===", stderr_text.rstrip()])
    return lines, resolved_count


def write_crash_log(
    root: Path,
    *,
    test_name: str,
    reason: str,
    matched_patterns: list[str],
    qemu_cmd: list[str],
    serial_text: str,
    stderr_text: str = "",
    sym_map: KernelSymbolMap | None = None,
) -> tuple[Path, int]:
    """Write a symbolized crash report to `.cache/kest/crash.log`; return `(path, resolved_count)`."""
    crash_path = workspace_cache_root(root) / "crash.log"
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    section, resolved_count = _format_crash_section(
        test_name=test_name,
        reason=reason,
        matched_patterns=matched_patterns,
        qemu_cmd=qemu_cmd,
        serial_text=serial_text,
        stderr_text=stderr_text,
        sym_map=sym_map,
    )
    lines = ["=== Kest Tier 2 Crash Report ===", f"timestamp: {ts}", *section, ""]
    atomic_write_text(crash_path, "\n".join(lines))
    return crash_path, resolved_count


def write_failures_crash_log(
    root: Path,
    failures: Sequence[KvmTestResult],
    *,
    fallback_cmd: list[str],
    sym_map: KernelSymbolMap | None = None,
) -> tuple[Path, int]:
    """Write ALL failing tests (prioritizing kernel crashes) to `.cache/kest/crash.log`."""
    crash_path = workspace_cache_root(root) / "crash.log"
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    # Prioritize tests with kernel failure markers first so panics are immediately visible.
    ordered = sorted(failures, key=lambda r: (0 if r.matched_patterns else 1))
    lines = [
        "=== Kest Tier 2 Crash Report ===",
        f"timestamp: {ts}",
        f"failed_tests: {len(ordered)} ({', '.join(r.name for r in ordered)})",
    ]
    total_resolved = 0
    for idx, fail in enumerate(ordered, start=1):
        lines.extend(["", f"--- Failure #{idx}: {fail.name} ---"])
        section, resolved = _format_crash_section(
            test_name=fail.name,
            reason=fail.error or "test failed",
            matched_patterns=fail.matched_patterns,
            qemu_cmd=fail.qemu_cmd or fallback_cmd,
            serial_text=fail.serial_text,
            stderr_text=fail.stderr_text,
            sym_map=sym_map,
        )
        total_resolved += resolved
        lines.extend(section)
    lines.append("")
    atomic_write_text(crash_path, "\n".join(lines))
    return crash_path, total_resolved


# ---------------------------------------------------------------------------
# QMP control channel, serial console, snapshot manager & parallel VM forker
# ---------------------------------------------------------------------------


class KernelCrashError(RuntimeError):
    """Raised on kernel failure markers, premature VM exit, or unexpected serial EOF."""

    def __init__(
        self,
        message: str,
        *,
        matched_patterns: list[str],
        serial_text: str,
        qemu_cmd: list[str] | None = None,
        stderr_text: str = "",
    ) -> None:
        super().__init__(message)
        self.matched_patterns = matched_patterns
        self.serial_text = serial_text
        self.qemu_cmd = qemu_cmd or []
        self.stderr_text = stderr_text


class QmpClient:
    """Minimal synchronous QMP JSON client over a Unix domain socket with event retention."""

    def __init__(self, conn: socket.socket, *, timeout_s: float = 10.0) -> None:
        self._conn = conn
        self._timeout_s = timeout_s
        self._conn.setblocking(False)
        self._buf = bytearray()
        self._eof = False
        self._closed = False
        self._events: list[dict[str, Any]] = []
        try:
            greeting = self._readline(timeout_s=timeout_s)
            if not greeting or "QMP" not in json.loads(greeting):
                raise RuntimeError(f"invalid QMP greeting: {greeting!r}")
            self.command("qmp_capabilities")
        except BaseException:
            self.close()
            raise

    def _pop_buffered_line(self) -> str | None:
        nl = self._buf.find(b"\n")
        if nl != -1:
            raw = bytes(self._buf[: nl + 1])
            del self._buf[: nl + 1]
            return raw.decode("utf-8", errors="replace")
        if self._eof and self._buf:
            raw = bytes(self._buf)
            self._buf.clear()
            return raw.decode("utf-8", errors="replace")
        return None

    def _readline(self, *, timeout_s: float | None = None) -> str:
        if (line := self._pop_buffered_line()) is not None:
            return line
        if self._eof or self._closed or self._conn.fileno() < 0:
            return ""
        wait_limit = self._timeout_s if timeout_s is None else timeout_s
        deadline = time.perf_counter() + max(0.0, wait_limit)
        while True:
            rem = deadline - time.perf_counter()
            try:
                ready, _, _ = select.select([self._conn], [], [], max(0.0, rem))
            except (OSError, ValueError):
                self._eof = True
                return self._pop_buffered_line() or ""
            if not ready:
                raise TimeoutError(f"QMP timed out after {wait_limit:.2f}s waiting for message")
            try:
                chunk = self._conn.recv(4096)
            except (ConnectionResetError, BrokenPipeError, OSError, ValueError):
                self._eof = True
                return self._pop_buffered_line() or ""
            if not chunk:
                self._eof = True
                return self._pop_buffered_line() or ""
            self._buf.extend(chunk)
            if (line := self._pop_buffered_line()) is not None:
                return line
            if time.perf_counter() >= deadline:
                raise TimeoutError(f"QMP timed out after {wait_limit:.2f}s waiting for complete line")

    def _send_all(self, data: bytes) -> None:
        view = memoryview(data)
        deadline = time.perf_counter() + self._timeout_s
        sent = 0
        while sent < len(view):
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise TimeoutError(f"QMP write timed out after {self._timeout_s:.2f}s")
            _, writable, _ = select.select([], [self._conn], [], rem)
            if not writable:
                raise TimeoutError(f"QMP write timed out after {self._timeout_s:.2f}s")
            n = self._conn.send(view[sent:])
            if n <= 0:
                raise RuntimeError("QMP connection closed during write")
            sent += n

    def drain_events(self) -> None:
        """Non-blockingly read any queued QMP JSON messages and retain events."""
        while not self._closed and self._conn.fileno() >= 0:
            line = self._pop_buffered_line()
            if line is None:
                if self._eof:
                    break
                try:
                    ready, _, _ = select.select([self._conn], [], [], 0.0)
                except (OSError, ValueError):
                    self._eof = True
                    break
                if not ready:
                    break
                try:
                    chunk = self._conn.recv(4096)
                except (ConnectionResetError, BrokenPipeError, OSError, ValueError):
                    self._eof = True
                    chunk = b""
                if not chunk:
                    self._eof = True
                else:
                    self._buf.extend(chunk)
                line = self._pop_buffered_line()
                if line is None:
                    break
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "event" in obj:
                self._events.append(obj)

    def pop_events(self, event_name: str | None = None) -> list[dict[str, Any]]:
        """Drain buffered QMP events and pop all matching events (or all events if None)."""
        self.drain_events()
        if event_name is None:
            events = list(self._events)
            self._events.clear()
            return events
        matched: list[dict[str, Any]] = []
        remaining: list[dict[str, Any]] = []
        for ev in self._events:
            if ev.get("event") == event_name:
                matched.append(ev)
            else:
                remaining.append(ev)
        self._events = remaining
        return matched

    def wait_for_event(self, event_name: str, *, timeout_s: float = 5.0) -> dict[str, Any] | None:
        """Return the next QMP event matching `event_name`, waiting up to `timeout_s` (or None on timeout/EOF)."""
        self.drain_events()
        for idx, ev in enumerate(self._events):
            if ev.get("event") == event_name:
                return self._events.pop(idx)
        deadline = time.perf_counter() + max(0.0, timeout_s)
        while True:
            rem = deadline - time.perf_counter()
            if rem <= 0:
                return None
            try:
                line = self._readline(timeout_s=min(0.05, rem))
            except TimeoutError:
                continue
            if not line:
                return None
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "event" in obj:
                if obj.get("event") == event_name:
                    return obj
                self._events.append(obj)

    def command(self, execute: str, arguments: dict[str, Any] | None = None) -> Any:
        payload: dict[str, Any] = {"execute": execute}
        if arguments is not None:
            payload["arguments"] = arguments
        self._send_all((json.dumps(payload) + "\n").encode("utf-8"))
        while True:
            line = self._readline(timeout_s=self._timeout_s)
            if not line:
                raise RuntimeError(f"QMP connection closed waiting for {execute}")
            obj = json.loads(line)
            if "event" in obj:
                self._events.append(obj)
                continue
            if "error" in obj:
                raise RuntimeError(f"QMP error in {execute}: {obj['error']}")
            return obj.get("return")

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._conn.close()


class SerialConsole:
    """Non-blocking serial console over a Unix socket with full transcript capture."""

    def __init__(self, conn: socket.socket) -> None:
        self._conn = conn
        self._conn.setblocking(False)
        self._transcript = bytearray()
        self._line_buf = bytearray()
        self._lines: list[str] = []
        self.eof_seen = False

    def transcript(self) -> str:
        return self._transcript.decode("utf-8", errors="replace")

    def lines(self) -> list[str]:
        return list(self._lines)

    def line_count(self) -> int:
        return len(self._lines)

    def send_line(self, cmd: str) -> None:
        self._conn.sendall((cmd + "\n").encode("utf-8"))

    def _finish_eof(self) -> None:
        self.eof_seen = True
        if self._line_buf:
            self._lines.append(bytes(self._line_buf).rstrip(b"\r").decode("utf-8", errors="replace"))
            self._line_buf.clear()

    def _ingest(self, chunk: bytes) -> None:
        self._transcript.extend(chunk)
        self._line_buf.extend(chunk)
        while (nl := self._line_buf.find(b"\n")) != -1:
            raw_line = bytes(self._line_buf[:nl])
            del self._line_buf[: nl + 1]
            self._lines.append(raw_line.rstrip(b"\r").decode("utf-8", errors="replace"))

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
        self._ingest(chunk)
        return True

    def drain_buffered(self) -> None:
        while self.poll_once(0.0):
            pass

    def drain_to_eof(self, *, timeout_s: float = 3.0, raise_on_timeout: bool = True) -> None:
        deadline = time.perf_counter() + timeout_s
        while not self.eof_seen and time.perf_counter() < deadline:
            self.poll_once(min(0.03, max(0.0, deadline - time.perf_counter())))
        if not self.eof_seen and raise_on_timeout:
            raise RuntimeError(f"timed out after {timeout_s:.1f}s draining serial console to EOF")

    def _raise_if_kernel_failed(self) -> None:
        text = self.transcript()
        found = detect_kernel_failures(text)
        if found:
            # Drain briefly so partial lines (e.g. `KEST_INIT_ERROR mount: ...`) arrive intact.
            deadline = time.perf_counter() + 0.05
            while not self.eof_seen and time.perf_counter() < deadline:
                if not self.poll_once(0.01):
                    break
            text = self.transcript()
            found = detect_kernel_failures(text)
            raise KernelCrashError(f"kernel failure detected: {', '.join(found)}", matched_patterns=found, serial_text=text)

    def wait_for_marker(self, marker: bytes, *, timeout_s: float, proc: subprocess.Popen[bytes] | None = None) -> None:
        deadline = time.perf_counter() + timeout_s
        while True:
            if marker in self._transcript:
                self.drain_buffered()
                self._raise_if_kernel_failed()
                if self.eof_seen or (proc is not None and proc.poll() is not None):
                    raise KernelCrashError(f"unexpected serial EOF after {marker!r}", matched_patterns=[], serial_text=self.transcript())
                return
            self._raise_if_kernel_failed()
            if self.eof_seen or (proc is not None and proc.poll() is not None):
                self.drain_to_eof(timeout_s=0.5, raise_on_timeout=False)
                self._raise_if_kernel_failed()
                raise KernelCrashError(f"unexpected serial EOF / premature VM exit waiting for {marker!r}", matched_patterns=[], serial_text=self.transcript())
            rem = deadline - time.perf_counter()
            if rem <= 0:
                self.drain_buffered()
                self._raise_if_kernel_failed()
                raise KernelCrashError(f"timed out after {timeout_s:.1f}s waiting for {marker!r}", matched_patterns=[], serial_text=self.transcript())
            self.poll_once(min(0.05, rem))

    def wait_for_line(
        self,
        predicate: Callable[[str], bool],
        *,
        start_index: int = 0,
        timeout_s: float = 3.0,
        proc: subprocess.Popen[bytes] | None = None,
        allow_eof: bool = False,
    ) -> tuple[int, str]:
        deadline = time.perf_counter() + timeout_s
        idx = start_index
        while True:
            while idx < len(self._lines):
                line = self._lines[idx]
                if predicate(line):
                    self.drain_buffered()
                    self._raise_if_kernel_failed()
                    if not allow_eof and (self.eof_seen or (proc is not None and proc.poll() is not None)):
                        raise KernelCrashError("unexpected serial EOF / premature VM exit", matched_patterns=[], serial_text=self.transcript())
                    return idx, line
                idx += 1
            self._raise_if_kernel_failed()
            if self.eof_seen or (proc is not None and proc.poll() is not None):
                self.drain_to_eof(timeout_s=0.5, raise_on_timeout=False)
                self._raise_if_kernel_failed()
                if allow_eof:
                    while idx < len(self._lines):
                        line = self._lines[idx]
                        if predicate(line):
                            return idx, line
                        idx += 1
                raise KernelCrashError("unexpected serial EOF / premature VM exit", matched_patterns=[], serial_text=self.transcript())
            rem = deadline - time.perf_counter()
            if rem <= 0:
                self.drain_buffered()
                self._raise_if_kernel_failed()
                raise KernelCrashError(f"timed out after {timeout_s:.1f}s waiting for serial reply", matched_patterns=[], serial_text=self.transcript())
            self.poll_once(min(0.05, rem))

    def close(self) -> None:
        self._conn.close()


def _bind_unix_listener(sock_path: Path, timeout_s: float = 10.0) -> socket.socket:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(1)
    srv.settimeout(timeout_s)
    return srv


def _qemu_version() -> str:
    proc = common.run(["qemu-system-x86_64", "--version"])
    if proc.returncode != 0:
        raise RuntimeError(f"qemu-system-x86_64 --version failed: {(proc.stderr or proc.stdout).strip()}")
    return proc.stdout.splitlines()[0].strip() if proc.stdout else "unknown"


def _vm_config(mem_mb: int = DEFAULT_VM_MEM_MB) -> dict[str, Any]:
    return {
        "machine": "pc",
        "accel": "kvm",
        "cpu": "host",
        "mem_mb": mem_mb,
        "append": (
            "console=ttyS0 loglevel=5 no_timer_check random.trust_cpu=on "
            "8250.nr_uarts=1 panic_on_warn=1 panic=-1 rdinit=/init"
        ),
        "devices": ["isa-serial", "rng-random:/dev/urandom", "virtio-rng-pci"],
    }


def _base_qemu_cmd(vmlinuz: Path, initrd: Path, vm_cfg: dict[str, Any]) -> list[str]:
    return [
        "qemu-system-x86_64",
        "-machine", f"{vm_cfg['machine']},accel={vm_cfg['accel']}",
        "-cpu", str(vm_cfg["cpu"]),
        "-m", f"{vm_cfg['mem_mb']}M",
        "-nodefaults", "-display", "none", "-no-reboot",
        "-kernel", str(vmlinuz),
        "-initrd", str(initrd),
        "-append", str(vm_cfg["append"]),
        "-object", "rng-random,filename=/dev/urandom,id=rng0",
        "-device", "virtio-rng-pci,rng=rng0",
    ]


def compute_snapshot_key(
    *, kernel_hash: str, vmlinuz_sha256: str, initrd_sha256: str, qemu_version: str, vm_cfg: dict[str, Any]
) -> str:
    payload = {
        "schema": TIER2_SCHEMA_VERSION,
        "kernel_hash": kernel_hash,
        "vmlinuz_sha256": vmlinuz_sha256,
        "initrd_sha256": initrd_sha256,
        "qemu_version": qemu_version,
        "vm_config": vm_cfg,
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:24]


@dataclass(frozen=True)
class SnapshotInfo:
    key: str
    path: Path
    cache_hit: bool
    cold_boot_ms: float
    save_ms: float
    size_bytes: int
    base_qemu_cmd: list[str]
    release: str
    desktop_initrd_path: Path | None = None


def query_kernel_info(root: Path) -> dict[str, Any]:
    script = root / "kernel" / "build.py"
    if not script.is_file():
        raise FileNotFoundError(f"kernel builder not found: {script}")
    proc = common.run([sys.executable, str(script), "--json"], cwd=root)
    if proc.returncode != 0:
        raise RuntimeError(f"kernel/build.py --json failed:\n{(proc.stderr or proc.stdout).strip()}")
    return json.loads(proc.stdout)


def _terminate_qemu_process(proc: subprocess.Popen[bytes] | None) -> str:
    """Idempotently kill, reap, and close pipes of a QEMU subprocess."""
    stderr_text = ""
    if proc is None:
        return stderr_text
    if proc.poll() is None:
        proc.kill()
        proc.wait(timeout=5.0)
    if proc.stderr:
        try:
            if not proc.stderr.closed:
                stderr_text = proc.stderr.read().decode("utf-8", errors="replace")
        except ValueError:
            pass
        proc.stderr.close()
    if proc.stdout and not proc.stdout.closed:
        proc.stdout.close()
    return stderr_text


def _merge_transcript(prev_text: str, drained_text: str) -> str:
    if not prev_text:
        return drained_text
    if not drained_text:
        return prev_text
    if prev_text in drained_text:
        return drained_text
    if drained_text in prev_text:
        return prev_text
    return prev_text.rstrip() + "\n" + drained_text


def _launch_qemu_session(
    stack: contextlib.ExitStack,
    base_cmd: list[str],
    *,
    extra_args: Sequence[str] = (),
    prefix: str = "kest-vm-",
    timeout_s: float = 10.0,
    state: dict[str, Any] | None = None,
) -> tuple[subprocess.Popen[bytes], SerialConsole, QmpClient, list[str], float]:
    """Launch QEMU with immediate process-reap guard, accepting serial BEFORE QMP init."""
    td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix=prefix, dir="/tmp")))
    ser_sock, qmp_sock = td_path / "ser.sock", td_path / "qmp.sock"
    cmd = base_cmd + [
        "-chardev", f"socket,id=ser0,path={ser_sock},server=off",
        "-device", "isa-serial,chardev=ser0",
        "-qmp", f"unix:{qmp_sock},server=off",
        *extra_args,
    ]
    if state is not None:
        state["cmd"] = cmd
    ser_srv = _bind_unix_listener(ser_sock, timeout_s=timeout_s)
    qmp_srv = _bind_unix_listener(qmp_sock, timeout_s=timeout_s)
    try:
        t0 = time.perf_counter()
        proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stack.callback(_terminate_qemu_process, proc)
        if state is not None:
            state["proc"] = proc

        ser_conn, _ = ser_srv.accept()
        serial = SerialConsole(ser_conn)
        stack.callback(serial.close)
        if state is not None:
            state["serial"] = serial

        qmp_conn, _ = qmp_srv.accept()
        stack.callback(qmp_conn.close)
    finally:
        ser_srv.close()
        qmp_srv.close()

    qmp = QmpClient(qmp_conn, timeout_s=timeout_s)
    stack.callback(qmp.close)
    return proc, serial, qmp, cmd, t0


def ensure_snapshot(
    root: Path,
    *,
    kernel_info: dict[str, Any],
    initrd_info: dict[str, Any],
    slot_pool: MemorySlotPool,
    sym_map: KernelSymbolMap | None,
    mem_mb: int = DEFAULT_VM_MEM_MB,
    force: bool = False,
) -> SnapshotInfo:
    """Boot QEMU into `kest-init` (under a memory slot), verify <1s handoff, and save/cache snapshot."""
    if not shutil.which("qemu-system-x86_64"):
        raise RuntimeError("qemu-system-x86_64 not found in PATH")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("/dev/kvm is not accessible; KVM is required for Tier 2 tests")

    vmlinuz, initrd = Path(kernel_info["vmlinuz"]), Path(initrd_info["path"])
    kernel_hash, vmlinuz_sha, initrd_sha = str(kernel_info["hash"]), str(kernel_info["vmlinuz_sha256"]), str(initrd_info["sha256"])
    qemu_ver, vm_cfg = _qemu_version(), _vm_config(mem_mb)
    base_cmd = _base_qemu_cmd(vmlinuz, initrd, vm_cfg)
    key = compute_snapshot_key(kernel_hash=kernel_hash, vmlinuz_sha256=vmlinuz_sha, initrd_sha256=initrd_sha, qemu_version=qemu_ver, vm_cfg=vm_cfg)

    snap_dir = workspace_cache_root(root) / "snapshots"
    snap_dir.mkdir(parents=True, exist_ok=True)
    snap_path, meta_path, lock_path = snap_dir / f"{key}.vmstate", snap_dir / f"{key}.meta.json", snap_dir / f"{key}.lock"

    def load_cached() -> SnapshotInfo | None:
        if force or not (snap_path.is_file() and meta_path.is_file()):
            return None
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if (
            meta.get("schema") == TIER2_SCHEMA_VERSION
            and meta.get("kernel_hash") == kernel_hash
            and meta.get("vmlinuz_sha256") == vmlinuz_sha
            and meta.get("initrd_sha256") == initrd_sha
            and meta.get("qemu_version") == qemu_ver
            and meta.get("vm_config") == vm_cfg
            and meta.get("size_bytes") == snap_path.stat().st_size
        ):
            return SnapshotInfo(key, snap_path, True, float(meta["cold_boot_ms"]), float(meta["save_ms"]), int(meta["size_bytes"]), base_cmd, str(initrd_info["release"]))
        return None

    with lock_path.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if (cached := load_cached()) is not None:
            return cached

        tmp_snap = snap_dir / f".{key}.vmstate.{os.getpid()}.tmp"
        state: dict[str, Any] = {"proc": None, "serial": None, "cmd": base_cmd}
        with contextlib.ExitStack() as stack:
            stack.enter_context(slot_pool.acquire())
            try:
                proc, serial, qmp, cmd, t0 = _launch_qemu_session(stack, base_cmd, prefix="kest-snap-", state=state)
                serial.wait_for_marker(b"KEST_INIT_READY", timeout_s=10.0, proc=proc)
                cold_boot_ms = (time.perf_counter() - t0) * 1000.0
                if cold_boot_ms >= COLD_BOOT_BUDGET_MS:
                    raise RuntimeError(f"cold boot took {cold_boot_ms:.1f}ms (budget < {COLD_BOOT_BUDGET_MS:.0f}ms)")

                t_save = time.perf_counter()
                qmp.command("stop")
                qmp.command("migrate", {"uri": f"file:{tmp_snap}"})
                deadline = time.perf_counter() + 15.0
                while (st := qmp.command("query-migrate")).get("status") != "completed":
                    if st.get("status") in ("failed", "cancelled"):
                        raise RuntimeError(f"QMP snapshot migration failed: {st}")
                    if time.perf_counter() >= deadline:
                        raise TimeoutError(f"QMP snapshot migration timed out: {st}")
                    time.sleep(0.002)
                save_ms = (time.perf_counter() - t_save) * 1000.0

                qmp.command("quit")
                rc = proc.wait(timeout=5.0)
                serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
                stderr_text = _terminate_qemu_process(proc)
                if matched := detect_kernel_failures(serial.transcript()):
                    raise KernelCrashError(f"kernel failure during cold boot: {', '.join(matched)}", matched_patterns=matched, serial_text=serial.transcript(), qemu_cmd=cmd, stderr_text=stderr_text)
                if rc != 0:
                    raise RuntimeError(f"template QEMU exited {rc}: {stderr_text}")

                os.replace(tmp_snap, snap_path)
                size_bytes = snap_path.stat().st_size
                meta = {
                    "schema": TIER2_SCHEMA_VERSION, "key": key, "kernel_hash": kernel_hash,
                    "vmlinuz_sha256": vmlinuz_sha, "initrd_sha256": initrd_sha, "qemu_version": qemu_ver,
                    "vm_config": vm_cfg, "cold_boot_ms": round(cold_boot_ms, 2), "save_ms": round(save_ms, 2),
                    "size_bytes": size_bytes, "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                }
                atomic_write_text(meta_path, json.dumps(meta, indent=2, sort_keys=True) + "\n")
                return SnapshotInfo(key, snap_path, False, round(cold_boot_ms, 2), round(save_ms, 2), size_bytes, base_cmd, str(initrd_info["release"]))
            except BaseException as exc:
                tmp_snap.unlink(missing_ok=True)
                stderr_text = _terminate_qemu_process(state["proc"])
                serial_obj: SerialConsole | None = state["serial"]
                if serial_obj is not None:
                    serial_obj.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
                prev_serial = exc.serial_text if isinstance(exc, KernelCrashError) else ""
                serial_text = _merge_transcript(prev_serial, serial_obj.transcript() if serial_obj else "")
                write_crash_log(
                    root, test_name="snapshot_cold_boot", reason=str(exc),
                    matched_patterns=detect_kernel_failures(serial_text), qemu_cmd=state["cmd"],
                    serial_text=serial_text, stderr_text=stderr_text, sym_map=sym_map,
                )
                raise


class ForkedVm:
    """Live QEMU VM restored from a snapshot, backed by an exception-safe `ExitStack`."""

    def __init__(
        self, *, proc: subprocess.Popen[bytes], serial: SerialConsole, qmp: QmpClient,
        cmd: list[str], restore_ms: float, slot_id: int, stack: contextlib.ExitStack,
    ) -> None:
        self.proc, self.serial, self.qmp = proc, serial, qmp
        self.cmd, self.restore_ms, self.slot_id = cmd, restore_ms, slot_id
        self._stack, self._stderr_text, self._closed = stack, "", False

    def stderr_text(self) -> str:
        return self._stderr_text

    def send_and_expect(
        self,
        command: str,
        predicate: Callable[[str], bool],
        *,
        timeout_s: float = 3.0,
        allow_eof: bool = False,
    ) -> str:
        if len(command.encode("utf-8")) > MAX_CMD_BYTES:
            raise ValueError(f"command exceeds MAX_CMD_BYTES ({MAX_CMD_BYTES})")
        start = self.serial.line_count()
        self.serial.send_line(command)
        _, line = self.serial.wait_for_line(
            predicate,
            start_index=start,
            timeout_s=timeout_s,
            proc=self.proc,
            allow_eof=allow_eof,
        )
        return line

    def send_and_collect_until(self, command: str, end_line: str, *, timeout_s: float = 3.0) -> list[str]:
        """Send a command and return all serial lines produced through `end_line` (inclusive)."""
        if len(command.encode("utf-8")) > MAX_CMD_BYTES:
            raise ValueError(f"command exceeds MAX_CMD_BYTES ({MAX_CMD_BYTES})")
        start = self.serial.line_count()
        self.serial.send_line(command)
        end_idx, _ = self.serial.wait_for_line(
            lambda ln: ln == end_line or ln.startswith("ERR "), start_index=start, timeout_s=timeout_s, proc=self.proc
        )
        lines = self.serial.lines()[start : end_idx + 1]
        if lines and lines[-1] != end_line:
            raise AssertionError(f"command {command!r} failed before {end_line!r}: {lines[-1]!r}")
        return lines

    def wait_for_clean_exit(
        self, *, timeout_s: float = 5.0, require_qmp_shutdown_reason: str | None = "guest-shutdown"
    ) -> int:
        """Wait for guest-initiated poweroff/ACPI exit, drain serial to EOF, verify rc == 0 & QMP SHUTDOWN."""
        deadline = time.perf_counter() + timeout_s
        while self.proc.poll() is None and time.perf_counter() < deadline:
            if hasattr(self.qmp, "drain_events"):
                self.qmp.drain_events()
            self.serial.poll_once(min(0.03, max(0.0, deadline - time.perf_counter())))
        if self.proc.poll() is None:
            self.serial.drain_buffered()
            self._stderr_text = _terminate_qemu_process(self.proc)
            self.serial.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
            serial_text = self.serial.transcript()
            raise KernelCrashError(
                f"timed out after {timeout_s:.1f}s waiting for clean QEMU exit",
                matched_patterns=detect_kernel_failures(serial_text),
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        rc = self.proc.wait(timeout=5.0)
        self.serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
        self._stderr_text = _terminate_qemu_process(self.proc)
        serial_text = self.serial.transcript()
        if matched := detect_kernel_failures(serial_text):
            raise KernelCrashError(
                f"kernel failure detected: {', '.join(matched)}",
                matched_patterns=matched,
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        if rc != 0:
            raise KernelCrashError(
                f"QEMU exited with non-zero status {rc}",
                matched_patterns=[],
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        if require_qmp_shutdown_reason is not None:
            rem_s = max(0.2, deadline - time.perf_counter())
            shutdown_ev = self.qmp.wait_for_event("SHUTDOWN", timeout_s=min(1.0, rem_s))
            if shutdown_ev is None:
                raise KernelCrashError(
                    f"missing QMP SHUTDOWN event (expected reason {require_qmp_shutdown_reason!r})",
                    matched_patterns=[],
                    serial_text=serial_text,
                    qemu_cmd=self.cmd,
                    stderr_text=self._stderr_text,
                )
            data = shutdown_ev.get("data")
            reason = data.get("reason") if isinstance(data, dict) else None
            if reason != require_qmp_shutdown_reason:
                raise KernelCrashError(
                    f"QMP SHUTDOWN reason mismatch: expected {require_qmp_shutdown_reason!r}, got {reason!r}",
                    matched_patterns=[],
                    serial_text=serial_text,
                    qemu_cmd=self.cmd,
                    stderr_text=self._stderr_text,
                )
        return rc

    def hard_powercut_sigkill(self, *, timeout_s: float = 5.0) -> str:
        """Abruptly SIGKILL QEMU (real hard power cut), verify pre-kill health, and drain serial to EOF."""
        self.serial.drain_buffered()
        pre_kill_text = self.serial.transcript()
        if matched := detect_kernel_failures(pre_kill_text):
            raise KernelCrashError(
                f"kernel failure detected before SIGKILL: {', '.join(matched)}",
                matched_patterns=matched,
                serial_text=pre_kill_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        if self.proc.poll() is not None:
            self.serial.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
            self._stderr_text = _terminate_qemu_process(self.proc)
            serial_text = self.serial.transcript()
            raise KernelCrashError(
                f"QEMU exited prematurely (status {self.proc.returncode}) before SIGKILL power cut",
                matched_patterns=detect_kernel_failures(serial_text),
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        os.kill(self.proc.pid, signal.SIGKILL)
        rc = self.proc.wait(timeout=timeout_s)
        self.serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
        self._stderr_text = _terminate_qemu_process(self.proc)
        serial_text = self.serial.transcript()
        if matched := detect_kernel_failures(serial_text):
            raise KernelCrashError(
                f"kernel failure detected during SIGKILL: {', '.join(matched)}",
                matched_patterns=matched,
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        if rc != -signal.SIGKILL:
            raise KernelCrashError(
                f"expected SIGKILL exit status ({-signal.SIGKILL}), got {rc}",
                matched_patterns=[],
                serial_text=serial_text,
                qemu_cmd=self.cmd,
                stderr_text=self._stderr_text,
            )
        return serial_text

    def finalize_and_check_health(self) -> None:
        """Shut down VM, ALWAYS drain serial to EOF, and fail hard on EOF/crash/premature exit."""
        self.serial.drain_buffered()
        disconnected_before_quit = self.serial.eof_seen
        premature = self.proc.poll() is not None
        if not premature:
            try:
                self.qmp.command("quit")
            except Exception:
                self.proc.kill()
        rc = self.proc.wait(timeout=5.0)
        self.serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
        self._stderr_text = _terminate_qemu_process(self.proc)
        serial_text = self.serial.transcript()
        if matched := detect_kernel_failures(serial_text):
            raise KernelCrashError(f"kernel failure detected: {', '.join(matched)}", matched_patterns=matched, serial_text=serial_text, qemu_cmd=self.cmd, stderr_text=self._stderr_text)
        if disconnected_before_quit:
            raise KernelCrashError("serial console hit unexpected EOF before shutdown", matched_patterns=[], serial_text=serial_text, qemu_cmd=self.cmd, stderr_text=self._stderr_text)
        if premature:
            raise KernelCrashError(f"QEMU exited prematurely (status {rc}) before shutdown", matched_patterns=[], serial_text=serial_text, qemu_cmd=self.cmd, stderr_text=self._stderr_text)
        if rc != 0:
            raise KernelCrashError(f"QEMU exited with non-zero status {rc}", matched_patterns=[], serial_text=serial_text, qemu_cmd=self.cmd, stderr_text=self._stderr_text)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            if self.proc.poll() is None:
                try:
                    self.qmp.command("quit")
                    self.proc.wait(timeout=2.0)
                except Exception:
                    self.proc.kill()
                    self.proc.wait(timeout=5.0)
            self.serial.drain_to_eof(timeout_s=0.5, raise_on_timeout=False)
            extra_err = _terminate_qemu_process(self.proc)
            if extra_err and not self._stderr_text:
                self._stderr_text = extra_err
        finally:
            self._stack.close()

    def __enter__(self) -> ForkedVm:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


def fork_vm_from_snapshot(
    snapshot: SnapshotInfo, slot_pool: MemorySlotPool, *, seed_hex: str | None = None, timeout_s: float = 10.0
) -> ForkedVm:
    """Restore a VM fork from `snapshot` with exception-safe `flock` slot & resource cleanup."""
    stack = contextlib.ExitStack()
    state: dict[str, Any] = {"proc": None, "serial": None, "cmd": list(snapshot.base_qemu_cmd)}
    try:
        lease = stack.enter_context(slot_pool.acquire(timeout_s=timeout_s))
        proc, serial, qmp, cmd, t0 = _launch_qemu_session(
            stack, snapshot.base_qemu_cmd, extra_args=("-incoming", f"file:{snapshot.path}"), prefix="kest-fork-", timeout_s=timeout_s, state=state
        )
        deadline = time.perf_counter() + timeout_s
        while (st := qmp.command("query-status")).get("status") not in ("paused", "running"):
            if time.perf_counter() >= deadline:
                raise TimeoutError(f"incoming snapshot restore timed out: {st}")
            time.sleep(0.002)
        if st.get("status") == "paused":
            qmp.command("cont")
        restore_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if seed_hex is not None:
            start = serial.line_count()
            serial.send_line(f"SEED {seed_hex}")
            _, reply = serial.wait_for_line(
                lambda ln: ln.startswith("SEED_OK ") or ln.startswith("ERR "), start_index=start, timeout_s=3.0, proc=proc
            )
            if reply != f"SEED_OK {seed_hex}":
                raise RuntimeError(f"seed injection failed: expected SEED_OK {seed_hex}, got {reply!r}")
        return ForkedVm(proc=proc, serial=serial, qmp=qmp, cmd=cmd, restore_ms=restore_ms, slot_id=lease.slot_id, stack=stack)
    except BaseException as exc:
        stderr_text = _terminate_qemu_process(state["proc"])
        serial_obj: SerialConsole | None = state["serial"]
        if serial_obj is not None:
            serial_obj.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
        prev_serial = exc.serial_text if isinstance(exc, KernelCrashError) else ""
        full_serial = _merge_transcript(prev_serial, serial_obj.transcript() if serial_obj else "")
        prev_err = exc.stderr_text if isinstance(exc, KernelCrashError) else ""
        full_err = stderr_text or prev_err
        prev_matched = list(exc.matched_patterns) if isinstance(exc, KernelCrashError) else []
        matched = list(dict.fromkeys(prev_matched + detect_kernel_failures(full_serial)))
        stack.close()
        raise KernelCrashError(
            str(exc), matched_patterns=matched, serial_text=full_serial, qemu_cmd=state["cmd"], stderr_text=full_err
        ) from exc


def build_fresh_qemu_cmd(base_qemu_cmd: Sequence[str], *, extra_append: str = "") -> list[str]:
    """Clone `base_qemu_cmd` and optionally append extra kernel cmdline tokens to `-append`."""
    cmd = list(base_qemu_cmd)
    extra = extra_append.strip()
    if extra:
        try:
            idx = cmd.index("-append")
        except ValueError as exc:
            raise ValueError("base_qemu_cmd missing -append argument") from exc
        if idx + 1 >= len(cmd):
            raise ValueError("base_qemu_cmd -append missing value")
        cmd[idx + 1] = f"{cmd[idx + 1]} {extra}".strip()
    return cmd


def boot_fresh_kvm_vm(
    base_qemu_cmd: Sequence[str],
    slot_pool: MemorySlotPool,
    *,
    extra_append: str = "",
    extra_args: Sequence[str] = (),
    timeout_s: float = 10.0,
    prefix: str = "kest-fresh-",
) -> contextlib.AbstractContextManager[tuple[ForkedVm, float]]:
    """Cold-boot a fresh KVM VM (with custom drives / `-append` vars) and return `(vm, cold_boot_ms)`."""

    @contextlib.contextmanager
    def _ctx() -> Any:
        stack = contextlib.ExitStack()
        cmd = build_fresh_qemu_cmd(base_qemu_cmd, extra_append=extra_append)
        state: dict[str, Any] = {"proc": None, "serial": None, "cmd": cmd}
        vm: ForkedVm | None = None
        try:
            lease = stack.enter_context(slot_pool.acquire(timeout_s=timeout_s))
            proc, serial, qmp, full_cmd, t0 = _launch_qemu_session(
                stack, cmd, extra_args=extra_args, prefix=prefix, timeout_s=timeout_s, state=state
            )
            serial.wait_for_marker(b"KEST_INIT_READY", timeout_s=timeout_s, proc=proc)
            cold_boot_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            vm = ForkedVm(
                proc=proc,
                serial=serial,
                qmp=qmp,
                cmd=full_cmd,
                restore_ms=0.0,
                slot_id=lease.slot_id,
                stack=stack,
            )
        except BaseException as exc:
            stderr_text = _terminate_qemu_process(state["proc"])
            serial_obj: SerialConsole | None = state["serial"]
            if serial_obj is not None:
                serial_obj.drain_to_eof(timeout_s=1.0, raise_on_timeout=False)
            prev_serial = exc.serial_text if isinstance(exc, KernelCrashError) else ""
            full_serial = _merge_transcript(prev_serial, serial_obj.transcript() if serial_obj else "")
            prev_err = exc.stderr_text if isinstance(exc, KernelCrashError) else ""
            full_err = stderr_text or prev_err
            prev_matched = list(exc.matched_patterns) if isinstance(exc, KernelCrashError) else []
            matched = list(dict.fromkeys(prev_matched + detect_kernel_failures(full_serial)))
            stack.close()
            raise KernelCrashError(
                str(exc),
                matched_patterns=matched,
                serial_text=full_serial,
                qemu_cmd=state["cmd"],
                stderr_text=full_err,
            ) from exc

        with vm:
            yield vm, cold_boot_ms

    return _ctx()


# ---------------------------------------------------------------------------
# Phase 0 & Phase 1 Tier 2 KVM Test Cases
# ---------------------------------------------------------------------------


@dataclass
class KvmTestResult:
    name: str
    passed: bool
    elapsed_ms: float
    restore_ms: float
    detail: str
    error: str | None = None
    serial_text: str = ""
    stderr_text: str = ""
    qemu_cmd: list[str] = field(default_factory=list)
    matched_patterns: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


def _failure_from_exc(
    name: str,
    t0: float,
    exc: BaseException,
    *,
    vm: ForkedVm | None = None,
    fallback_cmd: list[str] | None = None,
    prior_serials: Sequence[str] = (),
) -> KvmTestResult:
    if vm is not None:
        vm.serial.drain_buffered()
    vm_serial = vm.serial.transcript() if vm is not None else ""
    exc_serial = exc.serial_text if isinstance(exc, KernelCrashError) else ""
    current_serial = _merge_transcript(exc_serial, vm_serial)
    parts = [s for s in (*prior_serials, current_serial) if s]
    serial_text = "\n---\n".join(parts)
    stderr_text = (vm.stderr_text() if vm is not None else "") or (exc.stderr_text if isinstance(exc, KernelCrashError) else "")
    prev_matched = list(exc.matched_patterns) if isinstance(exc, KernelCrashError) else []
    matched = list(dict.fromkeys(prev_matched + detect_kernel_failures(serial_text)))
    qemu_cmd = exc.qemu_cmd if isinstance(exc, KernelCrashError) and exc.qemu_cmd else (vm.cmd if vm else (fallback_cmd or []))
    return KvmTestResult(name, False, round((time.perf_counter() - t0) * 1000.0, 2), vm.restore_ms if vm else 0.0, "FAILED", str(exc), serial_text, stderr_text, qemu_cmd, matched)


def _read_entropy(vm: ForkedVm) -> str:
    line = vm.send_and_expect("ENTROPY", lambda ln: ln.startswith("ENTROPY ") or ln.startswith("ERR "))
    m = _ENTROPY_LINE_RE.match(line)
    if not m:
        raise AssertionError(f"invalid ENTROPY reply: {line!r}")
    return m.group(1)


def _test_boot_ping(snapshot: SnapshotInfo, slot_pool: MemorySlotPool) -> KvmTestResult:
    t0, vm = time.perf_counter(), None
    try:
        with fork_vm_from_snapshot(snapshot, slot_pool) as vm:
            reply = vm.send_and_expect("PING", lambda ln: ln == "PONG")
            vm.finalize_and_check_health()
            return KvmTestResult("boot_ping", True, round((time.perf_counter() - t0) * 1000.0, 2), vm.restore_ms, f"PING -> {reply} (slot {vm.slot_id})", serial_text=vm.serial.transcript(), qemu_cmd=vm.cmd)
    except BaseException as exc:
        return _failure_from_exc("boot_ping", t0, exc, vm=vm, fallback_cmd=snapshot.base_qemu_cmd)


def _test_echo_roundtrip(snapshot: SnapshotInfo, slot_pool: MemorySlotPool) -> KvmTestResult:
    t0, vm, payload = time.perf_counter(), None, "ECHO kest-tier2-echo-roundtrip-42"
    try:
        with fork_vm_from_snapshot(snapshot, slot_pool) as vm:
            start = vm.serial.line_count()
            vm.serial.send_line(payload)
            vm.serial.send_line("PING")
            end_idx, _ = vm.serial.wait_for_line(lambda ln: ln == "PONG", start_index=start, timeout_s=3.0, proc=vm.proc)
            window = vm.serial.lines()[start : end_idx + 1]
            required_hits = 2 if "PING" in window else 1
            hits = sum(1 for ln in window if ln == payload)
            if hits < required_hits:
                raise AssertionError(f"expected >= {required_hits} occurrences of {payload!r}, got {hits}")

            # Live canonical-mode framing check: 1500B line (>1024B cap, <4096B n_tty buf)
            # must be rejected with `ERR line too long` and recover cleanly on next `PING`.
            oversized = "ECHO " + ("x" * 1495)
            ov_start = vm.serial.line_count()
            vm.serial.send_line(oversized)
            _, err_reply = vm.serial.wait_for_line(
                lambda ln: ln == "ERR line too long", start_index=ov_start, timeout_s=3.0, proc=vm.proc
            )
            if err_reply != "ERR line too long":
                raise AssertionError(f"expected ERR line too long, got {err_reply!r}")
            ping_reply = vm.send_and_expect("PING", lambda ln: ln == "PONG")
            if ping_reply != "PONG":
                raise AssertionError(f"post-oversized PING failed: {ping_reply!r}")

            vm.finalize_and_check_health()
            return KvmTestResult("echo_roundtrip", True, round((time.perf_counter() - t0) * 1000.0, 2), vm.restore_ms, f"verified PID 1 echo ({hits}x), 1500B framing cap + PONG (slot {vm.slot_id})", serial_text=vm.serial.transcript(), qemu_cmd=vm.cmd)
    except BaseException as exc:
        return _failure_from_exc("echo_roundtrip", t0, exc, vm=vm, fallback_cmd=snapshot.base_qemu_cmd)


def _test_entropy_freshness(snapshot: SnapshotInfo, slot_pool: MemorySlotPool) -> KvmTestResult:
    """Prove two forks from the same snapshot return distinct unmodified `/dev/hwrng` bytes."""
    t0, shared_seed, vm = time.perf_counter(), "deadbeefcafebabe0123456789abcdef", None
    serials: list[str] = []
    restores: list[float] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        samples: list[tuple[str, str, str]] = []
        for _ in range(2):
            with fork_vm_from_snapshot(snapshot, slot_pool, seed_hex=None) as vm:
                last_cmd = vm.cmd
                restores.append(vm.restore_ms)
                e1, e2 = _read_entropy(vm), _read_entropy(vm)
                seed_reply = vm.send_and_expect(f"SEED {shared_seed}", lambda ln: ln.startswith("SEED_OK ") or ln.startswith("ERR "))
                if seed_reply != f"SEED_OK {shared_seed}":
                    raise AssertionError(f"SEED failed: {seed_reply!r}")
                e_seeded = _read_entropy(vm)
                vm.finalize_and_check_health()
                serials.append(vm.serial.transcript())
                samples.append((e1, e2, e_seeded))
            vm = None

        (a1, a2, a_seeded), (b1, b2, b_seeded) = samples
        if a1 == b1:
            raise AssertionError(f"unseeded snapshot forks returned identical /dev/hwrng: {a1}")
        if a1 == a2 or b1 == b2:
            raise AssertionError(f"consecutive /dev/hwrng draws were identical: {a1}, {b1}")
        if a_seeded == b_seeded:
            raise AssertionError(f"identically seeded forks returned identical /dev/hwrng: {a_seeded}")
        return KvmTestResult(
            "entropy_freshness", True, round((time.perf_counter() - t0) * 1000.0, 2),
            round(sum(restores) / len(restores), 2),
            f"unmodified /dev/hwrng distinct across forks ({a1[:10]}.. != {b1[:10]}..)",
            serial_text="\n---\n".join(serials), qemu_cmd=last_cmd,
        )
    except BaseException as exc:
        return _failure_from_exc("entropy_freshness", t0, exc, vm=vm, fallback_cmd=last_cmd, prior_serials=serials)


def _test_initrd_fs_check(snapshot: SnapshotInfo, slot_pool: MemorySlotPool) -> KvmTestResult:
    t0, vm = time.perf_counter(), None
    try:
        with fork_vm_from_snapshot(snapshot, slot_pool) as vm:
            reply = vm.send_and_expect("CHECK_FS", lambda ln: ln.startswith("FS_OK ") or ln.startswith("FS_ERR "))
            expected = f"FS_OK {snapshot.release}"
            if reply != expected:
                raise AssertionError(f"CHECK_FS mismatch: expected {expected!r}, got {reply!r}")
            vm.finalize_and_check_health()
            return KvmTestResult("initrd_fs_check", True, round((time.perf_counter() - t0) * 1000.0, 2), vm.restore_ms, f"{reply} (slot {vm.slot_id})", serial_text=vm.serial.transcript(), qemu_cmd=vm.cmd)
    except BaseException as exc:
        return _failure_from_exc("initrd_fs_check", t0, exc, vm=vm, fallback_cmd=snapshot.base_qemu_cmd)


import tier2_phase1  # noqa: E402
import tier2_phase2  # noqa: E402
import tier2_phase3  # noqa: E402

KVM_TESTS: list[tuple[str, Callable[[SnapshotInfo, MemorySlotPool], KvmTestResult]]] = [
    ("boot_ping", _test_boot_ping),
    ("echo_roundtrip", _test_echo_roundtrip),
    ("entropy_freshness", _test_entropy_freshness),
    ("initrd_fs_check", _test_initrd_fs_check),
    *tier2_phase1.PHASE1_KVM_TESTS,
    *tier2_phase2.PHASE2_KVM_TESTS,
    *tier2_phase3.PHASE3_KVM_TESTS,
]


def select_tests(filter_pat: str | None) -> list[tuple[str, Callable[[SnapshotInfo, MemorySlotPool], KvmTestResult]]]:
    if not filter_pat:
        return list(KVM_TESTS)
    return [(n, fn) for n, fn in KVM_TESTS if filter_pat in n or fnmatch.fnmatch(n, filter_pat)]


def run_planted_panic(
    root: Path, snapshot: SnapshotInfo, slot_pool: MemorySlotPool, sym_map: KernelSymbolMap | None
) -> tuple[KvmTestResult, Path, bool, int]:
    """Trigger a real PID 1 panic and verify both panic detection AND >=1 symbolized frame."""
    t0 = time.perf_counter()
    with fork_vm_from_snapshot(snapshot, slot_pool) as vm:
        try:
            vm.serial.send_line("PANIC")
            deadline = time.perf_counter() + 5.0
            while vm.proc.poll() is None and time.perf_counter() < deadline:
                vm.serial.poll_once(0.03)
            if vm.proc.poll() is None:
                vm.proc.kill()
            vm.proc.wait(timeout=5.0)
            vm.serial.drain_to_eof(timeout_s=2.0, raise_on_timeout=True)
            stderr_text = _terminate_qemu_process(vm.proc)
            serial_text = vm.serial.transcript()
            matched = detect_kernel_failures(serial_text)
            has_panic = "Kernel panic" in matched and "Attempted to kill init" in matched
            reason = f"planted PID 1 panic detected ({', '.join(matched)})" if has_panic else f"planted PID 1 panic missing required markers (found: {matched or 'none'})"
            crash_path, resolved_frames = write_crash_log(
                root, test_name="planted_panic", reason=reason, matched_patterns=matched,
                qemu_cmd=vm.cmd, serial_text=serial_text, stderr_text=stderr_text, sym_map=sym_map,
            )
            verified = has_panic and resolved_frames >= 1
            if not verified and has_panic:
                reason = "planted PID 1 panic detected, but 0 kernel frames were symbolized"
            res = KvmTestResult(
                "planted_panic", False, round((time.perf_counter() - t0) * 1000.0, 2), vm.restore_ms,
                f"verified={verified} ({resolved_frames} symbolized frame(s)) -> {crash_path}",
                reason, serial_text, stderr_text, vm.cmd, matched,
            )
            return res, crash_path, verified, resolved_frames
        except BaseException as exc:
            vm.serial.drain_buffered()
            exc_serial = exc.serial_text if isinstance(exc, KernelCrashError) else ""
            serial_text = _merge_transcript(exc_serial, vm.serial.transcript())
            stderr_text = _terminate_qemu_process(vm.proc)
            prev_matched = list(exc.matched_patterns) if isinstance(exc, KernelCrashError) else []
            matched = list(dict.fromkeys(prev_matched + detect_kernel_failures(serial_text)))
            raise KernelCrashError(
                str(exc),
                matched_patterns=matched,
                serial_text=serial_text,
                stderr_text=stderr_text,
                qemu_cmd=vm.cmd,
            ) from exc


# ---------------------------------------------------------------------------
# Prerequisite ladder (Tier 0 + Tier 1) & `cmd_test` entry point
# ---------------------------------------------------------------------------


def _load_sim_module() -> Any:
    """Import Tier 1 `sim` runner; never silently skip when unavailable."""
    return importlib.import_module("sim")


def _run_prereqs(root: Path, *, as_json: bool) -> tuple[bool, dict[str, Any]]:
    t0 = time.perf_counter()
    tier0_results = checks.run_all_checks(root)
    tier0_errors = [e for r in tier0_results for e in r.errors]
    summary: dict[str, Any] = {
        "tier0": {"passed": not tier0_errors, "checks": len(tier0_results), "errors": tier0_errors, "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2)}
    }
    if tier0_errors:
        if not as_json:
            for r in tier0_results:
                if not r.passed:
                    print(f"[FAIL] tier0:{r.name:<12} {r.detail}", file=sys.stderr)
                    for e in r.errors:
                        print(f"       {e}", file=sys.stderr)
        return False, summary

    t1 = time.perf_counter()
    try:
        sim_mod = _load_sim_module()
    except ImportError as exc:
        err_msg = f"Tier 1 runner 'sim' is unavailable (zero silent skips): {exc}"
        summary["tier1"] = {"passed": False, "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 2), "passed_tests": 0, "error": err_msg}
        if not as_json:
            print(f"[FAIL] tier1:sim         {err_msg}", file=sys.stderr)
        return False, summary

    out_buf, err_buf = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
        sim_rc = sim_mod.cmd_sim(root, as_json=True)
    try:
        sim_data = json.loads(out_buf.getvalue())
    except json.JSONDecodeError:
        sim_data = {"ok": sim_rc == 0}
    summary["tier1"] = {"passed": sim_rc == 0, "elapsed_ms": round((time.perf_counter() - t1) * 1000.0, 2), "passed_tests": sim_data.get("passed", 0), "error": sim_data.get("error")}
    if sim_rc != 0:
        if not as_json:
            print(f"[FAIL] tier1:sim         {sim_data.get('error') or 'simulation failed'}", file=sys.stderr)
            if err_buf.getvalue().strip():
                print(err_buf.getvalue().rstrip(), file=sys.stderr)
        return False, summary
    return True, summary


def cmd_test(
    root: Path,
    *,
    filter_pat: str | None = None,
    run_all: bool = False,
    jobs: int | None = None,
    plant_panic: bool = False,
    as_json: bool = False,
    skip_prereqs: bool = False,
) -> int:
    """Run Tier 0 + Tier 1 prerequisites and Tier 2 direct-boot KVM tests (`./kest test`)."""
    t_total = time.perf_counter()
    root = root.resolve()
    crash_log = workspace_cache_root(root) / "crash.log"
    crash_log.unlink(missing_ok=True)
    effective_skip = skip_prereqs or os.environ.get("KEST_SKIP_PREREQS") == "1"

    selected = select_tests(None if (run_all or plant_panic) else filter_pat)
    if not plant_panic and not selected:
        msg = f"0 KVM tests matched filter {filter_pat!r} (available: {[n for n, _ in KVM_TESTS]})"
        print(json.dumps({"passed": False, "error": msg, "executed": 0}, indent=2)) if as_json else print(f"kest test: FAIL ({msg})", file=sys.stderr)
        return 1
    if jobs is not None and jobs < 1:
        msg = f"--jobs must be >= 1, got {jobs}"
        print(json.dumps({"passed": False, "error": msg}, indent=2)) if as_json else print(f"kest test: FAIL ({msg})", file=sys.stderr)
        return 1

    prereqs: dict[str, Any] = {}
    if not effective_skip and not plant_panic:
        ok, prereqs = _run_prereqs(root, as_json=as_json)
        if not ok:
            total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
            print(json.dumps({"passed": False, "prereqs": prereqs, "total_ms": total_ms}, indent=2)) if as_json else print(f"kest test: FAIL (prerequisite tier failed, {total_ms:.0f}ms)", file=sys.stderr)
            return 1

    try:
        kernel_info = query_kernel_info(root)
        sysmap_path = Path(kernel_info["system_map"])
        sym_map = KernelSymbolMap.from_file(sysmap_path) if sysmap_path.is_file() else None
        init_bin, init_build_ms = build_kest_init(root)
        cache_dir = workspace_cache_root(root)
        initrd_info = pack_initrd(init_bin, cache_dir / "initrds")
        if initrd_info["pack_ms"] >= PACK_BUDGET_MS:
            raise RuntimeError(f"initrd pack took {initrd_info['pack_ms']:.2f}ms (budget < {PACK_BUDGET_MS:.0f}ms)")
        erofs_info = pack_erofs_slice(init_bin, cache_dir / "erofs", release_tag=initrd_info["release"])
        if erofs_info is not None and erofs_info["pack_ms"] >= PACK_BUDGET_MS:
            raise RuntimeError(f"EROFS pack took {erofs_info['pack_ms']:.2f}ms (budget < {PACK_BUDGET_MS:.0f}ms)")

        slot_pool = MemorySlotPool()
        snapshot = ensure_snapshot(root, kernel_info=kernel_info, initrd_info=initrd_info, slot_pool=slot_pool, sym_map=sym_map)

        desktop_test_names = {n for n, _ in tier2_phase2.PHASE2_KVM_TESTS} | {
            n for n, _ in tier2_phase3.PHASE3_KVM_TESTS
        }
        if not plant_panic and any(n in desktop_test_names for n, _ in selected):
            import look as _look

            desktop_bin, _ = build_kest_desktop(root)
            cli_bin, _ = build_kest_cli(root)
            wl_client_bin, _ = build_kest_wl_client(root)
            install_bin, _ = build_kest_installer(root)
            desktop_initrd_info = _look.pack_look_initrd(
                desktop_bin,
                cache_dir / "initrds",
                extra_bins={
                    "kest": cli_bin,
                    "kest-install": install_bin,
                    "kest-wl-client": wl_client_bin,
                },
            )
            snapshot = SnapshotInfo(
                key=snapshot.key,
                path=snapshot.path,
                cache_hit=snapshot.cache_hit,
                cold_boot_ms=snapshot.cold_boot_ms,
                save_ms=snapshot.save_ms,
                size_bytes=snapshot.size_bytes,
                base_qemu_cmd=snapshot.base_qemu_cmd,
                release=snapshot.release,
                desktop_initrd_path=Path(desktop_initrd_info["path"]),
            )

        if plant_panic:
            try:
                res, crash_path, verified, resolved_frames = run_planted_panic(root, snapshot, slot_pool, sym_map)
            except BaseException as exc:
                serial_text = exc.serial_text if isinstance(exc, KernelCrashError) else ""
                stderr_text = exc.stderr_text if isinstance(exc, KernelCrashError) else ""
                matched = exc.matched_patterns if isinstance(exc, KernelCrashError) else detect_kernel_failures(serial_text)
                qcmd = exc.qemu_cmd if isinstance(exc, KernelCrashError) and exc.qemu_cmd else snapshot.base_qemu_cmd
                write_crash_log(
                    root, test_name="planted_panic", reason=str(exc), matched_patterns=matched,
                    qemu_cmd=qcmd, serial_text=serial_text, stderr_text=stderr_text, sym_map=sym_map,
                )
                raise
            total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
            if as_json:
                print(json.dumps({"passed": False, "planted_panic": True, "verified": verified, "resolved_frames": resolved_frames, "total_ms": total_ms, "crash_log": str(crash_path), "matched_patterns": res.matched_patterns, "restore_ms": res.restore_ms, "error": res.error}, indent=2))
            else:
                print(f"[FAIL] planted_panic   {res.detail} (restore {res.restore_ms:.1f}ms, {res.elapsed_ms:.1f}ms)")
                note = "planted panic verified" if verified else f"VERIFICATION FAILED: {res.error}"
                print(f"kest test: FAIL ({note}; crash log: {crash_path}, {total_ms:.0f}ms)")
            return 1

        max_workers = max(1, min(len(selected), jobs if jobs is not None else slot_pool.max_slots))
        t_suite = time.perf_counter()
        results_by_name: dict[str, KvmTestResult] = {}

        # Run latency-sensitive cold-boot tests first in isolation (zero parallel CPU contention).
        isolated_names = frozenset({"shell_boot_and_acpi_poweroff", "desktop_cold_boot_under_1s"})
        isolated_first = [(n, fn) for n, fn in selected if n in isolated_names]
        parallel_rest = [(n, fn) for n, fn in selected if n not in isolated_names]
        for name, fn in isolated_first:
            try:
                results_by_name[name] = fn(snapshot, slot_pool)
            except BaseException as exc:
                results_by_name[name] = _failure_from_exc(name, t_suite, exc, fallback_cmd=snapshot.base_qemu_cmd)

        effective_jobs = 1
        if parallel_rest:
            pool_workers = max(1, min(len(parallel_rest), jobs if jobs is not None else slot_pool.max_slots))
            effective_jobs = pool_workers
            with ThreadPoolExecutor(max_workers=pool_workers) as pool:
                futs = {pool.submit(fn, snapshot, slot_pool): name for name, fn in parallel_rest}
                for fut in as_completed(futs):
                    name = futs[fut]
                    try:
                        results_by_name[name] = fut.result()
                    except BaseException as exc:
                        results_by_name[name] = _failure_from_exc(name, t_suite, exc, fallback_cmd=snapshot.base_qemu_cmd)
        suite_ms = round((time.perf_counter() - t_suite) * 1000.0, 2)

        ordered = [results_by_name[name] for name, _ in selected]
        failures = [r for r in ordered if not r.passed]
        written_crash: Path | None = None
        if failures:
            written_crash, _ = write_failures_crash_log(
                root, failures, fallback_cmd=snapshot.base_qemu_cmd, sym_map=sym_map
            )

        total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
        restore_times = [r.restore_ms for r in ordered if r.restore_ms > 0]
        avg_restore_ms = round(sum(restore_times) / len(restore_times), 2) if restore_times else 0.0

        test_results = {r.name: r.passed for r in ordered}

        summary = {
            "passed": not failures, "executed": len(ordered), "failed": len(failures),
            "total_ms": total_ms, "suite_ms": suite_ms, "avg_restore_ms": avg_restore_ms,
            "mem_slots": slot_pool.max_slots, "jobs": effective_jobs, "init_build_ms": init_build_ms,
            "prereqs": prereqs,
            "kernel": {"version": kernel_info["version"], "hash": kernel_info["hash"], "cache_hit": kernel_info["cache_hit"]},
            "initrd": initrd_info, "erofs": erofs_info,
            "snapshot": {"key": snapshot.key, "path": str(snapshot.path), "cache_hit": snapshot.cache_hit, "cold_boot_ms": snapshot.cold_boot_ms, "save_ms": snapshot.save_ms, "size_bytes": snapshot.size_bytes},
            "test_results": test_results,
            "tests": [
                {
                    "name": r.name,
                    "passed": r.passed,
                    "elapsed_ms": r.elapsed_ms,
                    "restore_ms": r.restore_ms,
                    "detail": r.detail,
                    "error": r.error,
                    **({"metrics": r.metrics} if r.metrics else {}),
                }
                for r in ordered
            ],
            "crash_log": str(written_crash) if written_crash else None,
        }
        if as_json:
            print(json.dumps(summary, indent=2))
        else:
            snap_tag = "cache hit" if snapshot.cache_hit else f"saved {snapshot.save_ms:.0f}ms"
            erofs_note = f", erofs {erofs_info['pack_ms']:.1f}ms" if erofs_info else ""
            print(f"kest test: kernel {kernel_info['version']}, initrd {initrd_info['pack_ms']:.1f}ms{erofs_note}, cold boot {snapshot.cold_boot_ms:.1f}ms, snapshot {snapshot.key[:12]} ({snap_tag})")
            for r in ordered:
                if r.restore_ms > 0:
                    timing_tag = f"restore {r.restore_ms:.1f}ms"
                elif isinstance(r.metrics.get("cold_boot_ms"), (int, float)):
                    timing_tag = f"boot {r.metrics['cold_boot_ms']:.1f}ms"
                else:
                    timing_tag = "fresh KVM"
                print(f"[{'PASS' if r.passed else 'FAIL'}] {r.name:<28} {r.detail} ({timing_tag}, total {r.elapsed_ms:.1f}ms)")
                if r.error:
                    print(f"       error: {r.error}")
            if not failures:
                print(f"kest test: PASS ({len(ordered)} KVM test(s), avg restore {avg_restore_ms:.1f}ms, suite {suite_ms:.0f}ms, total {total_ms:.0f}ms)")
            else:
                print(f"kest test: FAIL ({len(failures)}/{len(ordered)} failed; crash log: {written_crash}, total {total_ms:.0f}ms)")
        return 0 if not failures else 1
    except Exception as exc:
        total_ms = round((time.perf_counter() - t_total) * 1000.0, 2)
        if as_json:
            print(json.dumps({"passed": False, "error": str(exc), "crash_log": str(crash_log) if crash_log.is_file() else None, "total_ms": total_ms}, indent=2))
        else:
            print(f"kest test: FAIL ({exc})", file=sys.stderr)
            if crash_log.is_file():
                print(f"  crash log: {crash_log}", file=sys.stderr)
        return 1


def _configure_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument("filter", nargs="?", default=None, help="Optional test name substring/glob filter.")
    parser.add_argument("--all", action="store_true", dest="run_all", help="Run all Tier 2 KVM tests.")
    parser.add_argument("-j", "--jobs", type=int, default=None, help="Max concurrent KVM forks.")
    parser.add_argument("--plant-panic", action="store_true", help="Plant a PID 1 panic to verify hard failure and symbolized crash.log.")
    parser.add_argument("--skip-prereqs", action="store_true", help="Skip Tier 0 and Tier 1 prerequisites (Tier 2 KVM only).")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit machine-readable JSON.")
    parser.add_argument("--root", type=Path, default=common.REPO_ROOT, help="Workspace root directory (defaults to repo root).")
    return parser


def add_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the `test` subcommand on an argparse subparsers object."""
    return _configure_parser(subparsers.add_parser("test", help="Tier 2 direct-boot KVM snapshot-fork tests and crash diagnostics (<10s)."))


def main(argv: list[str] | None = None) -> int:
    parser = _configure_parser(argparse.ArgumentParser(prog="tier2.py", description="Tier 2 direct-boot KVM snapshot-fork tests and crash diagnostics."))
    args = parser.parse_args(argv)
    return cmd_test(
        args.root.resolve(),
        filter_pat=args.filter,
        run_all=args.run_all,
        jobs=args.jobs,
        plant_panic=args.plant_panic,
        as_json=args.as_json,
        skip_prereqs=args.skip_prereqs,
    )


if __name__ == "__main__":
    raise SystemExit(main())
