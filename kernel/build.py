#!/usr/bin/env python3
"""Kest external pinned Linux kernel builder, cache manager, and KVM boot verifier.

Zero third-party dependencies (Python 3.11+ standard library only).
All downloads, build scratch directories, and compiled artifacts live outside
the git repository under ~/.cache/kest/kernel/ (or $KEST_CACHE_DIR/kernel/).
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import json
import os
import re
import select
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import urllib.parse
import urllib.request
from pathlib import Path

KERNEL_DIR = Path(__file__).resolve().parent
LOCK_FILE = KERNEL_DIR / "kernel.lock"
KCONFIG_FILE = KERNEL_DIR / "Kconfig.kest"
PATCHES_DIR = KERNEL_DIR / "patches"

# Bump whenever the build pipeline changes output semantics.
BUILD_SCHEMA_VERSION = "2"

SUPPORTED_ARCHES = {"x86_64"}

# Build-affecting environment variables scrubbed before invoking Kbuild so
# host shell settings cannot silently alter kernel output or bypass caching.
SCRUBBED_KBUILD_ENV = (
    "ARCH",
    "SUBARCH",
    "O",
    "MAKEFLAGS",
    "MFLAGS",
    "GNUMAKEFLAGS",
    "KCFLAGS",
    "KCPPFLAGS",
    "KAFLAGS",
    "CROSS_COMPILE",
    "LLVM",
    "LLVM_IAS",
    "CC",
    "LD",
    "HOSTCC",
    "HOSTCXX",
    "KCONFIG_CONFIG",
    "KCONFIG_OVERWRITECONFIG",
    "KCONFIG_ALLCONFIG",
    "INSTALL_MOD_PATH",
)

# Every symbol listed here MUST resolve to one of the allowed values in the
# final `.config` after `allnoconfig` + `olddefconfig`. In addition, EVERY
# assignment in `kernel/Kconfig.kest` is audited against `.config` so silent
# Kconfig dropouts are impossible.
REQUIRED_CONFIGS: dict[str, set[str]] = {
    # Core x86_64 & fast-boot
    "64BIT": {"y"},
    "SMP": {"y"},
    "BINFMT_ELF": {"y"},
    "BLK_DEV_INITRD": {"y"},
    "RD_GZIP": {"y"},
    "RD_ZSTD": {"y"},
    "DEVTMPFS": {"y"},
    "DEVTMPFS_MOUNT": {"y"},
    "PROC_FS": {"y"},
    "SYSFS": {"y"},
    "TMPFS": {"y"},
    "PRINTK": {"y"},
    "PRINTK_TIME": {"y"},
    "SERIAL_8250": {"y"},
    "SERIAL_8250_CONSOLE": {"y"},
    "EARLY_PRINTK": {"y"},
    "PCI": {"y"},
    "ACPI": {"y"},
    "ACPI_EC": {"y"},
    "EFIVAR_FS": {"y"},
    "RTC_CLASS": {"y"},
    "RTC_DRV_CMOS": {"y"},
    "MODULES": {"y"},
    # KVM & virtio (must be built-in =y for fast direct -kernel boot)
    "HYPERVISOR_GUEST": {"y"},
    "PARAVIRT": {"y"},
    "KVM_GUEST": {"y"},
    "VIRTIO_PCI": {"y"},
    "VIRTIO_MMIO": {"y"},
    "VIRTIO_BLK": {"y"},
    "VIRTIO_NET": {"y"},
    "VIRTIO_CONSOLE": {"y"},
    "VIRTIO_BALLOON": {"y"},
    "VIRTIO_INPUT": {"y"},
    "HW_RANDOM_VIRTIO": {"y"},
    "DRM": {"y"},
    "DRM_VIRTIO_GPU": {"y"},
    "DRM_VIRTIO_GPU_KMS": {"y"},
    "DRM_FBDEV_EMULATION": {"y"},
    "FB_DEVICE": {"y"},
    # Filesystems & immutable A/B base
    "EROFS_FS": {"y"},
    "EROFS_FS_XATTR": {"y"},
    "EROFS_FS_ZIP": {"y"},
    "EXT4_FS": {"y"},
    "VFAT_FS": {"y"},
    "BLK_DEV_DM": {"y"},
    "DM_VERITY": {"y"},
    "CRYPTO_SHA256": {"y"},
    "BLK_DEV_LOOP": {"y"},
    "OVERLAY_FS": {"y"},
    # Security, sandboxing, networking & async I/O
    "SECURITY": {"y"},
    "SECURITY_LANDLOCK": {"y"},
    "SECCOMP": {"y"},
    "SECCOMP_FILTER": {"y"},
    "NAMESPACES": {"y"},
    "UTS_NS": {"y"},
    "IPC_NS": {"y"},
    "USER_NS": {"y"},
    "PID_NS": {"y"},
    "NET_NS": {"y"},
    "CGROUPS": {"y"},
    "IO_URING": {"y"},
    "EPOLL": {"y"},
    "EVENTFD": {"y"},
    "TIMERFD": {"y"},
    "SIGNALFD": {"y"},
    "MEMFD_CREATE": {"y"},
    "UNIX": {"y"},
    "INET": {"y"},
    "PACKET": {"y"},
    "BPF": {"y"},
    "BPF_SYSCALL": {"y"},
    "DEBUG_INFO_BTF": {"y"},
    "SCHED_CLASS_EXT": {"y"},
    # Dell Latitude 5420 & KVM audio baseline drivers
    "INTEL_IDLE": {"y"},
    "X86_INTEL_PSTATE": {"y"},
    "SUSPEND": {"y"},
    "ACPI_BATTERY": {"y", "m"},
    "ACPI_AC": {"y", "m"},
    "ACPI_BUTTON": {"y", "m"},
    "ACPI_VIDEO": {"y", "m"},
    "ACPI_THERMAL": {"y", "m"},
    "BACKLIGHT_CLASS_DEVICE": {"y", "m"},
    "THERMAL": {"y"},
    "INT340X_THERMAL": {"y", "m"},
    "INTEL_PMC_CORE": {"y", "m"},
    "DRM_I915": {"y", "m"},
    "DRM_I915_USERPTR": {"y"},
    "CFG80211": {"y", "m"},
    "MAC80211": {"y", "m"},
    "IWLWIFI": {"y", "m"},
    "IWLMVM": {"y", "m"},
    "BT": {"y", "m"},
    "BT_HCIBTUSB": {"y", "m"},
    "BT_INTEL": {"y", "m"},
    "SOUND": {"y"},
    "SND": {"y"},
    "SND_PCM": {"y"},
    "SND_OSSEMUL": {"y"},
    "SND_PCM_OSS": {"y"},
    "SND_VIRTIO": {"y"},
    "SND_HDA_INTEL": {"y", "m"},
    "SND_HDA_CODEC_REALTEK": {"y", "m"},
    "SND_HDA_CODEC_HDMI": {"y", "m"},
    "SND_SOC": {"y", "m"},
    "SND_SOC_SOF_PCI": {"y", "m"},
    "SND_SOC_SOF_INTEL_TGL": {"y", "m"},
    "INPUT_EVDEV": {"y"},
    "KEYBOARD_ATKBD": {"y"},
    "HID_GENERIC": {"y"},
    "HID_MULTITOUCH": {"y", "m"},
    "PINCTRL": {"y"},
    "GPIOLIB": {"y"},
    "PINCTRL_TIGERLAKE": {"y", "m"},
    "MFD_INTEL_LPSS_PCI": {"y", "m"},
    "I2C_DESIGNWARE_PLATFORM": {"y", "m"},
    "I2C_I801": {"y", "m"},
    "I2C_HID_ACPI": {"y", "m"},
    "BLK_DEV_NVME": {"y", "m"},
    "NVME_CORE": {"y", "m"},
    "USB_XHCI_PCI": {"y", "m"},
    "TYPEC": {"y", "m"},
    "TYPEC_UCSI": {"y", "m"},
    "UCSI_ACPI": {"y", "m"},
    "USB_STORAGE": {"y", "m"},
    "USB_HID": {"y", "m"},
}

PANIC_PATTERNS = (
    "Kernel panic",
    "Oops:",
    "BUG:",
    "WARNING:",
    "Call Trace:",
    "general protection fault",
    "RIP: 0010:",
    "KEST_INIT_ERROR",
)

# Minimal freestanding zero-libc x86_64 PID 1 init binary used by --verify-boot.
# Enters via an explicit System V AMD64 ABI-aligned _start stub, measures
# CLOCK_BOOTTIME immediately, validates the syscall result before emitting
# KEST_INIT_HANDOFF to /dev/console (fd 1), and cleanly powers off.
VERIFY_INIT_C = r"""
typedef long i64;
typedef unsigned long u64;

struct timespec {
    i64 tv_sec;
    i64 tv_nsec;
};

static inline i64 sc1(i64 n, i64 a1) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
    return r;
}

static inline i64 sc2(i64 n, i64 a1, i64 a2) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
    return r;
}

static inline i64 sc3(i64 n, i64 a1, i64 a2, i64 a3) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
    return r;
}

static inline i64 sc4(i64 n, i64 a1, i64 a2, i64 a3, i64 a4) {
    i64 r;
    register i64 r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
    return r;
}

static char *put_str(char *p, const char *s) {
    while (*s) *p++ = *s++;
    return p;
}

static char *put_u64(char *p, u64 v) {
    char tmp[24];
    int i = 0;
    if (v == 0) {
        *p++ = '0';
        return p;
    }
    while (v > 0) {
        tmp[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i > 0) *p++ = tmp[--i];
    return p;
}

static void write_all(const char *buf, i64 total) {
    i64 off = 0;
    while (off < total) {
        /* SYS_write = 1 to fd 1 (/dev/console -> ttyS0) */
        i64 w = sc3(1, 1, (i64)(buf + off), total - off);
        if (w <= 0) break;
        off += w;
    }
}

__attribute__((used, noreturn))
void init_main(void) {
    struct timespec ts;
    ts.tv_sec = 0;
    ts.tv_nsec = 0;

    /* SYS_clock_gettime = 228, CLOCK_BOOTTIME = 7 */
    i64 rc = sc2(228, 7, (i64)&ts);

    char buf[128];
    char *p = buf;
    if (rc == 0 && (ts.tv_sec > 0 || ts.tv_nsec > 0)) {
        u64 us = (u64)ts.tv_sec * 1000000ULL + (u64)(ts.tv_nsec / 1000);
        p = put_str(p, "KEST_INIT_HANDOFF kernel_boot_us=");
        p = put_u64(p, us);
        *p++ = '\n';
    } else {
        p = put_str(p, "KEST_INIT_ERROR clock_gettime_failed\n");
    }
    write_all(buf, p - buf);

    /* SYS_reboot = 169: LINUX_REBOOT_MAGIC1, MAGIC2, POWER_OFF */
    sc4(169, 0xfee1dead, 0x28121969, 0x4321fedc, 0);
    /* Fallback: SYS_exit_group = 231 */
    sc1(231, 0);
    for (;;) {}
}

__asm__(
    ".section .text\n"
    ".global _start\n"
    "_start:\n"
    "    xor %rbp, %rbp\n"
    "    and $-16, %rsp\n"
    "    call init_main\n"
    "    ud2\n"
);
"""


def cache_root() -> Path:
    base = os.environ.get("KEST_CACHE_DIR")
    if base:
        return Path(base).expanduser().resolve() / "kernel"
    return Path.home() / ".cache" / "kest" / "kernel"


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def validate_tarball_url(url: str, *, allow_insecure_http: bool = False) -> str:
    parsed = urllib.parse.urlsplit(url)
    allowed_schemes = ("https", "http") if allow_insecure_http else ("https",)
    if parsed.scheme not in allowed_schemes or not parsed.netloc:
        raise ValueError(
            f"kernel.url must use {'/'.join(allowed_schemes)}:// with a valid host, got {url!r}"
        )
    if parsed.query or parsed.fragment:
        raise ValueError(f"kernel.url must not contain query or fragment components: {url!r}")
    raw_name = parsed.path.rsplit("/", 1)[-1]
    if (
        not raw_name
        or raw_name in (".", "..")
        or not re.fullmatch(r"[A-Za-z0-9._-]+", raw_name)
    ):
        raise ValueError(f"invalid tarball filename derived from URL {url!r}: {raw_name!r}")
    return raw_name


def load_lock(lock_path: Path = LOCK_FILE) -> dict[str, str]:
    if not lock_path.is_file():
        raise FileNotFoundError(f"missing kernel lockfile: {lock_path}")
    raw = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    k = raw.get("kernel")
    if not isinstance(k, dict):
        raise ValueError(f"{lock_path} must define a [kernel] table")
    for field in ("version", "arch", "url", "sha256"):
        if field not in k or not isinstance(k[field], str) or not k[field].strip():
            raise ValueError(f"{lock_path}: missing or invalid kernel.{field}")
    arch = k["arch"].strip()
    if arch not in SUPPORTED_ARCHES:
        raise ValueError(
            f"{lock_path}: unsupported kernel.arch {arch!r} (supported: {sorted(SUPPORTED_ARCHES)})"
        )
    url = k["url"].strip()
    validate_tarball_url(url)
    sha = k["sha256"].strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha):
        raise ValueError(f"{lock_path}: kernel.sha256 must be 64 hex chars, got {sha!r}")
    return {
        "version": k["version"].strip(),
        "channel": str(k.get("channel", "")).strip(),
        "arch": arch,
        "url": url,
        "sha256": sha,
    }


def list_patch_files(patches_dir: Path = PATCHES_DIR) -> list[Path]:
    if not patches_dir.is_dir():
        return []
    return sorted(
        p for p in patches_dir.rglob("*") if p.is_file() and p.suffix == ".patch"
    )


def _hash_field(h: "hashlib._Hash", label: str, data: bytes) -> None:
    h.update(f"{label}:{len(data)}\n".encode("utf-8"))
    h.update(data)
    h.update(b"\n")


def compute_cache_hash(
    lock: dict[str, str],
    lock_path: Path = LOCK_FILE,
    kconfig_path: Path = KCONFIG_FILE,
    patches_dir: Path = PATCHES_DIR,
) -> str:
    if not kconfig_path.is_file():
        raise FileNotFoundError(f"missing Kconfig fragment: {kconfig_path}")
    h = hashlib.sha256()
    _hash_field(h, "schema", BUILD_SCHEMA_VERSION.encode("utf-8"))
    _hash_field(h, "arch", lock["arch"].encode("utf-8"))
    _hash_field(h, "kernel.lock", lock_path.read_bytes())
    _hash_field(h, "Kconfig.kest", kconfig_path.read_bytes())
    req_canonical = json.dumps(
        {k: sorted(v) for k, v in sorted(REQUIRED_CONFIGS.items())},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    _hash_field(h, "required_configs", req_canonical)
    for patch in list_patch_files(patches_dir):
        rel = patch.relative_to(patches_dir).as_posix()
        _hash_field(h, f"patch:{rel}", patch.read_bytes())
    return h.hexdigest()


def parse_dot_config(config_path: Path) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in config_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("CONFIG_") and "=" in line:
            key, val = line.split("=", 1)
            parsed[key.removeprefix("CONFIG_")] = val
    return parsed


def parse_kconfig_fragment(kconfig_path: Path) -> list[tuple[str, str]]:
    """Parse every explicit CONFIG_* assignment and `# CONFIG_* is not set`."""
    entries: list[tuple[str, str]] = []
    unset_re = re.compile(r"^#\s*CONFIG_([A-Za-z0-9_]+)\s+is\s+not\s+set\s*$")
    for line in kconfig_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s:
            continue
        m = unset_re.match(s)
        if m:
            entries.append((m.group(1), "n"))
            continue
        if s.startswith("#"):
            continue
        if s.startswith("CONFIG_") and "=" in s:
            key, val = s.split("=", 1)
            entries.append((key.removeprefix("CONFIG_"), val.strip()))
    return entries


def verify_required_configs(config_path: Path, kconfig_path: Path | None = KCONFIG_FILE) -> None:
    resolved = parse_dot_config(config_path)
    failures: list[str] = []

    for sym, allowed in sorted(REQUIRED_CONFIGS.items()):
        actual = resolved.get(sym, "n")
        if actual not in allowed:
            want = "/".join(sorted(allowed))
            failures.append(f"  [required] CONFIG_{sym}: expected {want}, got {actual}")

    if kconfig_path is not None and kconfig_path.is_file():
        for sym, wanted in parse_kconfig_fragment(kconfig_path):
            actual = resolved.get(sym, "n")
            if wanted == "m":
                ok = actual in ("m", "y")
            else:
                ok = actual == wanted
            if not ok:
                failures.append(
                    f"  [fragment] CONFIG_{sym}: Kconfig.kest requested {wanted}, got {actual}"
                )

    if failures:
        detail = "\n".join(failures)
        raise RuntimeError(
            f"Kconfig verification failed for resolved {config_path}:\n{detail}"
        )


def load_valid_cache(
    artifact_dir: Path,
    expected_hash: str,
    kconfig_path: Path | None = KCONFIG_FILE,
) -> dict | None:
    meta_path = artifact_dir / "meta.json"
    vmlinuz_path = artifact_dir / "vmlinuz"
    sysmap_path = artifact_dir / "System.map"
    config_path = artifact_dir / ".config"
    modules_dir = artifact_dir / "modules"
    if not (
        meta_path.is_file()
        and vmlinuz_path.is_file()
        and sysmap_path.is_file()
        and config_path.is_file()
        and modules_dir.is_dir()
    ):
        return None
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(
            f"[kest-kernel] warning: unreadable cache metadata in {artifact_dir} ({exc}); rebuilding",
            file=sys.stderr,
        )
        return None
    if not isinstance(meta, dict):
        print(
            f"[kest-kernel] warning: invalid cache metadata object in {artifact_dir}; rebuilding",
            file=sys.stderr,
        )
        return None
    if meta.get("hash") != expected_hash:
        print(
            f"[kest-kernel] warning: cache hash mismatch in {artifact_dir}; rebuilding",
            file=sys.stderr,
        )
        return None
    recorded_sha = meta.get("vmlinuz_sha256")
    actual_sha = sha256_file(vmlinuz_path)
    if not isinstance(recorded_sha, str) or actual_sha != recorded_sha:
        print(
            f"[kest-kernel] warning: cached vmlinuz SHA-256 mismatch in {artifact_dir} "
            f"(expected {recorded_sha}, actual {actual_sha}); rebuilding",
            file=sys.stderr,
        )
        return None
    try:
        verify_required_configs(config_path, kconfig_path=kconfig_path)
    except RuntimeError as exc:
        print(
            f"[kest-kernel] warning: cached .config failed verification in {artifact_dir}; rebuilding\n{exc}",
            file=sys.stderr,
        )
        return None
    return meta


def ensure_tarball(
    lock: dict[str, str],
    root: Path,
    *,
    allow_insecure_http: bool = False,
) -> Path:
    downloads_dir = root / "downloads"
    locks_dir = root / ".locks"
    downloads_dir.mkdir(parents=True, exist_ok=True)
    locks_dir.mkdir(parents=True, exist_ok=True)

    url = lock["url"]
    expected_sha = lock["sha256"]
    filename = validate_tarball_url(url, allow_insecure_http=allow_insecure_http)
    target = downloads_dir / filename

    lock_file = locks_dir / f"download-{filename}.lock"
    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if target.is_file():
            actual = sha256_file(target)
            if actual != expected_sha:
                raise RuntimeError(
                    f"SHA-256 mismatch for cached tarball {target}:\n"
                    f"  expected: {expected_sha}\n"
                    f"  actual:   {actual}"
                )
            return target

        part = downloads_dir / f"{filename}.part.{os.getpid()}"
        print(f"[kest-kernel] downloading {url}", file=sys.stderr)
        h = hashlib.sha256()
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "kest-kernel-builder/2"})
            with urllib.request.urlopen(req, timeout=300) as resp, part.open("wb") as out:
                while True:
                    chunk = resp.read(1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
                    h.update(chunk)
            actual = h.hexdigest()
            if actual != expected_sha:
                part.unlink(missing_ok=True)
                raise RuntimeError(
                    f"SHA-256 mismatch for downloaded tarball {url}:\n"
                    f"  expected: {expected_sha}\n"
                    f"  actual:   {actual}"
                )
            os.replace(part, target)
        except BaseException:
            part.unlink(missing_ok=True)
            raise
    return target


def make_clean_kbuild_env(kconfig_path: Path) -> dict[str, str]:
    env = os.environ.copy()
    for var in SCRUBBED_KBUILD_ENV:
        env.pop(var, None)
    env["KCONFIG_ALLCONFIG"] = str(kconfig_path)
    env.setdefault("KBUILD_BUILD_USER", "kest")
    env.setdefault("KBUILD_BUILD_HOST", "kest-factory")
    return env


def run_cmd(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> None:
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def build_kernel(
    lock: dict[str, str],
    cache_hash: str,
    root: Path,
    *,
    force: bool = False,
    kconfig_path: Path = KCONFIG_FILE,
    patches_dir: Path = PATCHES_DIR,
) -> tuple[dict, bool]:
    artifact_dir = root / cache_hash
    locks_dir = root / ".locks"
    locks_dir.mkdir(parents=True, exist_ok=True)
    lock_file = locks_dir / f"{cache_hash}.lock"

    # Shared-lock fast path: safe against concurrent --force swaps.
    if not force:
        with lock_file.open("a+") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
            cached = load_valid_cache(artifact_dir, cache_hash, kconfig_path=kconfig_path)
            if cached is not None:
                return cached, True

    with lock_file.open("a+") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)

        # Re-check cache after acquiring exclusive lock (another worktree may have just finished).
        if not force:
            cached = load_valid_cache(artifact_dir, cache_hash, kconfig_path=kconfig_path)
            if cached is not None:
                return cached, True

        t_start = time.monotonic()
        tarball = ensure_tarball(lock, root)
        arch = lock["arch"]
        jobs = str(os.cpu_count() or 4)

        work_dir = Path(tempfile.mkdtemp(prefix=f".work-{cache_hash[:12]}-", dir=root))
        staging_dir = Path(tempfile.mkdtemp(prefix=f".tmp-{cache_hash[:12]}-", dir=root))

        try:
            src_parent = work_dir / "src"
            build_dir = work_dir / "build"
            src_parent.mkdir()
            build_dir.mkdir()

            print(f"[kest-kernel] extracting {tarball.name} ...", file=sys.stderr)
            if shutil.which("tar"):
                run_cmd(
                    [
                        "tar",
                        "--no-same-owner",
                        "--no-same-permissions",
                        "-xf",
                        str(tarball),
                        "-C",
                        str(src_parent),
                    ]
                )
            else:
                with tarfile.open(tarball, "r:*") as tf:
                    tf.extractall(src_parent, filter="data")

            entries = [p for p in src_parent.iterdir() if p.is_dir()]
            if len(entries) != 1:
                raise RuntimeError(f"expected single top-level directory in {tarball}, found {entries}")
            src_dir = entries[0]

            for patch in list_patch_files(patches_dir):
                print(f"[kest-kernel] applying patch {patch.name}", file=sys.stderr)
                run_cmd(["patch", "--batch", "--forward", "-p1", "-i", str(patch)], cwd=src_dir)

            kbuild_env = make_clean_kbuild_env(kconfig_path)

            print("[kest-kernel] resolving Kconfig ...", file=sys.stderr)
            run_cmd(
                ["make", "-C", str(src_dir), f"O={build_dir}", f"ARCH={arch}", "allnoconfig"],
                env=kbuild_env,
            )
            run_cmd(
                ["make", "-C", str(src_dir), f"O={build_dir}", f"ARCH={arch}", "olddefconfig"],
                env=kbuild_env,
            )
            resolved_config = build_dir / ".config"
            verify_required_configs(resolved_config, kconfig_path=kconfig_path)
            fragment_count = len(parse_kconfig_fragment(kconfig_path))
            print(
                f"[kest-kernel] verified {len(REQUIRED_CONFIGS)} required symbols "
                f"and {fragment_count} Kconfig.kest entries",
                file=sys.stderr,
            )

            print(f"[kest-kernel] compiling Linux {lock['version']} ({arch}) with -j{jobs} ...", file=sys.stderr)
            run_cmd(
                [
                    "make",
                    "-C",
                    str(src_dir),
                    f"O={build_dir}",
                    f"ARCH={arch}",
                    f"-j{jobs}",
                    "bzImage",
                    "modules",
                ],
                env=kbuild_env,
            )

            modules_dir = staging_dir / "modules"
            modules_dir.mkdir(parents=True, exist_ok=True)
            run_cmd(
                [
                    "make",
                    "-C",
                    str(src_dir),
                    f"O={build_dir}",
                    f"ARCH={arch}",
                    f"INSTALL_MOD_PATH={modules_dir}",
                    "DEPMOD=true",
                    "modules_install",
                ],
                env=kbuild_env,
            )

            bzimage = build_dir / "arch" / arch / "boot" / "bzImage"
            if not bzimage.is_file():
                raise FileNotFoundError(f"expected kernel image not found at {bzimage}")

            vmlinuz_out = staging_dir / "vmlinuz"
            shutil.copy2(bzimage, vmlinuz_out)
            shutil.copy2(build_dir / "System.map", staging_dir / "System.map")
            shutil.copy2(resolved_config, staging_dir / ".config")

            # Remove build/source symlinks inside installed modules so cached tree is hermetic.
            for link in modules_dir.rglob("*"):
                if link.is_symlink() and link.name in ("build", "source"):
                    link.unlink()

            module_count = sum(1 for p in modules_dir.rglob("*.ko*") if p.is_file())
            elapsed = round(time.monotonic() - t_start, 3)
            meta = {
                "version": lock["version"],
                "channel": lock["channel"],
                "arch": arch,
                "hash": cache_hash,
                "vmlinuz_sha256": sha256_file(vmlinuz_out),
                "vmlinuz_bytes": vmlinuz_out.stat().st_size,
                "module_count": module_count,
                "build_seconds": elapsed,
                "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            }
            (staging_dir / "meta.json").write_text(
                json.dumps(meta, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )

            # Atomic publish with rollback safety when replacing an existing artifact dir.
            old_parent: Path | None = None
            old_backup: Path | None = None
            if artifact_dir.exists():
                old_parent = Path(tempfile.mkdtemp(prefix=f".old-{cache_hash[:12]}-", dir=root))
                old_backup = old_parent / "prev"
                os.rename(artifact_dir, old_backup)
            try:
                os.rename(staging_dir, artifact_dir)
            except BaseException:
                if old_backup is not None and old_backup.exists() and not artifact_dir.exists():
                    os.rename(old_backup, artifact_dir)
                if old_parent is not None and old_parent.exists():
                    shutil.rmtree(old_parent, ignore_errors=True)
                raise
            if old_parent is not None and old_parent.exists():
                shutil.rmtree(old_parent, ignore_errors=True)
            return meta, False
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)
            if staging_dir.exists():
                shutil.rmtree(staging_dir, ignore_errors=True)


def build_newc_initrd(entries: list[tuple[str, bytes, int]], out_path: Path) -> None:
    """Write a minimal SVR4 'newc' cpio archive for initramfs."""
    chunks: list[bytes] = []
    ino = 1

    def pad4(n: int) -> bytes:
        rem = n % 4
        return b"\x00" * ((4 - rem) % 4)

    def add_entry(name: str, data: bytes, mode: int) -> None:
        nonlocal ino
        name_bytes = name.encode("utf-8") + b"\x00"
        header = (
            f"070701"
            f"{ino:08X}"
            f"{mode:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{1:08X}"
            f"{0:08X}"
            f"{len(data):08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{0:08X}"
            f"{len(name_bytes):08X}"
            f"{0:08X}"
        ).encode("ascii")
        ino += 1
        chunks.append(header)
        chunks.append(name_bytes)
        chunks.append(pad4(len(header) + len(name_bytes)))
        chunks.append(data)
        chunks.append(pad4(len(data)))

    for name, data, mode in entries:
        add_entry(name, data, mode)
    add_entry("TRAILER!!!", b"", 0)
    out_path.write_bytes(b"".join(chunks))


def verify_boot(vmlinuz_path: Path, max_boot_ms: float = 500.0) -> dict:
    if not shutil.which("qemu-system-x86_64"):
        raise RuntimeError("qemu-system-x86_64 not found in PATH")
    if not shutil.which("gcc"):
        raise RuntimeError("gcc not found in PATH")
    if not os.access("/dev/kvm", os.R_OK | os.W_OK):
        raise RuntimeError("/dev/kvm is not accessible; KVM is required for --verify-boot")

    with tempfile.TemporaryDirectory(prefix="kest-kernel-boot-") as td:
        tmp = Path(td)
        init_c = tmp / "init.c"
        init_bin = tmp / "init"
        initrd = tmp / "initrd.cpio"

        init_c.write_text(VERIFY_INIT_C, encoding="utf-8")
        run_cmd(
            [
                "gcc",
                "-ffreestanding",
                "-fno-builtin",
                "-nostdlib",
                "-static",
                "-Os",
                "-fno-stack-protector",
                "-fno-asynchronous-unwind-tables",
                "-Wl,--build-id=none",
                "-o",
                str(init_bin),
                str(init_c),
            ]
        )
        init_bytes = init_bin.read_bytes()
        build_newc_initrd([("init", init_bytes, 0o100755)], initrd)

        qemu_cmd = [
            "qemu-system-x86_64",
            "-machine",
            "pc,accel=kvm",
            "-cpu",
            "host",
            "-m",
            "256M",
            "-nodefaults",
            "-display",
            "none",
            "-serial",
            "stdio",
            "-no-reboot",
            "-kernel",
            str(vmlinuz_path),
            "-initrd",
            str(initrd),
            "-append",
            "console=ttyS0 loglevel=5 no_timer_check random.trust_cpu=on 8250.nr_uarts=1 panic_on_warn=1 panic=-1 rdinit=/init",
        ]

        t0 = time.monotonic()
        proc = subprocess.Popen(
            qemu_cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        output_buf = bytearray()
        handoff_wall_ms: float | None = None
        deadline = t0 + 15.0

        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    raise RuntimeError(
                        f"QEMU boot timed out after 15s.\nOutput:\n{output_buf.decode('utf-8', 'replace')}"
                    )
                ready, _, _ = select.select([fd], [], [], min(0.05, remaining))
                if ready:
                    chunk = os.read(fd, 4096)
                    if not chunk:
                        break
                    output_buf.extend(chunk)
                    if handoff_wall_ms is None and b"KEST_INIT_HANDOFF" in output_buf:
                        handoff_wall_ms = (time.monotonic() - t0) * 1000.0
                elif proc.poll() is not None:
                    while True:
                        chunk = os.read(fd, 4096)
                        if not chunk:
                            break
                        output_buf.extend(chunk)
                        if handoff_wall_ms is None and b"KEST_INIT_HANDOFF" in output_buf:
                            handoff_wall_ms = (time.monotonic() - t0) * 1000.0
                    break
            rc = proc.wait(timeout=5.0)
            total_wall_ms = (time.monotonic() - t0) * 1000.0
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

        serial_text = output_buf.decode("utf-8", "replace")
        found_errors = [pat for pat in PANIC_PATTERNS if pat in serial_text]
        if found_errors:
            raise RuntimeError(
                f"Kernel errors detected during boot ({', '.join(found_errors)}):\n{serial_text}"
            )
        if rc != 0:
            raise RuntimeError(f"QEMU exited with non-zero status {rc}:\n{serial_text}")
        m = re.search(r"KEST_INIT_HANDOFF kernel_boot_us=(\d+)", serial_text)
        if not m or handoff_wall_ms is None:
            raise RuntimeError(f"Missing KEST_INIT_HANDOFF marker in serial output:\n{serial_text}")

        kernel_boot_us = int(m.group(1))
        if kernel_boot_us <= 0:
            raise RuntimeError(f"Invalid kernel_boot_us={kernel_boot_us} (expected > 0)")
        kernel_boot_ms = kernel_boot_us / 1000.0
        if handoff_wall_ms >= max_boot_ms:
            raise RuntimeError(
                f"Wall-clock KVM boot handoff {handoff_wall_ms:.1f} ms exceeded {max_boot_ms:.0f} ms budget"
            )
        if kernel_boot_ms >= max_boot_ms:
            raise RuntimeError(
                f"Kernel boot timestamp {kernel_boot_ms:.1f} ms exceeded {max_boot_ms:.0f} ms budget"
            )

        return {
            "passed": True,
            "wall_handoff_ms": round(handoff_wall_ms, 2),
            "wall_total_ms": round(total_wall_ms, 2),
            "kernel_boot_ms": round(kernel_boot_ms, 2),
            "init_bytes": len(init_bytes),
            "initrd_bytes": initrd.stat().st_size,
            "qemu_cmd": " ".join(qemu_cmd),
            "serial_output": serial_text.strip(),
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, cache, and verify Kest's pinned external Linux kernel."
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--print-hash", action="store_true", help="Print content-addressed hash only.")
    parser.add_argument("--print-vmlinuz", action="store_true", help="Ensure built and print vmlinuz path.")
    parser.add_argument("--force", action="store_true", help="Force rebuild even if cached.")
    parser.add_argument(
        "--verify-boot",
        action="store_true",
        help="Boot cached vmlinuz in KVM with a minimal /init and verify <500ms handoff.",
    )
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    lock = load_lock()
    cache_hash = compute_cache_hash(lock)

    if args.print_hash:
        print(cache_hash)
        return 0

    root = cache_root()
    meta, cache_hit = build_kernel(lock, cache_hash, root, force=args.force)
    artifact_dir = root / cache_hash
    vmlinuz = artifact_dir / "vmlinuz"

    if args.print_vmlinuz:
        print(vmlinuz)
        return 0

    boot_result = None
    if args.verify_boot:
        boot_result = verify_boot(vmlinuz)

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    summary = {
        "version": meta["version"],
        "arch": meta["arch"],
        "hash": cache_hash,
        "cache_hit": cache_hit,
        "elapsed_ms": elapsed_ms,
        "artifact_dir": str(artifact_dir),
        "vmlinuz": str(vmlinuz),
        "system_map": str(artifact_dir / "System.map"),
        "config": str(artifact_dir / ".config"),
        "modules_dir": str(artifact_dir / "modules"),
        "vmlinuz_sha256": meta["vmlinuz_sha256"],
        "vmlinuz_bytes": meta["vmlinuz_bytes"],
        "module_count": meta["module_count"],
        "build_seconds": meta["build_seconds"],
    }
    if boot_result is not None:
        summary["boot_verify"] = boot_result

    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        status = "cache hit" if cache_hit else f"built in {meta['build_seconds']}s"
        size_mib = meta["vmlinuz_bytes"] / (1024 * 1024)
        print(
            f"kest-kernel {meta['version']} ({meta['arch']}) [{status}, {elapsed_ms:.1f}ms]\n"
            f"  hash:    {cache_hash}\n"
            f"  vmlinuz: {vmlinuz} ({size_mib:.2f} MiB, {meta['module_count']} modules)"
        )
        if boot_result is not None:
            print(
                f"  kvm boot: PASS "
                f"(wall_handoff={boot_result['wall_handoff_ms']:.1f}ms, "
                f"kernel={boot_result['kernel_boot_ms']:.1f}ms, "
                f"total={boot_result['wall_total_ms']:.1f}ms)"
            )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(1)
