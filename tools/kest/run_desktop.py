#!/usr/bin/env python3
"""Interactive DRM/KMS Kest OS desktop launcher (`./kest run`).

Zero third-party dependencies (Python 3.11+ standard library only).
Boots the static-musl `kest-desktop` binary on the pinned Kest Linux kernel
under KVM with `virtio-gpu-pci` (DRM/KMS dumb scanout), `virtio-keyboard-pci`,
and persistent ext4 `/data` storage in under 1 second.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Mapping

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import common  # noqa: E402
import look  # noqa: E402
import tier2  # noqa: E402
import tier2_phase1  # noqa: E402

DEFAULT_WIDTH = 1024
DEFAULT_HEIGHT = 768
DEFAULT_MEM_MB = 256
MIN_WIDTH = 320
MAX_WIDTH = 4096
MIN_HEIGHT = 240
MAX_HEIGHT = 2160
MIN_MEM_MB = 128
DESKTOP_BOOT_BUDGET_MS = 1000.0
ALLOWED_DISPLAYS = ("auto", "gtk", "sdl", "egl-headless", "none")
_CLEAN_QMP_SHUTDOWN_REASONS = frozenset({"guest-shutdown", "host-ui", "host-qmp-quit", "host-signal"})


def detect_qemu_display_backends(qemu_bin: str = "qemu-system-x86_64") -> set[str]:
    """Query QEMU's supported `-display` backends via `-display help`."""
    proc = common.run([qemu_bin, "-display", "help"])
    if proc.returncode != 0:
        return set()
    backends: set[str] = set()
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        token = line.strip()
        if not token or token.lower().startswith("available") or " " in token:
            continue
        backends.add(token)
    return backends


def resolve_display_backend(
    requested: str,
    *,
    env: Mapping[str, str] | None = None,
    available: set[str] | None = None,
) -> str:
    """Resolve `--display` into a concrete QEMU `-display` value."""
    if requested not in ALLOWED_DISPLAYS:
        raise ValueError(
            f"unsupported --display {requested!r} (expected one of {', '.join(ALLOWED_DISPLAYS)})"
        )
    if requested != "auto":
        return requested

    env_map = os.environ if env is None else env
    has_gui_env = bool(env_map.get("DISPLAY") or env_map.get("WAYLAND_DISPLAY"))
    avail = detect_qemu_display_backends() if available is None else available

    if has_gui_env:
        for preferred in ("gtk", "sdl"):
            if preferred in avail:
                return preferred
    if "egl-headless" in avail:
        return "egl-headless"
    return "none"


def validate_run_dimensions(width: int, height: int, memory_mb: int) -> None:
    if width < MIN_WIDTH or width > MAX_WIDTH:
        raise ValueError(f"--width must be in {MIN_WIDTH}..={MAX_WIDTH}, got {width}")
    if height < MIN_HEIGHT or height > MAX_HEIGHT:
        raise ValueError(f"--height must be in {MIN_HEIGHT}..={MAX_HEIGHT}, got {height}")
    if memory_mb < MIN_MEM_MB:
        raise ValueError(f"--memory must be >= {MIN_MEM_MB} MB, got {memory_mb}")


def validate_run_flags(
    *,
    dry_run: bool,
    smoke_test: bool,
    ephemeral: bool,
    data_disk: Path | None,
) -> None:
    if dry_run and smoke_test:
        raise ValueError("--dry-run and --smoke-test are mutually exclusive")
    if ephemeral and data_disk is not None:
        raise ValueError("--ephemeral cannot be combined with --data-disk")


def build_desktop_qemu_cmd(
    *,
    vmlinuz: Path,
    initrd: Path,
    width: int,
    height: int,
    memory_mb: int,
    display: str,
    data_disk: Path | None,
    interactive: bool,
    extra_append: str = "",
) -> list[str]:
    """Build a direct-boot KVM QEMU command for `kest-desktop`."""
    append_parts = [
        "console=ttyS0",
        "loglevel=5",
        "panic_on_warn=1",
        "panic=-1",
        "rdinit=/init",
        "vt.global_cursor_default=0",
    ]
    if interactive:
        append_parts.append("KEST_DESKTOP_INTERACTIVE=1")
    if data_disk is not None:
        append_parts.append("KEST_DATA_DEV=/dev/vda")
    else:
        append_parts.append("KEST_DATA_DEV=")
    if extra_append.strip():
        append_parts.append(extra_append.strip())

    cmd = [
        "qemu-system-x86_64",
        "-machine", "pc,accel=kvm",
        "-cpu", "host",
        "-m", f"{memory_mb}M",
        "-nodefaults",
        "-display", display,
        "-no-reboot",
        "-kernel", str(vmlinuz),
        "-initrd", str(initrd),
        "-append", " ".join(append_parts),
        "-object", "rng-random,filename=/dev/urandom,id=rng0",
        "-device", "virtio-rng-pci,rng=rng0",
        "-device", f"virtio-gpu-pci,xres={width},yres={height}",
        "-device", "virtio-keyboard-pci,id=kbd0",
    ]
    if data_disk is not None:
        cmd.extend(tier2_phase1.virtio_blk_args(data_disk, drive_id="data0"))
    return cmd


def ensure_desktop_artifacts(root: Path) -> tuple[dict[str, Any], dict[str, Any], float]:
    """Ensure pinned kernel, static `kest-desktop` musl binary, and initrd are built and cached."""
    kernel_info = tier2.query_kernel_info(root)
    desktop_bin, build_ms = tier2.build_kest_desktop(root)
    initrd_info = look.pack_look_initrd(
        desktop_bin, tier2.workspace_cache_root(root) / "initrds"
    )
    return kernel_info, initrd_info, build_ms


def _extract_guest_error_detail(serial_text: str) -> str | None:
    for line in serial_text.splitlines():
        s = line.strip()
        if s.startswith("KEST_INIT_ERROR") or s.startswith("ERR "):
            return s
    return None


def _pump_stream(stream: Any, bucket: list[bytes], mirror_out: Any | None) -> None:
    """Stream pipe output incrementally via unbuffered `os.read` so short lines appear live."""
    if stream is None:
        return
    try:
        fd = stream.fileno()
    except (AttributeError, OSError, ValueError):
        return
    try:
        while True:
            chunk = os.read(fd, 4096)
            if not chunk:
                break
            bucket.append(chunk)
            if mirror_out is not None:
                mirror_out.write(chunk)
                mirror_out.flush()
    except OSError:
        pass


def _evaluate_interactive_exit(
    *,
    returncode: int,
    serial_text: str,
    shutdown_reason: str | None,
) -> str | None:
    """Return an error string if an interactive QEMU run exited abnormally or panicked."""
    matched = tier2.detect_kernel_failures(serial_text)
    if matched:
        guest_err = _extract_guest_error_detail(serial_text)
        extra = f" ({guest_err})" if guest_err else ""
        return f"guest kernel/init failure detected: {', '.join(matched)}{extra}"
    if shutdown_reason is None:
        return (
            f"missing QMP SHUTDOWN event (unexpected QEMU exit, status {returncode})"
        )
    if shutdown_reason not in _CLEAN_QMP_SHUTDOWN_REASONS:
        return f"abnormal guest shutdown reason: {shutdown_reason!r}"
    if returncode != 0:
        return f"QEMU exited with status {returncode}"
    return None


def _run_interactive_supervised(
    root: Path,
    base_cmd: list[str],
    *,
    kernel_info: dict[str, Any],
    forward_serial: bool,
) -> tuple[int, str | None, str | None, str | None]:
    """Launch interactive QEMU with QMP shutdown inspection and serial panic detection.

    Returns `(returncode, shutdown_reason, error_message, crash_log_path)`.
    """
    sysmap_path = Path(kernel_info.get("system_map", ""))
    sym_map = tier2.KernelSymbolMap.from_file(sysmap_path) if sysmap_path.is_file() else None

    with contextlib.ExitStack() as stack:
        td_path = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="kest-run-live-", dir="/tmp")))
        qmp_sock = td_path / "qmp.sock"
        qmp_srv = tier2._bind_unix_listener(qmp_sock, timeout_s=10.0)
        cmd = base_cmd + [
            "-serial", "stdio",
            "-qmp", f"unix:{qmp_sock},server=off",
        ]

        proc = subprocess.Popen(
            cmd,
            stdin=None if forward_serial else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        stack.callback(tier2._terminate_qemu_process, proc)

        serial_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []

        t_out = threading.Thread(
            target=_pump_stream,
            args=(proc.stdout, serial_chunks, sys.stdout.buffer if forward_serial else None),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump_stream,
            args=(proc.stderr, stderr_chunks, sys.stderr.buffer if forward_serial else None),
            daemon=True,
        )
        t_out.start()
        t_err.start()

        qmp: tier2.QmpClient | None = None
        try:
            qmp_conn, _ = qmp_srv.accept()
            stack.callback(qmp_conn.close)
            qmp = tier2.QmpClient(qmp_conn, timeout_s=5.0)
            stack.callback(qmp.close)
        except OSError:
            qmp = None
        finally:
            qmp_srv.close()

        shutdown_reason: str | None = None
        try:
            while proc.poll() is None:
                if qmp is not None:
                    for ev in qmp.pop_events("SHUTDOWN"):
                        data = ev.get("data")
                        if isinstance(data, dict) and isinstance(data.get("reason"), str):
                            shutdown_reason = data["reason"]
                time.sleep(0.05)
        except KeyboardInterrupt:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
            shutdown_reason = "host-signal"

        rc = proc.wait(timeout=5.0)
        if qmp is not None and shutdown_reason is None:
            for ev in qmp.pop_events("SHUTDOWN"):
                data = ev.get("data")
                if isinstance(data, dict) and isinstance(data.get("reason"), str):
                    shutdown_reason = data["reason"]

        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)

        serial_text = b"".join(serial_chunks).decode("utf-8", errors="replace")
        stderr_text = b"".join(stderr_chunks).decode("utf-8", errors="replace")

        err = _evaluate_interactive_exit(
            returncode=rc,
            serial_text=serial_text,
            shutdown_reason=shutdown_reason,
        )
        crash_log_str: str | None = None
        if err is not None:
            matched = tier2.detect_kernel_failures(serial_text)
            crash_path, _ = tier2.write_crash_log(
                root,
                test_name="kest_run",
                reason=err,
                matched_patterns=matched,
                qemu_cmd=cmd,
                serial_text=serial_text,
                stderr_text=stderr_text,
                sym_map=sym_map,
            )
            crash_log_str = str(crash_path)
        return rc, shutdown_reason, err, crash_log_str


def run_desktop_smoke_test(
    root: Path,
    *,
    width: int = DEFAULT_WIDTH,
    height: int = DEFAULT_HEIGHT,
    memory_mb: int = DEFAULT_MEM_MB,
    data_disk: Path | None = None,
    ephemeral: bool = False,
) -> dict[str, Any]:
    """Headless KVM smoke test proving `<1s` cold boot, live DRM/KMS frame, and clean shutdown."""
    t_total = time.perf_counter()
    kernel_info, initrd_info, build_ms = ensure_desktop_artifacts(root)
    sysmap_path = Path(kernel_info.get("system_map", ""))
    sym_map = tier2.KernelSymbolMap.from_file(sysmap_path) if sysmap_path.is_file() else None
    slot_pool = tier2.MemorySlotPool(
        max_slots=tier2.compute_slot_count(vm_mem_mb=memory_mb)
    )

    with contextlib.ExitStack() as stack:
        scratch = Path(
            stack.enter_context(tempfile.TemporaryDirectory(prefix="kest-run-smoke-", dir="/tmp"))
        )
        disk_path: Path | None
        if ephemeral:
            disk_path = None
        elif data_disk is not None:
            disk_path = data_disk
            if not disk_path.is_file():
                tier2_phase1.create_ext4_image(disk_path)
        else:
            disk_path = tier2_phase1.create_ext4_image(scratch / "desktop-data.ext4")

        base_cmd = build_desktop_qemu_cmd(
            vmlinuz=Path(kernel_info["vmlinuz"]),
            initrd=Path(initrd_info["path"]),
            width=width,
            height=height,
            memory_mb=memory_mb,
            display="none",
            data_disk=disk_path,
            interactive=False,
        )

        try:
            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-run-",
                timeout_s=15.0,
            ) as booted:
                vm, cold_boot_ms = booted
                ready_lines = [
                    ln for ln in vm.serial.lines() if ln.startswith("KEST_DESKTOP_READY ")
                ]
                if not ready_lines:
                    raise RuntimeError("guest never emitted KEST_DESKTOP_READY banner")
                ready_line = ready_lines[0]
                if cold_boot_ms >= DESKTOP_BOOT_BUDGET_MS:
                    raise AssertionError(
                        f"desktop cold boot took {cold_boot_ms:.1f}ms (budget < {DESKTOP_BOOT_BUDGET_MS:.0f}ms)"
                    )

                ppm_path = scratch / "desktop-smoke.ppm"
                img = look._capture_stable_screendump(
                    vm.qmp, ppm_path, width, height, timeout_s=3.0
                )
                status_reply = vm.send_and_expect(
                    "DESKTOP_STATUS",
                    lambda ln: ln.startswith("DESKTOP_STATUS ") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if not status_reply.startswith("DESKTOP_STATUS "):
                    raise RuntimeError(f"DESKTOP_STATUS failed: {status_reply!r}")

                po_reply = vm.send_and_expect(
                    "POWEROFF",
                    lambda ln: ln == "POWEROFF_BEGIN" or ln.startswith("ERR "),
                    timeout_s=5.0,
                    allow_eof=True,
                )
                if po_reply != "POWEROFF_BEGIN":
                    raise RuntimeError(f"POWEROFF failed: {po_reply!r}")
                vm.wait_for_clean_exit(timeout_s=5.0, require_qmp_shutdown_reason="guest-shutdown")
        except tier2.KernelCrashError as exc:
            guest_err = _extract_guest_error_detail(exc.serial_text)
            detail = f"{exc} ({guest_err})" if guest_err else str(exc)
            crash_path, _ = tier2.write_crash_log(
                root,
                test_name="kest_run_smoke",
                reason=detail,
                matched_patterns=exc.matched_patterns,
                qemu_cmd=exc.qemu_cmd or base_cmd,
                serial_text=exc.serial_text,
                stderr_text=exc.stderr_text,
                sym_map=sym_map,
            )
            raise RuntimeError(f"{detail}; crash log: {crash_path}") from exc

        if disk_path is not None:
            tier2_phase1.assert_ext4_clean_unmounted(disk_path)

    return {
        "passed": True,
        "mode": "smoke-test",
        "cold_boot_ms": cold_boot_ms,
        "budget_ms": DESKTOP_BOOT_BUDGET_MS,
        "width": img.width,
        "height": img.height,
        "ready_banner": ready_line,
        "status": status_reply,
        "persistent_disk": str(disk_path) if disk_path is not None else None,
        "build_ms": build_ms,
        "total_ms": round((time.perf_counter() - t_total) * 1000.0, 2),
    }


def cmd_run(
    root: Path,
    *,
    display: str = "auto",
    width: int = DEFAULT_WIDTH,
    height: int = DEFAULT_HEIGHT,
    memory_mb: int = DEFAULT_MEM_MB,
    data_disk: Path | None = None,
    ephemeral: bool = False,
    smoke_test: bool = False,
    dry_run: bool = False,
    as_json: bool = False,
) -> int:
    """Launch Kest OS DRM/KMS desktop under KVM (`./kest run`)."""
    root = root.resolve()
    try:
        validate_run_dimensions(width, height, memory_mb)
        validate_run_flags(
            dry_run=dry_run,
            smoke_test=smoke_test,
            ephemeral=ephemeral,
            data_disk=data_disk,
        )
        if not shutil.which("qemu-system-x86_64"):
            raise RuntimeError("qemu-system-x86_64 not found in PATH")
        if not dry_run and not os.access("/dev/kvm", os.R_OK | os.W_OK):
            raise RuntimeError("/dev/kvm is not accessible; KVM is required for `./kest run`")

        resolved_display = (
            "none" if smoke_test else resolve_display_backend(display)
        )

        if smoke_test:
            res = run_desktop_smoke_test(
                root,
                width=width,
                height=height,
                memory_mb=memory_mb,
                data_disk=data_disk,
                ephemeral=ephemeral,
            )
            if as_json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"kest run --smoke-test: PASS "
                    f"(boot {res['cold_boot_ms']:.1f}ms < {DESKTOP_BOOT_BUDGET_MS:.0f}ms, "
                    f"{res['width']}x{res['height']}, {res['ready_banner']})"
                )
            return 0

        kernel_info, initrd_info, build_ms = ensure_desktop_artifacts(root)
        disk_path: Path | None = None
        if not ephemeral:
            disk_path = (
                data_disk.resolve()
                if data_disk is not None
                else (tier2.workspace_cache_root(root) / "desktop-data.ext4")
            )
            if not dry_run and not disk_path.is_file():
                tier2_phase1.create_ext4_image(disk_path)

        base_cmd = build_desktop_qemu_cmd(
            vmlinuz=Path(kernel_info["vmlinuz"]),
            initrd=Path(initrd_info["path"]),
            width=width,
            height=height,
            memory_mb=memory_mb,
            display=resolved_display,
            data_disk=disk_path,
            interactive=True,
        )

        if dry_run:
            dry_cmd = base_cmd + ["-serial", "stdio"]
            payload = {
                "passed": True,
                "mode": "dry-run",
                "display": resolved_display,
                "width": width,
                "height": height,
                "memory_mb": memory_mb,
                "data_disk": str(disk_path) if disk_path is not None else None,
                "build_ms": build_ms,
                "qemu_cmd": dry_cmd,
            }
            if as_json:
                print(json.dumps(payload, indent=2))
            else:
                print(f"kest run --dry-run: display={resolved_display} {width}x{height} ({memory_mb}MB)")
                print("  cmd:", " ".join(dry_cmd))
            return 0

        if display == "auto" and resolved_display in ("egl-headless", "none"):
            print(
                f"kest run: warning: no interactive GUI display detected (DISPLAY/WAYLAND_DISPLAY unset); "
                f"running headless with -display {resolved_display}",
                file=sys.stderr,
            )

        if not as_json:
            print(
                f"kest run: launching Kest OS DRM/KMS desktop "
                f"({width}x{height}, display={resolved_display}, "
                f"F1=launcher, F2=toggle theme, Ctrl-C=exit)",
                flush=True,
            )

        rc, shutdown_reason, err, crash_log_str = _run_interactive_supervised(
            root,
            base_cmd,
            kernel_info=kernel_info,
            forward_serial=not as_json,
        )
        ok = err is None
        if as_json:
            print(
                json.dumps(
                    {
                        "passed": ok,
                        "mode": "interactive",
                        "returncode": rc,
                        "shutdown_reason": shutdown_reason,
                        "display": resolved_display,
                        "width": width,
                        "height": height,
                        "crash_log": crash_log_str,
                        "error": err,
                    },
                    indent=2,
                )
            )
        elif not ok:
            crash_note = f" (crash log: {crash_log_str})" if crash_log_str else ""
            print(f"kest run: FAIL ({err}{crash_note})", file=sys.stderr)
        return 0 if ok else 1
    except Exception as exc:
        if as_json:
            print(json.dumps({"passed": False, "error": str(exc)}, indent=2))
        else:
            print(f"kest run: FAIL ({exc})", file=sys.stderr)
        return 1


def _configure_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument(
        "--display",
        default="auto",
        choices=ALLOWED_DISPLAYS,
        help="QEMU display backend (default: auto).",
    )
    parser.add_argument(
        "--width",
        type=int,
        default=DEFAULT_WIDTH,
        help=f"Virtual GPU framebuffer width in pixels (default: {DEFAULT_WIDTH}).",
    )
    parser.add_argument(
        "--height",
        type=int,
        default=DEFAULT_HEIGHT,
        help=f"Virtual GPU framebuffer height in pixels (default: {DEFAULT_HEIGHT}).",
    )
    parser.add_argument(
        "--memory",
        type=int,
        default=DEFAULT_MEM_MB,
        dest="memory_mb",
        help=f"Guest RAM in MiB (default: {DEFAULT_MEM_MB}).",
    )
    parser.add_argument(
        "--data-disk",
        type=Path,
        default=None,
        help="Path to persistent ext4 /data image (auto-created in .cache/kest/ if omitted).",
    )
    parser.add_argument(
        "--ephemeral",
        action="store_true",
        help="Boot without persistent /data disk (ephemeral tmpfs state only).",
    )
    parser.add_argument(
        "--smoke-test",
        action="store_true",
        help="Headlessly boot desktop under KVM, verify <1s cold boot & frame, then cleanly power off.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Resolve artifacts and print QEMU invocation without booting.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Workspace root directory (defaults to repo root).",
    )
    return parser


def add_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the `run` subcommand on an argparse subparsers object."""
    p = subparsers.add_parser(
        "run",
        help="Launch interactive DRM/KMS Kest OS desktop under KVM (<1s).",
    )
    return _configure_parser(p)


def main(argv: list[str] | None = None) -> int:
    parser = _configure_parser(
        argparse.ArgumentParser(
            prog="run_desktop.py",
            description="Launch interactive DRM/KMS Kest OS desktop under KVM.",
        )
    )
    args = parser.parse_args(argv)
    return cmd_run(
        args.root.resolve(),
        display=args.display,
        width=args.width,
        height=args.height,
        memory_mb=args.memory_mb,
        data_disk=args.data_disk,
        ephemeral=args.ephemeral,
        smoke_test=args.smoke_test,
        dry_run=args.dry_run,
        as_json=args.as_json,
    )


if __name__ == "__main__":
    raise SystemExit(main())
