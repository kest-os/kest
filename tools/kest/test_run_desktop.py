"""Fast host-only unit tests for `./kest run`, `tier2_phase2`, and `sim.parse_sim_wcag`."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import cli  # noqa: E402
import run_desktop  # noqa: E402
import sim  # noqa: E402
import tier2  # noqa: E402
import tier2_phase2  # noqa: E402


class TestRunDesktopAndPhase2Helpers(unittest.TestCase):
    def test_resolve_display_backend_auto_and_explicit(self) -> None:
        self.assertEqual(
            run_desktop.resolve_display_backend(
                "auto", env={"DISPLAY": ":0"}, available={"gtk", "sdl", "egl-headless"}
            ),
            "gtk",
        )
        self.assertEqual(
            run_desktop.resolve_display_backend(
                "auto", env={"WAYLAND_DISPLAY": "wayland-0"}, available={"sdl", "egl-headless"}
            ),
            "sdl",
        )
        self.assertEqual(
            run_desktop.resolve_display_backend(
                "auto", env={}, available={"gtk", "egl-headless"}
            ),
            "egl-headless",
        )
        self.assertEqual(
            run_desktop.resolve_display_backend("auto", env={}, available=set()),
            "none",
        )
        self.assertEqual(run_desktop.resolve_display_backend("none"), "none")
        with self.assertRaises(ValueError):
            run_desktop.resolve_display_backend("vnc")

    def test_validate_run_dimensions(self) -> None:
        run_desktop.validate_run_dimensions(1024, 768, 256)
        with self.assertRaises(ValueError):
            run_desktop.validate_run_dimensions(100, 768, 256)
        with self.assertRaises(ValueError):
            run_desktop.validate_run_dimensions(1024, 100, 256)
        with self.assertRaises(ValueError):
            run_desktop.validate_run_dimensions(1024, 768, 64)

    def test_build_desktop_qemu_cmd_persistent_and_ephemeral(self) -> None:
        cmd_p = run_desktop.build_desktop_qemu_cmd(
            vmlinuz=Path("/tmp/vmlinuz"),
            initrd=Path("/tmp/initrd.cpio"),
            width=1280,
            height=720,
            memory_mb=256,
            display="gtk",
            data_disk=Path("/tmp/data.ext4"),
            interactive=True,
        )
        self.assertIn("virtio-gpu-pci,xres=1280,yres=720", cmd_p)
        self.assertIn("virtio-keyboard-pci,id=kbd0", cmd_p)
        self.assertIn("virtio-blk-pci,drive=data0", cmd_p)
        append_val = cmd_p[cmd_p.index("-append") + 1]
        self.assertIn("KEST_DESKTOP_INTERACTIVE=1", append_val)
        self.assertIn("KEST_DATA_DEV=/dev/vda", append_val)

        # Commas in disk path must be escaped as `,,` for QEMU -drive.
        cmd_comma = run_desktop.build_desktop_qemu_cmd(
            vmlinuz=Path("/tmp/vmlinuz"),
            initrd=Path("/tmp/initrd.cpio"),
            width=640,
            height=480,
            memory_mb=256,
            display="none",
            data_disk=Path("/tmp/a,b.ext4"),
            interactive=False,
        )
        drive_arg = cmd_comma[cmd_comma.index("-drive") + 1]
        self.assertIn("file=/tmp/a,,b.ext4,", drive_arg)

        cmd_e = run_desktop.build_desktop_qemu_cmd(
            vmlinuz=Path("/tmp/vmlinuz"),
            initrd=Path("/tmp/initrd.cpio"),
            width=640,
            height=480,
            memory_mb=256,
            display="none",
            data_disk=None,
            interactive=False,
        )
        self.assertNotIn("virtio-blk-pci,drive=data0", cmd_e)
        append_e = cmd_e[cmd_e.index("-append") + 1]
        self.assertNotIn("KEST_DESKTOP_INTERACTIVE=1", append_e)
        self.assertIn("KEST_DATA_DEV=", append_e)

    def test_cli_run_dry_run_json_and_error_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            fake_kernel = {"vmlinuz": str(root / "vmlinuz")}
            fake_initrd = {"path": str(root / "initrd.cpio")}
            out = io.StringIO()
            with (
                mock.patch.object(run_desktop.shutil, "which", return_value="/usr/bin/qemu-system-x86_64"),
                mock.patch.object(run_desktop, "resolve_display_backend", return_value="egl-headless"),
                mock.patch.object(
                    run_desktop,
                    "ensure_desktop_artifacts",
                    return_value=(fake_kernel, fake_initrd, 12.5),
                ),
                contextlib.redirect_stdout(out),
            ):
                rc = cli.main(["run", "--root", str(root), "--dry-run", "--json"])
            self.assertEqual(rc, 0)
            payload = json.loads(out.getvalue())
            self.assertTrue(payload["passed"])
            self.assertEqual(payload["mode"], "dry-run")
            self.assertEqual(payload["display"], "egl-headless")
            self.assertIn("-serial", payload["qemu_cmd"])

            # Invalid width fails cleanly with JSON error
            bad_out = io.StringIO()
            with contextlib.redirect_stdout(bad_out):
                rc_bad = cli.main(["run", "--root", str(root), "--width", "100", "--dry-run", "--json"])
            self.assertEqual(rc_bad, 1)
            self.assertFalse(json.loads(bad_out.getvalue())["passed"])

            # Mutually exclusive --dry-run + --smoke-test rejected cleanly
            bad_combo = io.StringIO()
            with contextlib.redirect_stdout(bad_combo):
                rc_combo = cli.main(["run", "--root", str(root), "--dry-run", "--smoke-test", "--json"])
            self.assertEqual(rc_combo, 1)
            self.assertIn("mutually exclusive", json.loads(bad_combo.getvalue())["error"])

            # Mutually exclusive --ephemeral + --data-disk rejected cleanly
            bad_eph = io.StringIO()
            with contextlib.redirect_stdout(bad_eph):
                rc_eph = cli.main(
                    ["run", "--root", str(root), "--ephemeral", "--data-disk", str(root / "d.ext4"), "--dry-run", "--json"]
                )
            self.assertEqual(rc_eph, 1)
            self.assertIn("--ephemeral", json.loads(bad_eph.getvalue())["error"])

    def test_evaluate_interactive_exit_catches_kernel_panic_even_when_qemu_exits_0(self) -> None:
        # Clean guest poweroff -> pass
        self.assertIsNone(
            run_desktop._evaluate_interactive_exit(
                returncode=0,
                serial_text="KEST_DESKTOP_READY\nPOWEROFF_BEGIN\n",
                shutdown_reason="guest-shutdown",
            )
        )
        # Guest kernel panic with rc=0 (-no-reboot) -> FAIL
        err_panic = run_desktop._evaluate_interactive_exit(
            returncode=0,
            serial_text="KEST_INIT_ERROR mount: invalid input\nKernel panic - not syncing: Attempted to kill init!\n",
            shutdown_reason="guest-reset",
        )
        self.assertIsNotNone(err_panic)
        self.assertIn("KEST_INIT_ERROR", err_panic or "")
        # Abnormal guest-reset without serial marker -> FAIL
        err_reset = run_desktop._evaluate_interactive_exit(
            returncode=0,
            serial_text="booting...\n",
            shutdown_reason="guest-reset",
        )
        self.assertIsNotNone(err_reset)
        self.assertIn("guest-reset", err_reset or "")
        # Missing QMP SHUTDOWN reason with rc=0 -> FAIL closed
        err_missing = run_desktop._evaluate_interactive_exit(
            returncode=0,
            serial_text="KEST_DESKTOP_READY\n",
            shutdown_reason=None,
        )
        self.assertIsNotNone(err_missing)
        self.assertIn("missing QMP SHUTDOWN", err_missing or "")

    def test_pump_stream_mirrors_short_line_before_eof(self) -> None:
        r_fd, w_fd = os.pipe()
        mirrored = io.BytesIO()
        got_chunk = threading.Event()

        class _NotifyingSink:
            def write(self, data: bytes) -> int:
                n = mirrored.write(data)
                got_chunk.set()
                return n

            def flush(self) -> None:
                pass

        bucket: list[bytes] = []
        r_file = os.fdopen(r_fd, "rb")
        t = threading.Thread(
            target=run_desktop._pump_stream,
            args=(r_file, bucket, _NotifyingSink()),
            daemon=True,
        )
        t.start()
        try:
            os.write(w_fd, b"PONG\n")
            # Must arrive immediately while write end is STILL open (no 4096B buffering stall!).
            self.assertTrue(got_chunk.wait(timeout=1.0), "short line was buffered until EOF")
            self.assertEqual(mirrored.getvalue(), b"PONG\n")
        finally:
            os.close(w_fd)
            t.join(timeout=2.0)
            r_file.close()
        self.assertEqual(b"".join(bucket), b"PONG\n")

    def test_parse_sim_wcag_strict(self) -> None:
        self.assertFalse(sim.parse_sim_wcag("no wcag line here"))
        self.assertTrue(sim.parse_sim_wcag("KEST_SIM_WCAG passed=1 crc=0x12345678\n"))
        self.assertFalse(sim.parse_sim_wcag("KEST_SIM_WCAG passed=1\nKEST_SIM_WCAG passed=0\n"))
        self.assertFalse(sim.parse_sim_wcag("KEST_SIM_WCAG passed=0\n"))

    def test_tier2_phase2_helpers_fail_closed_when_missing_artifacts(self) -> None:
        snap = tier2.SnapshotInfo(
            key="k",
            path=Path("/tmp/nonexistent.vmstate"),
            cache_hit=True,
            cold_boot_ms=80.0,
            save_ms=10.0,
            size_bytes=128,
            base_qemu_cmd=["qemu-system-x86_64", "-kernel", "/tmp/vmlinuz"],
            release="kest-0.1.0",
            desktop_initrd_path=None,
        )
        self.assertEqual(
            tier2_phase2._extract_vmlinuz_from_cmd(snap.base_qemu_cmd),
            Path("/tmp/vmlinuz"),
        )
        with self.assertRaises(ValueError):
            tier2_phase2._extract_vmlinuz_from_cmd(["qemu-system-x86_64"])
        with self.assertRaises(RuntimeError):
            tier2_phase2._resolve_desktop_initrd(snap)


if __name__ == "__main__":
    unittest.main()
