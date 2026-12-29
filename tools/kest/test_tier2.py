"""Fast host unit tests for Tier 2 KVM runner, cpio packer, symbolizer, serial drain, and flock slots."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import tier2  # noqa: E402


def _parse_newc_archive(blob: bytes) -> list[dict[str, object]]:
    """Minimal SVR4 newc cpio parser for unit-test verification."""
    entries: list[dict[str, object]] = []
    pos = 0
    while pos < len(blob):
        hdr = blob[pos : pos + 110]
        if len(hdr) < 110:
            raise AssertionError(f"truncated newc header at offset {pos}")
        magic = hdr[:6].decode("ascii")
        if magic != "070701":
            raise AssertionError(f"bad cpio magic {magic!r} at offset {pos}")
        fields = [int(hdr[6 + i * 8 : 14 + i * 8].decode("ascii"), 16) for i in range(13)]
        mode, nlink, filesize = fields[1], fields[4], fields[6]
        rdevmajor, rdevminor, namesize = fields[9], fields[10], fields[11]
        pos += 110
        raw_name = blob[pos : pos + namesize]
        assert raw_name.endswith(b"\x00"), "cpio entry name must be NUL-terminated"
        name = raw_name[:-1].decode("utf-8")
        pos += namesize
        pos += (4 - (pos % 4)) % 4
        data = blob[pos : pos + filesize]
        pos += filesize
        pos += (4 - (pos % 4)) % 4
        entries.append(
            {
                "name": name,
                "mode": mode,
                "nlink": nlink,
                "rdevmajor": rdevmajor,
                "rdevminor": rdevminor,
                "data": data,
            }
        )
        if name == "TRAILER!!!":
            break
    return entries


class TestNewcPacker(unittest.TestCase):
    def test_pack_initrd_content_addressed_determinism_and_speed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-cpio-") as td:
            td_path = Path(td)
            fake_init = td_path / "kest-init"
            payload = b"\x7fELF" + (b"\x90" * 4096)
            fake_init.write_bytes(payload)

            out_dir = td_path / "initrds"
            info_a = tier2.pack_initrd(fake_init, out_dir, release_tag="kest-0.1.0-unit")
            info_b = tier2.pack_initrd(fake_init, out_dir, release_tag="kest-0.1.0-unit")

            self.assertLess(info_a["pack_ms"], tier2.PACK_BUDGET_MS)
            self.assertEqual(info_a["sha256"], info_b["sha256"])
            self.assertEqual(info_a["path"], info_b["path"])
            out_path = Path(info_a["path"])
            self.assertEqual(out_path.name, f"initrd-{info_a['sha256'][:16]}.cpio")

            parsed = _parse_newc_archive(out_path.read_bytes())
            by_name = {e["name"]: e for e in parsed}
            for req in ("init", "dev", "dev/urandom", "dev/hwrng", "etc", "etc/kest-release"):
                self.assertIn(req, by_name)
            self.assertEqual(parsed[-1]["name"], "TRAILER!!!")
            self.assertEqual(by_name["init"]["mode"], 0o100755)
            self.assertEqual(by_name["init"]["data"], payload)
            self.assertEqual(by_name["dev"]["nlink"], 2)
            self.assertEqual(by_name["dev/urandom"]["rdevmajor"], 1)
            self.assertEqual(by_name["dev/urandom"]["rdevminor"], 9)
            self.assertEqual(by_name["dev/hwrng"]["rdevmajor"], 10)
            self.assertEqual(by_name["dev/hwrng"]["rdevminor"], 183)
            self.assertEqual(by_name["etc/kest-release"]["data"], b"kest-0.1.0-unit\n")

    def test_newc_rejects_embedded_nul_and_oversized_fields(self) -> None:
        with self.assertRaises(ValueError):
            tier2.build_newc_bytes([tier2.CpioEntry("bad\x00name", b"", 0o100644)])
        with self.assertRaises(ValueError):
            tier2.build_newc_bytes([tier2.CpioEntry("init", b"", 0x1_0000_0000)])
        with self.assertRaises(ValueError):
            tier2.build_newc_bytes([tier2.CpioEntry("init", b"", -1)])
        with self.assertRaises(ValueError):
            tier2.build_newc_bytes([tier2.CpioEntry("dev/x", b"", 0o020666, rdevmajor=0x1_0000_0000)])


class TestCrashDetectionAndSymbolization(unittest.TestCase):
    SAMPLE_SYSMAP = "\n".join(
        [
            "ffffffff81000040 T entry_SYSCALL_64",
            "ffffffff81000061 T entry_SYSCALL_64_after_hwframe",
            "ffffffff81205520 T vpanic",
            "ffffffff81205790 T panic",
            "ffffffff81205800 D synthetic_data_symbol",
            "ffffffff81205bb2 t do_exit.cold",
            "ffffffff81205c00 t next_func",
        ]
    )

    def test_detect_kernel_failures_catches_panics_sanitizers_and_lockdep(self) -> None:
        self.assertEqual(
            tier2.detect_kernel_failures("KEST_INIT_READY\nPONG\nFS_OK kest-0.1.0\n"),
            [],
        )
        for sample, expected in (
            ("[ 0.1] Kernel panic - not syncing: Attempted to kill init!\nCall Trace:\n",
             ["Kernel panic", "Call Trace:", "Attempted to kill init"]),
            ("[ 1.0] WARNING: CPU: 0 PID: 1\n", ["WARNING:"]),
            ("[ 1.1] BUG: KASAN: slab-out-of-bounds\n", ["BUG:", "BUG: KASAN", "KASAN:"]),
            ("[ 1.2] KCSAN: data-race in foo\n", ["KCSAN:"]),
            ("[ 1.3] UBSAN: shift-out-of-bounds\n", ["UBSAN:"]),
            ("[ 1.4] possible circular locking dependency detected\n",
             ["possible circular locking dependency"]),
            ("[ 1.5] INFO: possible irq lock inversion dependency detected\n",
             ["INFO: possible irq lock inversion"]),
            ("[ 1.6] inconsistent lock state\n", ["inconsistent lock state"]),
            ("[ 1.7] general protection fault\nOops: 0000\nRIP: 0010:ffffffff81205520\n",
             ["Oops:", "general protection fault", "RIP: 0010:"]),
        ):
            self.assertEqual(tier2.detect_kernel_failures(sample), expected)

    def test_symbolize_extent_bounds_and_relocated_addresses(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-sym-") as td:
            root = Path(td)
            sysmap = root / "System.map"
            sysmap.write_text(self.SAMPLE_SYSMAP + "\n", encoding="utf-8")
            sym_map = tier2.KernelSymbolMap.from_file(sysmap)

            # In-range address resolves accurately.
            self.assertEqual(
                sym_map.resolve_address(0xFFFFFFFF812055E3),
                "vpanic+0xc3 (T, base=0xffffffff81205520)",
            )
            # KASLR-relocated / out-of-range kernel address must NOT guess an unrelated symbol.
            self.assertIsNone(sym_map.resolve_address(0xFFFFFFFFA1205520))
            # Offset beyond symbol's extent must NOT resolve.
            self.assertIsNone(sym_map.resolve_symbol_offset("vpanic", 0x9999))

            serial = (
                "[ 0.035] Call Trace:\n"
                "[ 0.036]  vpanic+0xc3/0x260\n"
                "[ 0.037]  vpanic+0x9999/0x9999\n"
                "[ 0.038]  do_exit.cold+0x1f/0x1f\n"
                "[ 0.039] RIP: 0010:ffffffff81205520\n"
                "[ 0.040] [<ffffffffa1205520>]\n"
            )
            frames, resolved_count = tier2.symbolize_serial_output(serial, sym_map)
            self.assertEqual(resolved_count, 3)
            joined = "\n".join(frames)
            self.assertIn("vpanic+0xc3/0x260 => vpanic+0xc3 -> 0xffffffff812055e3", joined)
            self.assertIn("vpanic+0x9999/0x9999 => <unresolved (outside System.map extent)>", joined)
            self.assertIn("0xffffffffa1205520 => <unresolved (outside System.map range)>", joined)

            crash_path, count = tier2.write_crash_log(
                root,
                test_name="planted_panic",
                reason="planted panic",
                matched_patterns=["Kernel panic"],
                qemu_cmd=["qemu-system-x86_64"],
                serial_text=serial,
                stderr_text="qemu stderr",
                sym_map=sym_map,
            )
            self.assertEqual(count, 3)
            self.assertEqual(crash_path, root / ".cache" / "kest" / "crash.log")
            report = crash_path.read_text(encoding="utf-8")
            self.assertIn("=== Symbolized Kernel Frames (3 resolved) ===", report)
            self.assertIn("=== Serial Output ===", report)
            self.assertIn("=== QEMU Stderr ===", report)

    def test_symbolize_rejects_data_symbols_as_executable_frames(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-data-sym-") as td:
            sysmap = Path(td) / "System.map"
            sysmap.write_text(self.SAMPLE_SYSMAP + "\n", encoding="utf-8")
            sym_map = tier2.KernelSymbolMap.from_file(sysmap)

            # Data symbol inside text range must NOT resolve as an executable frame.
            self.assertIsNone(sym_map.resolve_address(0xFFFFFFFF81205810))
            self.assertIsNone(sym_map.resolve_symbol_offset("synthetic_data_symbol", 0x10))
            # Offset equal to symbol extent lands on the next symbol (data) -> must NOT resolve.
            tiny_map = tier2.KernelSymbolMap(
                [(0x1000, "T", "foo"), (0x1010, "D", "bar_data")]
            )
            self.assertIsNone(tiny_map.resolve_symbol_offset("foo", 0x10, declared_size=0x20))
            self.assertIsNotNone(tiny_map.resolve_symbol_offset("foo", 0x0F, declared_size=0x20))
            serial = (
                "[ 0.1] RIP: 0010:ffffffff81205810\n"
                "[ 0.2]  synthetic_data_symbol+0x10/0x40\n"
            )
            frames, resolved_count = tier2.symbolize_serial_output(serial, sym_map)
            self.assertEqual(resolved_count, 0)
            self.assertTrue(all("<unresolved" in f for f in frames))

    def test_failure_from_exc_handles_closed_socket_without_masking_error(self) -> None:
        a, b = socket.socketpair()
        try:
            console = tier2.SerialConsole(a)
            b.sendall(b"Kernel panic - before close\n")
            console.poll_once(0.05)
            # Simulate VM cleanup closing the socket before EOF was observed.
            a.close()
            fake_vm = mock.MagicMock()
            fake_vm.serial = console
            fake_vm.stderr_text.return_value = ""
            fake_vm.cmd = ["qemu"]
            fake_vm.restore_ms = 12.0
            res = tier2._failure_from_exc("closed_sock", time.perf_counter(), RuntimeError("boom"), vm=fake_vm)
            self.assertFalse(res.passed)
            self.assertEqual(res.error, "boom")
            self.assertIn("Kernel panic - before close", res.serial_text)
        finally:
            b.close()

    def test_write_failures_crash_log_includes_all_failures_prioritizing_panic(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-multi-") as td:
            root = Path(td)
            sysmap = root / "System.map"
            sysmap.write_text(self.SAMPLE_SYSMAP + "\n", encoding="utf-8")
            sym_map = tier2.KernelSymbolMap.from_file(sysmap)

            f_assert = tier2.KvmTestResult(
                "echo_roundtrip", False, 50.0, 20.0, "FAILED", "echo mismatch",
                serial_text="ECHO wrong\n", qemu_cmd=["qemu"], matched_patterns=[],
            )
            f_panic = tier2.KvmTestResult(
                "boot_ping", False, 60.0, 20.0, "FAILED", "kernel failure detected: Kernel panic",
                serial_text="Kernel panic\nCall Trace:\n vpanic+0xc3/0x260\n",
                qemu_cmd=["qemu"], matched_patterns=["Kernel panic", "Call Trace:"],
            )
            crash_path, resolved = tier2.write_failures_crash_log(
                root, [f_assert, f_panic], fallback_cmd=["qemu"], sym_map=sym_map
            )
            self.assertEqual(resolved, 1)
            report = crash_path.read_text(encoding="utf-8")
            self.assertIn("failed_tests: 2 (boot_ping, echo_roundtrip)", report)
            self.assertIn("--- Failure #1: boot_ping ---", report)
            self.assertIn("--- Failure #2: echo_roundtrip ---", report)
            self.assertLess(report.index("boot_ping"), report.index("echo_roundtrip"))
            self.assertIn("vpanic+0xc3/0x260 => vpanic+0xc3 -> 0xffffffff812055e3", report)


class TestSerialDrainAndPostPassPanic(unittest.TestCase):
    def test_wait_for_marker_fails_if_warning_arrives_with_ready_banner(self) -> None:
        left, right = socket.socketpair()
        try:
            console = tier2.SerialConsole(left)
            right.sendall(b"KEST_INIT_READY\r\n[    0.020] WARNING: bad boot state\r\n")
            right.close()
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                console.wait_for_marker(b"KEST_INIT_READY", timeout_s=1.0)
            self.assertIn("WARNING:", ctx.exception.matched_patterns)
        finally:
            left.close()

    def test_finalize_drains_post_pong_panic_before_accepting(self) -> None:
        """Regression test: a panic arriving AFTER `PING -> PONG` must fail hard."""
        left, right = socket.socketpair()

        class _StubProc:
            def __init__(self) -> None:
                self.stdout = None
                self.stderr = None
                self._rc: int | None = None

            def poll(self) -> int | None:
                return self._rc

            def wait(self, timeout: float | None = None) -> int:
                _ = timeout
                self._rc = 0
                return 0

            def kill(self) -> None:
                self._rc = -9

        class _StubQmp:
            def __init__(self, peer: socket.socket) -> None:
                self._peer = peer

            def command(self, execute: str, arguments: object = None) -> dict[str, object]:
                _ = arguments
                if execute == "quit":
                    # Simulate kernel panic bytes flushed to serial just before QEMU exits.
                    self._peer.sendall(
                        b"[    0.041] Kernel panic - not syncing: Attempted to kill init!\r\n"
                    )
                    self._peer.close()
                return {}

            def close(self) -> None:
                pass

        stack = contextlib.ExitStack()
        console = tier2.SerialConsole(left)
        stack.callback(console.close)
        vm = tier2.ForkedVm(
            proc=_StubProc(),  # type: ignore[arg-type]
            serial=console,
            qmp=_StubQmp(right),  # type: ignore[arg-type]
            cmd=["qemu-system-x86_64"],
            restore_ms=10.0,
            slot_id=0,
            stack=stack,
        )
        with vm:
            right.sendall(b"PING\r\nPONG\r\n")
            reply = vm.send_and_expect("PING", lambda ln: ln == "PONG")
            self.assertEqual(reply, "PONG")
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                vm.finalize_and_check_health()
            self.assertIn("Kernel panic", ctx.exception.matched_patterns)
            self.assertIn("Attempted to kill init", ctx.exception.matched_patterns)

    def test_wait_for_marker_rejects_marker_with_unexpected_eof(self) -> None:
        left, right = socket.socketpair()
        try:
            console = tier2.SerialConsole(left)
            right.sendall(b"KEST_INIT_READY\r\n")
            right.close()
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                console.wait_for_marker(b"KEST_INIT_READY", timeout_s=1.0)
            self.assertIn("EOF", str(ctx.exception))
        finally:
            left.close()

    def test_finalize_rejects_already_disconnected_console_even_on_exit_zero(self) -> None:
        left, right = socket.socketpair()

        class _ZeroProc:
            stdout = None
            stderr = None
            def poll(self) -> int | None: return None
            def wait(self, timeout: float | None = None) -> int:
                _ = timeout
                return 0
            def kill(self) -> None: pass

        class _NoopQmp:
            def command(self, execute: str, arguments: object = None) -> dict[str, object]:
                _ = (execute, arguments)
                return {}
            def close(self) -> None: pass

        stack = contextlib.ExitStack()
        console = tier2.SerialConsole(left)
        stack.callback(console.close)
        vm = tier2.ForkedVm(
            proc=_ZeroProc(),  # type: ignore[arg-type]
            serial=console,
            qmp=_NoopQmp(),  # type: ignore[arg-type]
            cmd=["qemu-system-x86_64"],
            restore_ms=10.0,
            slot_id=0,
            stack=stack,
        )
        with vm:
            right.sendall(b"PONG\r\n")
            right.close()
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                vm.finalize_and_check_health()
            self.assertIn("unexpected EOF before shutdown", str(ctx.exception))

    def test_drain_to_eof_timeout_fails_hard(self) -> None:
        left, right = socket.socketpair()
        try:
            console = tier2.SerialConsole(left)
            with self.assertRaises(RuntimeError) as ctx:
                console.drain_to_eof(timeout_s=0.05)
            self.assertIn("timed out", str(ctx.exception))
        finally:
            left.close()
            right.close()

    def test_post_drain_transcript_beats_pre_drain_exception_transcript(self) -> None:
        left, right = socket.socketpair()
        try:
            console = tier2.SerialConsole(left)
            right.sendall(b"PING\r\nPONG\r\nKernel panic\r\nCall Trace:\r\n vpanic+0xc3/0x260\r\n")
            right.close()
            stack = contextlib.ExitStack()
            stack.callback(console.close)

            class _StubProc:
                stdout = None
                stderr = None
                def poll(self) -> int: return 0
                def wait(self, timeout: float | None = None) -> int:
                    _ = timeout
                    return 0
                def kill(self) -> None: pass

            class _NoopQmp:
                def command(self, *_a: object, **_kw: object) -> dict[str, object]: return {}
                def close(self) -> None: pass

            vm = tier2.ForkedVm(
                proc=_StubProc(),  # type: ignore[arg-type]
                serial=console,
                qmp=_NoopQmp(),  # type: ignore[arg-type]
                cmd=["qemu"],
                restore_ms=10.0,
                slot_id=0,
                stack=stack,
            )
            pre_drain_exc = tier2.KernelCrashError(
                "timeout", matched_patterns=[], serial_text="PING\r\nPONG\r\n"
            )
            res = tier2._failure_from_exc("boot_ping", time.perf_counter(), pre_drain_exc, vm=vm)
            self.assertIn("Call Trace:", res.serial_text)
            self.assertIn("vpanic+0xc3/0x260", res.serial_text)
            self.assertIn("Kernel panic", res.matched_patterns)
            stack.close()
        finally:
            left.close()

    def test_qmp_init_timeout_reaps_qemu_releases_slot_and_preserves_serial(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-qmp-to-") as td:
            td_path = Path(td)
            pid_file = td_path / "child.pid"
            fake_qemu = td_path / "fake_qemu.py"
            fake_qemu.write_text(
                "import os, re, socket, sys, time\n"
                "open(sys.argv[1], 'w').write(str(os.getpid()))\n"
                "ser_path = qmp_path = None\n"
                "for a in sys.argv[2:]:\n"
                "    m = re.search(r'id=ser0,path=([^,]+)', a)\n"
                "    if m: ser_path = m.group(1)\n"
                "    if a.startswith('unix:'): qmp_path = a.split(':',1)[1].split(',')[0]\n"
                "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "s.connect(ser_path)\n"
                "s.sendall(b'EARLY_SERIAL_PRESERVED\\n')\n"
                "q = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
                "q.connect(qmp_path)\n"
                "# Intentionally never send QMP greeting -> forces QMP init timeout.\n"
                "time.sleep(30)\n",
                encoding="utf-8",
            )
            pool = tier2.MemorySlotPool(slot_dir=td_path / "slots", max_slots=1)
            snap = tier2.SnapshotInfo(
                key="deadbeef",
                path=td_path / "fake.vmstate",
                cache_hit=True,
                cold_boot_ms=50.0,
                save_ms=50.0,
                size_bytes=16,
                base_qemu_cmd=[sys.executable, str(fake_qemu), str(pid_file)],
                release="kest-test",
            )
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                tier2.fork_vm_from_snapshot(snap, pool, timeout_s=0.2)
            self.assertIn("EARLY_SERIAL_PRESERVED", ctx.exception.serial_text)

            # Child process must be dead and reaped.
            child_pid = int(pid_file.read_text(encoding="utf-8").strip())
            with self.assertRaises(ProcessLookupError):
                os.kill(child_pid, 0)

            # Memory slot lease (max_slots=1) must be released immediately.
            with pool.acquire(timeout_s=0.2) as lease:
                self.assertEqual(lease.slot_id, 0)


class TestSnapshotCacheKey(unittest.TestCase):
    def test_snapshot_key_changes_on_any_input_change(self) -> None:
        base_cfg = tier2._vm_config(128)
        base = tier2.compute_snapshot_key(
            kernel_hash="khash1",
            vmlinuz_sha256="vsha1",
            initrd_sha256="isha1",
            qemu_version="QEMU 11.1.4",
            vm_cfg=base_cfg,
        )
        self.assertNotEqual(
            base,
            tier2.compute_snapshot_key(
                kernel_hash="khash2",
                vmlinuz_sha256="vsha1",
                initrd_sha256="isha1",
                qemu_version="QEMU 11.1.4",
                vm_cfg=base_cfg,
            ),
        )
        self.assertNotEqual(
            base,
            tier2.compute_snapshot_key(
                kernel_hash="khash1",
                vmlinuz_sha256="vsha2",
                initrd_sha256="isha1",
                qemu_version="QEMU 11.1.4",
                vm_cfg=base_cfg,
            ),
        )
        self.assertNotEqual(
            base,
            tier2.compute_snapshot_key(
                kernel_hash="khash1",
                vmlinuz_sha256="vsha1",
                initrd_sha256="isha2",
                qemu_version="QEMU 11.1.4",
                vm_cfg=base_cfg,
            ),
        )
        self.assertNotEqual(
            base,
            tier2.compute_snapshot_key(
                kernel_hash="khash1",
                vmlinuz_sha256="vsha1",
                initrd_sha256="isha1",
                qemu_version="QEMU 11.1.4",
                vm_cfg=tier2._vm_config(256),
            ),
        )


class TestZeroSilentSkips(unittest.TestCase):
    def test_unmatched_filter_fails_hard(self) -> None:
        buf = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="kest-t2-skip-") as td:
            with contextlib.redirect_stdout(buf):
                rc = tier2.cmd_test(Path(td), filter_pat="definitely_nonexistent_test", as_json=True)
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["passed"])
        self.assertEqual(data["executed"], 0)
        self.assertIn("0 KVM tests matched", data["error"])

    def test_select_tests_matches_substring_and_glob(self) -> None:
        self.assertEqual([n for n, _ in tier2.select_tests("ping")], ["boot_ping"])
        self.assertEqual([n for n, _ in tier2.select_tests("*_fs_*")], ["initrd_fs_check"])
        self.assertEqual(len(tier2.select_tests(None)), len(tier2.KVM_TESTS))

    def test_missing_sim_module_fails_prereqs_hard(self) -> None:
        passing_t0 = [tier2.checks.CheckResult("cargo", True, "ok", [], 1.0)]
        with mock.patch.object(tier2.checks, "run_all_checks", return_value=passing_t0), mock.patch.object(
            tier2, "_load_sim_module", side_effect=ModuleNotFoundError("No module named 'sim'")
        ):
            ok, summary = tier2._run_prereqs(Path("."), as_json=True)
        self.assertFalse(ok)
        self.assertFalse(summary["tier1"]["passed"])
        self.assertIn("unavailable", summary["tier1"]["error"])

    def test_slow_erofs_pack_fails_hard(self) -> None:
        buf = io.StringIO()
        with tempfile.TemporaryDirectory(prefix="kest-t2-erofs-budget-") as td:
            root = Path(td)
            fake_bin = root / "kest-init"
            fake_bin.write_bytes(b"\x7fELF")
            fake_kinfo = {
                "version": "6.18.71",
                "hash": "abc",
                "vmlinuz": str(root / "vmlinuz"),
                "vmlinuz_sha256": "def",
                "system_map": str(root / "missing.map"),
                "cache_hit": True,
            }
            fake_initrd = {"path": str(root / "i.cpio"), "bytes": 100, "sha256": "111", "pack_ms": 1.0, "release": "r", "init_bytes": 4}
            slow_erofs = {"path": str(root / "r.erofs"), "bytes": 100, "sha256": "222", "pack_ms": 500.0}
            with mock.patch.object(tier2, "query_kernel_info", return_value=fake_kinfo), mock.patch.object(
                tier2, "build_kest_init", return_value=(fake_bin, 5.0)
            ), mock.patch.object(tier2, "pack_initrd", return_value=fake_initrd), mock.patch.object(
                tier2, "pack_erofs_slice", return_value=slow_erofs
            ), contextlib.redirect_stdout(buf):
                rc = tier2.cmd_test(root, run_all=True, as_json=True, skip_prereqs=True)
        self.assertEqual(rc, 1)
        data = json.loads(buf.getvalue())
        self.assertFalse(data["passed"])
        self.assertIn("EROFS pack", data["error"])


class TestFlockMemorySlots(unittest.TestCase):
    def test_thread_contention_and_release(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-slots-") as td:
            pool = tier2.MemorySlotPool(slot_dir=Path(td), max_slots=2)
            lease0 = pool.acquire(timeout_s=1.0)
            lease1 = pool.acquire(timeout_s=1.0)
            self.assertNotEqual(lease0.slot_id, lease1.slot_id)
            with self.assertRaises(TimeoutError):
                pool.acquire(timeout_s=0.05)

            def release_soon() -> None:
                time.sleep(0.03)
                lease0.release()

            t = threading.Thread(target=release_soon)
            t.start()
            try:
                with pool.acquire(timeout_s=1.0) as lease2:
                    self.assertEqual(lease2.slot_id, lease0.slot_id)
            finally:
                t.join()
                lease1.release()

    def test_cross_process_flock_exclusion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="kest-t2-proc-slot-") as td:
            slot_dir = Path(td)
            pool = tier2.MemorySlotPool(slot_dir=slot_dir, max_slots=1)
            holder_code = (
                "import fcntl, os, sys; "
                "fd = os.open(sys.argv[1], os.O_CREAT | os.O_RDWR, 0o644); "
                "fcntl.flock(fd, fcntl.LOCK_EX); "
                "sys.stdout.write('LOCKED\\n'); sys.stdout.flush(); "
                "sys.stdin.readline()"
            )
            lock_file = slot_dir / "slot-0.lock"
            with subprocess.Popen(
                [sys.executable, "-c", holder_code, str(lock_file)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    assert proc.stdout is not None and proc.stdin is not None
                    self.assertEqual(proc.stdout.readline().strip(), "LOCKED")
                    with self.assertRaises(TimeoutError):
                        pool.acquire(timeout_s=0.05)
                    proc.stdin.write("release\n")
                    proc.stdin.flush()
                    proc.wait(timeout=5.0)
                    with pool.acquire(timeout_s=1.0) as lease:
                        self.assertEqual(lease.slot_id, 0)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=5.0)

    def test_cgroup_v2_memory_limit_allows_single_slot(self) -> None:
        old = os.environ.pop("KEST_MEM_SLOTS", None)
        try:
            with tempfile.TemporaryDirectory(prefix="kest-t2-cg-") as td:
                td_path = Path(td)
                meminfo = td_path / "meminfo"
                meminfo.write_text("MemTotal:       32768000 kB\nMemAvailable:   28000000 kB\n", encoding="utf-8")
                cg = td_path / "cgroup"
                cg.mkdir()
                # Tight 300 MiB cgroup limit with 50 MiB used -> only 1 slot safe (never force 2).
                (cg / "memory.max").write_text(str(300 * 1024 * 1024), encoding="utf-8")
                (cg / "memory.current").write_text(str(50 * 1024 * 1024), encoding="utf-8")
                proc_cg = td_path / "proc_cgroup"
                proc_cg.write_text("0::/\n", encoding="utf-8")
                self.assertEqual(
                    tier2.compute_slot_count(meminfo_path=meminfo, cgroup_dir=cg, proc_cgroup=proc_cg),
                    1,
                )
        finally:
            if old is not None:
                os.environ["KEST_MEM_SLOTS"] = old

    def test_nested_cgroup_v2_walk_finds_constrained_ancestor(self) -> None:
        old = os.environ.pop("KEST_MEM_SLOTS", None)
        try:
            with tempfile.TemporaryDirectory(prefix="kest-t2-cg-nest-") as td:
                td_path = Path(td)
                meminfo = td_path / "meminfo"
                meminfo.write_text("MemTotal:       32768000 kB\nMemAvailable:   28000000 kB\n", encoding="utf-8")
                cg_root = td_path / "cgroup"
                ancestor = cg_root / "user.slice" / "bounded.slice"
                leaf = ancestor / "kest.scope"
                leaf.mkdir(parents=True)
                # Root and leaf are unbounded (`max`), while intermediate ancestor has finite 300 MiB limit.
                (cg_root / "memory.max").write_text("max\n", encoding="utf-8")
                (ancestor / "memory.max").write_text(str(300 * 1024 * 1024) + "\n", encoding="utf-8")
                (ancestor / "memory.current").write_text(str(50 * 1024 * 1024) + "\n", encoding="utf-8")
                (leaf / "memory.max").write_text("max\n", encoding="utf-8")
                proc_cg = td_path / "proc_cgroup"
                proc_cg.write_text("0::/user.slice/bounded.slice/kest.scope\n", encoding="utf-8")
                self.assertEqual(
                    tier2.compute_slot_count(meminfo_path=meminfo, cgroup_dir=cg_root, proc_cgroup=proc_cg),
                    1,
                )
        finally:
            if old is not None:
                os.environ["KEST_MEM_SLOTS"] = old

    def test_kest_mem_slots_env_validation(self) -> None:
        old = os.environ.get("KEST_MEM_SLOTS")
        try:
            os.environ["KEST_MEM_SLOTS"] = "3"
            self.assertEqual(tier2.compute_slot_count(), 3)
            os.environ["KEST_MEM_SLOTS"] = "0"
            with self.assertRaises(ValueError):
                tier2.compute_slot_count()
            os.environ["KEST_MEM_SLOTS"] = "not-a-num"
            with self.assertRaises(ValueError):
                tier2.compute_slot_count()
        finally:
            if old is None:
                os.environ.pop("KEST_MEM_SLOTS", None)
            else:
                os.environ["KEST_MEM_SLOTS"] = old


if __name__ == "__main__":
    unittest.main()
