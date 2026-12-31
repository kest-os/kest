"""Fast host unit tests for Tier 3 benchmarks & boot profiler (`tools/kest/bench.py`).

Zero QEMU, zero external network, zero ResourceWarnings, target <0.2s.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import http.server
import io
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.request

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import bench  # noqa: E402
import common  # noqa: E402
import tier2  # noqa: E402


def parse_cidata_iso(iso_bytes: bytes) -> tuple[str, dict[str, bytes]]:
    """Test helper: parse an ISO 9660 + Rock Ridge image -> `(volume_id, files)`."""
    if len(iso_bytes) < 21 * bench.ISO_SECTOR_SIZE or len(iso_bytes) % bench.ISO_SECTOR_SIZE != 0:
        raise ValueError("invalid ISO 9660 image size")
    pvd = iso_bytes[16 * bench.ISO_SECTOR_SIZE : 17 * bench.ISO_SECTOR_SIZE]
    if pvd[0] != 0x01 or pvd[1:6] != b"CD001" or pvd[6] != 0x01:
        raise ValueError("missing or invalid ISO 9660 Primary Volume Descriptor")
    volume_id = pvd[40:72].decode("ascii").rstrip(" ")
    root_rec = pvd[156:190]
    root_lba = struct.unpack("<I", root_rec[2:6])[0]
    root_len = struct.unpack("<I", root_rec[10:14])[0]
    root_dir = iso_bytes[root_lba * bench.ISO_SECTOR_SIZE : root_lba * bench.ISO_SECTOR_SIZE + root_len]

    extracted: dict[str, bytes] = {}
    pos = 0
    while pos < len(root_dir):
        rec_len = root_dir[pos]
        if rec_len == 0:
            break
        rec = root_dir[pos : pos + rec_len]
        pos += rec_len
        lba = struct.unpack("<I", rec[2:6])[0]
        size = struct.unpack("<I", rec[10:14])[0]
        flags = rec[25]
        id_len = rec[32]
        ident = rec[33 : 33 + id_len]
        if flags & 0x02 or ident in (b"\x00", b"\x01"):
            continue
        su_off = 33 + id_len + (1 if id_len % 2 == 0 else 0)
        name = ident.decode("ascii").split(";", 1)[0].lower()
        su = rec[su_off:]
        idx = 0
        while idx + 4 <= len(su):
            sig = su[idx : idx + 2]
            elen = su[idx + 2]
            if elen < 4 or idx + elen > len(su):
                break
            if sig == b"NM" and elen >= 5:
                name = su[idx + 5 : idx + elen].decode("ascii")
                break
            idx += elen
        start = lba * bench.ISO_SECTOR_SIZE
        extracted[name] = iso_bytes[start : start + size]
    return volume_id, extracted


class _FakeProc:
    """Minimal Popen double for deterministic shutdown/health unit tests."""

    def __init__(self, rc: int = 0) -> None:
        self._rc = rc
        self._exited = False
        self.stdout = None
        self.stderr = None

    def poll(self) -> int | None:
        return self._rc if self._exited else None

    def wait(self, timeout: float | None = None) -> int:
        self._exited = True
        return self._rc

    def kill(self) -> None:
        self._exited = True


class _FakeQmp:
    def __init__(self, *, fail_quit: bool = False, on_quit: object | None = None) -> None:
        self._fail_quit = fail_quit
        self._on_quit = on_quit

    def command(self, execute: str, arguments: dict[str, object] | None = None) -> dict[str, object]:
        if execute == "quit":
            if self._fail_quit:
                raise RuntimeError("QMP socket timed out")
            if callable(self._on_quit):
                self._on_quit()
        return {}


class TestCidataIsoBuilder(unittest.TestCase):
    def test_pvd_magic_volume_id_and_payload_roundtrip(self) -> None:
        meta = bench.UBUNTU_META_DATA.encode("utf-8")
        user = bench.UBUNTU_USER_DATA.encode("utf-8")
        iso = bench.build_cidata_iso({"user-data": user, "meta-data": meta}, volume_id="CIDATA")

        self.assertEqual(len(iso) % bench.ISO_SECTOR_SIZE, 0)
        self.assertGreaterEqual(len(iso), bench.ISO_MIN_SECTORS * bench.ISO_SECTOR_SIZE)
        self.assertEqual(iso[: 16 * bench.ISO_SECTOR_SIZE], b"\x00" * (16 * bench.ISO_SECTOR_SIZE))

        pvd = iso[16 * bench.ISO_SECTOR_SIZE : 17 * bench.ISO_SECTOR_SIZE]
        self.assertEqual(pvd[0], 0x01)
        self.assertEqual(pvd[1:6], b"CD001")
        self.assertEqual(pvd[6], 0x01)
        self.assertEqual(pvd[40:72].decode("ascii").rstrip(" "), "CIDATA")

        total_sectors_le = struct.unpack("<I", pvd[80:84])[0]
        total_sectors_be = struct.unpack(">I", pvd[84:88])[0]
        self.assertEqual(total_sectors_le, total_sectors_be)
        self.assertEqual(total_sectors_le, len(iso) // bench.ISO_SECTOR_SIZE)

        vdst = iso[17 * bench.ISO_SECTOR_SIZE : 18 * bench.ISO_SECTOR_SIZE]
        self.assertEqual(vdst[0], 0xFF)
        self.assertEqual(vdst[1:6], b"CD001")
        self.assertEqual(vdst[6], 0x01)

        vol_id, extracted = parse_cidata_iso(iso)
        self.assertEqual(vol_id, "CIDATA")
        self.assertEqual(extracted, {"meta-data": meta, "user-data": user})

        # Deterministic regardless of dict order
        iso2 = bench.build_cidata_iso({"meta-data": meta, "user-data": user}, volume_id="CIDATA")
        self.assertEqual(iso, iso2)

    def test_bsdtar_interoperability_zero_warnings(self) -> None:
        bsdtar = shutil.which("bsdtar")
        if not bsdtar:
            self.skipTest("bsdtar not installed")
        meta = bench.UBUNTU_META_DATA.encode("utf-8")
        user = bench.UBUNTU_USER_DATA.encode("utf-8")
        iso = bench.build_cidata_iso({"meta-data": meta, "user-data": user}, volume_id="CIDATA")
        with tempfile.TemporaryDirectory() as td:
            iso_path = Path(td) / "seed.iso"
            iso_path.write_bytes(iso)
            ls = subprocess.run([bsdtar, "-tf", str(iso_path)], text=True, capture_output=True, check=False)
            self.assertEqual(ls.returncode, 0, ls.stderr)
            self.assertEqual(ls.stderr, "", f"unexpected bsdtar warnings: {ls.stderr!r}")
            names = {line.strip().lstrip("./") for line in ls.stdout.splitlines() if line.strip()}
            self.assertIn("meta-data", names)
            self.assertIn("user-data", names)

            ext_meta = subprocess.run([bsdtar, "-xOf", str(iso_path), "meta-data"], capture_output=True, check=False)
            self.assertEqual(ext_meta.returncode, 0)
            self.assertEqual(ext_meta.stderr, b"")
            self.assertEqual(ext_meta.stdout, meta)

            ext_user = subprocess.run([bsdtar, "-xOf", str(iso_path), "user-data"], capture_output=True, check=False)
            self.assertEqual(ext_user.returncode, 0)
            self.assertEqual(ext_user.stderr, b"")
            self.assertEqual(ext_user.stdout, user)

    def test_multi_sector_payload_extraction(self) -> None:
        large_user = b"#cloud-config\n" + (b"x" * 5000) + b"\n"
        meta = b"instance-id: multi-sector-test\n"
        iso = bench.build_cidata_iso({"meta-data": meta, "user-data": large_user})
        vol_id, extracted = parse_cidata_iso(iso)
        self.assertEqual(vol_id, "CIDATA")
        self.assertEqual(extracted["meta-data"], meta)
        self.assertEqual(extracted["user-data"], large_user)

    def test_rejects_invalid_filenames_and_volume_id(self) -> None:
        with self.assertRaises(ValueError):
            bench.build_cidata_iso({"../escape": b"x"})
        with self.assertRaises(ValueError):
            bench.build_cidata_iso({"dir/file": b"x"})
        with self.assertRaises(ValueError):
            bench.build_cidata_iso({})
        with self.assertRaises(ValueError):
            bench.build_cidata_iso({"meta-data": b"a"}, volume_id="A" * 33)


class TestUbuntuLockDownloadAndCache(unittest.TestCase):
    def test_real_ubuntu_lock_valid(self) -> None:
        lock = bench.load_ubuntu_lock(bench.UBUNTU_LOCK_PATH)
        self.assertEqual(lock["release"], "24.04")
        self.assertEqual(lock["arch"], "x86_64")
        self.assertTrue(lock["url"].startswith("https://"))
        self.assertEqual(len(lock["sha256"]), 64)

    def test_rejects_non_https_bad_sha_and_path_traversal(self) -> None:
        valid_sha = "a" * 64
        cases = [
            f'[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="x86_64"\nurl="http://example.com/a.img"\nsha256="{valid_sha}"\n',
            f'[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="x86_64"\nurl="https://example.com/a.img?x=1"\nsha256="{valid_sha}"\n',
            f'[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="x86_64"\nurl="https://example.com/foo/../a.img"\nsha256="{valid_sha}"\n',
            f'[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="x86_64"\nurl="https://example.com/%2e%2e/a.img"\nsha256="{valid_sha}"\n',
            '[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="x86_64"\nurl="https://example.com/a.img"\nsha256="deadbeef"\n',
            f'[ubuntu]\nrelease="24.04"\nbuild="r1"\narch="arm64"\nurl="https://example.com/a.img"\nsha256="{valid_sha}"\n',
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, body in enumerate(cases):
                p = Path(td) / f"bad-{idx}.lock"
                p.write_text(body, encoding="utf-8")
                with self.assertRaises(ValueError, msg=f"case {idx} should fail"):
                    bench.load_ubuntu_lock(p)

    def test_https_redirect_handler_rejects_http_downgrade(self) -> None:
        handler = bench._HttpsRedirectHandler(allow_insecure_http=False)
        req = urllib.request.Request("https://cloud-images.ubuntu.com/test.img")
        with self.assertRaises(ValueError) as ctx:
            handler.redirect_request(req, None, 302, "Found", {}, "http://mirror.example.com/test.img")
        self.assertIn("non-https", str(ctx.exception))

        # HTTPS -> HTTPS redirect is permitted
        nxt = handler.redirect_request(req, None, 302, "Found", {}, "https://mirror.example.com/test.img")
        self.assertIsNotNone(nxt)
        assert nxt is not None
        self.assertEqual(nxt.full_url, "https://mirror.example.com/test.img")

    def test_download_sha_keyed_coexistence_corruption_and_interrupt(self) -> None:
        payload_a = b"release-A-ubuntu-image-payload-" * 64
        payload_b = b"release-B-ubuntu-image-payload-" * 64
        sha_a = hashlib.sha256(payload_a).hexdigest()
        sha_b = hashlib.sha256(payload_b).hexdigest()
        bad_sha = ("0" if sha_a[0] != "0" else "1") + sha_a[1:]
        requests_seen: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                requests_seen.append(self.path)
                if self.path == "/rel-a/ubuntu-24.04-minimal-cloudimg-amd64.img":
                    body = payload_a
                elif self.path == "/rel-b/ubuntu-24.04-minimal-cloudimg-amd64.img":
                    body = payload_b
                elif self.path == "/fail/ubuntu-24.04-minimal-cloudimg-amd64.img":
                    self.send_response(500)
                    self.end_headers()
                    return
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        thread = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                rivals_root = Path(td) / "rivals"
                fname = "ubuntu-24.04-minimal-cloudimg-amd64.img"

                # 1. SHA-256 mismatch rejects and cleans .part files
                bad_lock = {
                    "release": "24.04", "build": "a", "arch": "x86_64",
                    "url": f"http://127.0.0.1:{port}/rel-a/{fname}", "sha256": bad_sha,
                }
                with self.assertRaises(RuntimeError) as ctx:
                    bench.ensure_ubuntu_download(bad_lock, rivals_root, allow_insecure_http=True)
                self.assertIn("SHA-256 mismatch", str(ctx.exception))
                self.assertEqual(list((rivals_root / "downloads").iterdir()), [])

                # 2. Interrupted/HTTP-500 download cleans up .part files
                fail_lock = {
                    "release": "24.04", "build": "f", "arch": "x86_64",
                    "url": f"http://127.0.0.1:{port}/fail/{fname}", "sha256": sha_a,
                }
                with self.assertRaises(Exception):
                    bench.ensure_ubuntu_download(fail_lock, rivals_root, allow_insecure_http=True)
                self.assertEqual(list((rivals_root / "downloads").iterdir()), [])

                # 3. Same filename with two different SHA-256 releases coexist without clobbering
                lock_a = {
                    "release": "24.04", "build": "a", "arch": "x86_64",
                    "url": f"http://127.0.0.1:{port}/rel-a/{fname}", "sha256": sha_a,
                }
                lock_b = {
                    "release": "24.04", "build": "b", "arch": "x86_64",
                    "url": f"http://127.0.0.1:{port}/rel-b/{fname}", "sha256": sha_b,
                }
                path_a, hit_a = bench.ensure_ubuntu_download(lock_a, rivals_root, allow_insecure_http=True)
                path_b, hit_b = bench.ensure_ubuntu_download(lock_b, rivals_root, allow_insecure_http=True)
                self.assertFalse(hit_a)
                self.assertFalse(hit_b)
                self.assertNotEqual(path_a, path_b)
                self.assertEqual(path_a.name, f"{sha_a}-{fname}")
                self.assertEqual(path_b.name, f"{sha_b}-{fname}")
                self.assertEqual(path_a.read_bytes(), payload_a)
                self.assertEqual(path_b.read_bytes(), payload_b)

                # 4. Cache hit skips network
                before = len(requests_seen)
                path_a2, hit_a2 = bench.ensure_ubuntu_download(lock_a, rivals_root, allow_insecure_http=True)
                self.assertTrue(hit_a2)
                self.assertEqual(path_a2, path_a)
                self.assertEqual(len(requests_seen), before)

                # 5. Corrupted cached download is detected, warned, and re-downloaded
                path_a.write_bytes(b"X" * len(payload_a))
                stderr_buf = io.StringIO()
                with contextlib.redirect_stderr(stderr_buf):
                    path_a3, hit_a3 = bench.ensure_ubuntu_download(lock_a, rivals_root, allow_insecure_http=True)
                self.assertFalse(hit_a3)
                self.assertEqual(path_a3.read_bytes(), payload_a)
                self.assertIn("failed SHA-256", stderr_buf.getvalue())
        finally:
            srv.shutdown()
            srv.server_close()

    def test_provisioned_base_qcow2_same_size_corruption_invalidates_cache(self) -> None:
        lock = bench.load_ubuntu_lock(bench.UBUNTU_LOCK_PATH)
        rhash = bench.compute_rival_hash(lock)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            art = root / rhash
            art.mkdir(parents=True)
            lock_file = root / "rival.lock"
            base = art / "base.qcow2"
            good_bytes = b"QFI\xfb" + (b"\x00" * 1020)
            base.write_bytes(good_bytes)
            good_sha = bench.sha256_file(base)
            meta = {
                "schema": bench.RIVAL_SCHEMA_VERSION,
                "rival_hash": rhash,
                "source_sha256": lock["sha256"],
                "source_bytes": 1024,
                "base_qcow2_bytes": len(good_bytes),
                "base_qcow2_sha256": good_sha,
                "virtual_bytes": 4096,
                "actual_bytes": len(good_bytes),
                "provision_ms": 100.0,
            }
            (art / "meta.json").write_text(json.dumps(meta), encoding="utf-8")

            # Valid cache hits cleanly
            hit = bench._validate_cached_rival(artifact_dir=art, lock_file=lock_file, rhash=rhash, lock=lock)
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertEqual(hit.base_qcow2_sha256, good_sha)

            # Flip 1 byte preserving exact file size -> cache MUST be invalidated with stderr warning!
            corrupted = bytearray(good_bytes)
            corrupted[-1] ^= 0xFF
            base.write_bytes(bytes(corrupted))
            stderr_buf = io.StringIO()
            with contextlib.redirect_stderr(stderr_buf):
                miss = bench._validate_cached_rival(artifact_dir=art, lock_file=lock_file, rhash=rhash, lock=lock)
            self.assertIsNone(miss)
            self.assertIn("base.qcow2 SHA-256 mismatch", stderr_buf.getvalue())


class TestVmHealthAndShutdownEnforcement(unittest.TestCase):
    def test_warning_before_readiness_fails_hard(self) -> None:
        s_guest, s_host = socket.socketpair()
        try:
            ser = bench.TimestampedSerial(s_host, time.perf_counter())
            s_guest.sendall(b"[    0.100] WARNING: CPU: 0 PID: 1 at test.c:1\nUBUNTU_BENCH_READY mem_total_kb=1 mem_avail_kb=1 mem_used_kb=0 kernel_uptime_ms=10\n")
            s_guest.close()
            proc = _FakeProc(rc=0)
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                ser.wait_for_line(
                    lambda ln: bench._UBUNTU_READY_RE.match(ln.strip()) is not None,
                    timeout_s=1.0,
                    proc=proc,  # type: ignore[arg-type]
                )
            self.assertIn("WARNING:", ctx.exception.matched_patterns)
            ser.close()
        finally:
            s_guest.close()
            s_host.close()

    def test_panic_after_readiness_fails_hard_on_shutdown_drain(self) -> None:
        s_guest, s_host = socket.socketpair()
        try:
            ser = bench.TimestampedSerial(s_host, time.perf_counter())
            s_guest.sendall(b"UBUNTU_BENCH_READY mem_total_kb=100 mem_avail_kb=50 mem_used_kb=50 kernel_uptime_ms=100\n")
            proc = _FakeProc(rc=0)
            ser.wait_for_line(
                lambda ln: bench._UBUNTU_READY_RE.match(ln.strip()) is not None,
                timeout_s=1.0,
                proc=proc,  # type: ignore[arg-type]
            )

            def emit_late_panic_and_eof() -> None:
                s_guest.sendall(b"[    1.500] Kernel panic - not syncing: late crash!\n")
                s_guest.close()

            qmp = _FakeQmp(on_quit=emit_late_panic_and_eof)
            with self.assertRaises(tier2.KernelCrashError) as ctx:
                bench._shutdown_and_verify_vm(proc, ser, qmp, ["qemu"], label="Ubuntu 24.04")  # type: ignore[arg-type]
            self.assertIn("Kernel panic", ctx.exception.matched_patterns)
            ser.close()
        finally:
            s_guest.close()
            s_host.close()

    def test_qmp_quit_failure_and_nonzero_exit_fail_hard(self) -> None:
        # QMP quit failure
        s_guest, s_host = socket.socketpair()
        try:
            ser = bench.TimestampedSerial(s_host, time.perf_counter())
            s_guest.close()
            proc = _FakeProc(rc=0)
            qmp = _FakeQmp(fail_quit=True)
            with self.assertRaises(RuntimeError) as ctx:
                bench._shutdown_and_verify_vm(proc, ser, qmp, ["qemu"], label="Ubuntu 24.04")  # type: ignore[arg-type]
            self.assertIn("QMP quit failed", str(ctx.exception))
            ser.close()
        finally:
            s_guest.close()
            s_host.close()

        # Non-zero exit (-9)
        s_guest2, s_host2 = socket.socketpair()
        try:
            ser2 = bench.TimestampedSerial(s_host2, time.perf_counter())
            s_guest2.close()
            proc2 = _FakeProc(rc=-9)
            qmp2 = _FakeQmp()
            with self.assertRaises(RuntimeError) as ctx2:
                bench._shutdown_and_verify_vm(proc2, ser2, qmp2, ["qemu"], label="Ubuntu 24.04")  # type: ignore[arg-type]
            self.assertIn("non-zero status -9", str(ctx2.exception))
            ser2.close()
        finally:
            s_guest2.close()
            s_host2.close()


class TestBootProfileParser(unittest.TestCase):
    SAMPLE_LINES: tuple[tuple[float, str], ...] = (
        (77.5, "Booting from ROM..\x1bc\x1b[?7l\x1b[2J[    0.000000] Linux version 6.18.71 (kest@kest-factory)"),
        (115.0, "[    0.048901] ACPI: Core revision 20250807"),
        (140.2, "[    0.074546] PCI: Using configuration type 1 for base access"),
        (182.1, "[    0.112727] Unpacking initramfs..."),
        (183.0, "[    0.113500] Freeing initrd memory: 516K"),
        (195.4, "[    0.125602] Serial: 8250/16550 driver, 4 ports, IRQ sharing disabled"),
        (202.0, "[    0.136024] virtio_blk virtio1: 2/0/0 default/read/poll queues"),
        (208.5, "[    0.149447] Run /init as init process"),
        (208.9, "KEST_INIT_READY"),
    )

    def test_extracts_all_seven_authentic_stages_and_monotonic_deltas(self) -> None:
        parsed = bench.parse_boot_profile(self.SAMPLE_LINES)
        self.assertEqual(parsed["total_boot_ms"], 208.9)
        stages = {s["stage"]: s for s in parsed["stages"]}
        self.assertEqual(
            [s["stage"] for s in parsed["stages"]],
            [
                "qemu_launch",
                "kernel_entry",
                "acpi_pci",
                "initramfs_unpack",
                "virtio_drivers",
                "pid1_exec",
                "pid1_ready",
            ],
        )
        self.assertEqual(stages["kernel_entry"]["kernel_ms"], 0.0)
        self.assertIn("Unpacking initramfs", stages["initramfs_unpack"]["line"])
        self.assertIn("virtio_blk", stages["virtio_drivers"]["line"])
        self.assertEqual(stages["pid1_ready"]["wall_ms"], 208.9)
        for s in parsed["stages"]:
            self.assertGreaterEqual(s["delta_wall_ms"], 0.0)

    def test_rejects_partial_ready_substring_and_no_proxy_substitutions(self) -> None:
        fake_ready = (*self.SAMPLE_LINES[:-1], (208.9, "NO_KEST_INIT_READY_YET"))
        with self.assertRaises(RuntimeError) as ctx:
            bench.parse_boot_profile(fake_ready)
        self.assertIn("KEST_INIT_READY", str(ctx.exception))

        # Serial 8250 alone MUST NOT be misclassified as virtio_drivers; devtmpfs MUST NOT be initramfs_unpack.
        no_virtio_no_initrd = (
            (77.5, "[    0.000000] Linux version 6.18.71"),
            (115.0, "[    0.048901] ACPI: Core revision 20250807"),
            (135.0, "[    0.070000] devtmpfs: initialized"),
            (195.0, "[    0.125602] Serial: 8250/16550 driver, 4 ports"),
            (208.5, "[    0.149447] Run /init as init process"),
            (208.9, "KEST_INIT_READY"),
        )
        parsed = bench.parse_boot_profile(no_virtio_no_initrd)
        stages = {s["stage"]: s for s in parsed["stages"]}
        self.assertIsNone(stages["initramfs_unpack"]["wall_ms"])
        self.assertIsNone(stages["virtio_drivers"]["wall_ms"])

    def test_out_of_order_stage_is_none_never_negative_delta(self) -> None:
        # virtio_blk printed BEFORE initramfs_unpack -> cursor advances past it, so virtio_drivers is None (no negative delta).
        reordered = (
            (77.5, "[    0.000000] Linux version 6.18.71"),
            (115.0, "[    0.048901] ACPI: Core revision 20250807"),
            (150.0, "[    0.090000] virtio_blk virtio0: early"),
            (182.0, "[    0.112000] Unpacking initramfs..."),
            (208.5, "[    0.149000] Run /init as init process"),
            (208.9, "KEST_INIT_READY"),
        )
        parsed = bench.parse_boot_profile(reordered)
        stages = {s["stage"]: s for s in parsed["stages"]}
        self.assertIsNone(stages["virtio_drivers"]["wall_ms"])
        for s in parsed["stages"]:
            if s["delta_wall_ms"] is not None:
                self.assertGreaterEqual(s["delta_wall_ms"], 0.0)

    def test_rejects_kernel_panic_and_warning(self) -> None:
        with_panic = (
            *self.SAMPLE_LINES[:-1],
            (208.8, "[    0.140000] Kernel panic - not syncing: Attempted to kill init!"),
            self.SAMPLE_LINES[-1],
        )
        with self.assertRaises(tier2.KernelCrashError) as pctx:
            bench.parse_boot_profile(with_panic)
        self.assertIn("Kernel panic", pctx.exception.matched_patterns)

        with_warn = (
            *self.SAMPLE_LINES[:3],
            (150.0, "[    0.080000] WARNING: CPU: 0 PID: 1 at drivers/example.c:42"),
            *self.SAMPLE_LINES[3:],
        )
        with self.assertRaises(tier2.KernelCrashError) as wctx:
            bench.parse_boot_profile(with_warn)
        self.assertIn("WARNING:", wctx.exception.matched_patterns)


class TestWorkspaceErrorsValidationAndFormatting(unittest.TestCase):
    def test_dependency_and_metadata_errors_propagate_loudly(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.toml").write_text('[workspace]\nmembers = []\n', encoding="utf-8")

            # 1. cargo metadata failure raises RuntimeError
            fail_proc = subprocess.CompletedProcess(["cargo"], 1, stdout="", stderr="lockfile out of date")
            with mock.patch.object(common, "run", return_value=fail_proc):
                with self.assertRaises(RuntimeError) as ctx:
                    bench.collect_workspace_bench_metrics(root)
                self.assertIn("cargo metadata --locked", str(ctx.exception))

            # 2. dep_summary.errors raises RuntimeError (never silently defaults to 0!)
            ok_proc = subprocess.CompletedProcess(
                ["cargo"], 0, stdout=json.dumps({"packages": [], "workspace_members": []}), stderr=""
            )
            bad_dep = common.DependencySummary(
                direct_third_party=[],
                transitive_third_party_ids=None,
                transitive_third_party_names=set(),
                workspace_dep_map={},
                errors=["cargo metadata (resolved) failed: boom"],
            )
            with mock.patch.object(common, "run", return_value=ok_proc), mock.patch.object(
                common, "collect_dependency_summary", return_value=bad_dep
            ):
                with self.assertRaises(RuntimeError) as ctx2:
                    bench.collect_workspace_bench_metrics(root)
                self.assertIn("zero silent fallback", str(ctx2.exception))

    def test_runs_bounds_validation_emits_valid_json(self) -> None:
        for bad_runs in (0, -1, 101):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = bench.cmd_bench(Path("."), runs=bad_runs, as_json=True)
            self.assertEqual(rc, 1)
            obj = json.loads(buf.getvalue())
            self.assertFalse(obj["passed"])
            self.assertIn("--runs", obj["error"])

            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = bench.cmd_profile(Path("."), target="boot", runs=bad_runs, as_json=True)
            self.assertEqual(rc2, 1)
            obj2 = json.loads(buf2.getvalue())
            self.assertFalse(obj2["passed"])
            self.assertIn("--runs", obj2["error"])

    def test_honest_table_formatting_and_subparsers(self) -> None:
        sample_report = {
            "git_rev": "deadbeef1234",
            "runs": 3,
            "vm_config": bench.bench_vm_config(),
            "kest": {
                "cold_boot_ms": bench.compute_stats([105.0, 110.0, 115.0]),
                "host_rss_mb": bench.compute_stats([114.0, 115.0, 116.0]),
                "host_rss_anon_mb": bench.compute_stats([86.0, 87.0, 88.0]),
                "base_image_mb": 9.47,
                "erofs_mb": 0.50,
            },
            "ubuntu": {
                "release": "24.04",
                "build": "release-20261211",
                "rival_hash": "abcdef0123456789abcdef01",
                "cache_hit": True,
                "provision_ms": 12345.0,
                "cold_boot_ms": bench.compute_stats([1950.0, 2000.0, 2050.0]),
                "host_rss_mb": bench.compute_stats([395.0, 400.0, 405.0]),
                "host_rss_anon_mb": bench.compute_stats([365.0, 370.0, 375.0]),
                "guest_mem_used_mb": bench.compute_stats([145.0, 150.0, 155.0]),
                "source_image_mb": 233.31,
                "prepared_actual_mb": 251.2,
                "prepared_virtual_mb": 3584.0,
            },
            "workspace": {
                "crate_count": 3,
                "total_kest_loc": 4200,
                "direct_crate_count": 0,
                "transitive_crate_count": 0,
                "incremental_build_s": 0.12,
                "clean_build_s": 0.48,
            },
        }
        tbl = bench.format_bench_table(sample_report)
        self.assertIn("Host QEMU VmRSS (at ready)", tbl)
        self.assertIn("Host QEMU RssAnon (at ready)", tbl)
        self.assertIn("n/a (Phase 1)", tbl)
        self.assertIn("guest-reported (Ubuntu only)", tbl)
        self.assertIn("Kest boot path:", tbl)
        self.assertIn("Ubuntu boot path:", tbl)
        self.assertNotIn("Guest footprint / MemUsed", tbl)

        mem = bench.sample_proc_memory_kb(os.getpid())
        self.assertGreater(mem["VmRSS"], 0)

        parser = argparse.ArgumentParser()
        sub = parser.add_subparsers(dest="command", required=True)
        bench.add_bench_subparser(sub)
        bench.add_profile_subparser(sub)
        b_args = parser.parse_args(["bench", "--runs", "5", "--json"])
        self.assertEqual((b_args.command, b_args.runs, b_args.as_json), ("bench", 5, True))
        p_args = parser.parse_args(["profile", "boot", "--runs", "2", "--json"])
        self.assertEqual((p_args.command, p_args.target, p_args.runs, p_args.as_json), ("profile", "boot", 2, True))

        sample_report["kest"]["guest_mem_used_mb"] = bench.compute_stats([21.5, 21.9, 22.1])
        sample_report["desktop"] = {
            "desktop_boot_ms": 145.0,
            "host_rss_mb": 150.9,
            "frames": 60,
            "p50_us": 15868,
            "p95_us": 16639,
            "p99_us": 16769,
            "max_us": 16843,
            "theme_switch_us": 16083,
            "raster_p50_us": 1820,
            "raster_p99_us": 2150,
            "damage_p50_us": 340,
            "core": {
                "ipc_iters": 200,
                "ipc_p50_ns": 3200,
                "ipc_p99_ns": 6100,
                "state_iters": 100,
                "state_p50_us": 48,
                "state_p99_us": 92,
                "sched_jitter_p50_us": 35,
                "sched_jitter_p99_us": 88,
                "sched_ext": "disabled",
            },
            "scx": {
                "sched_ext": "enabled:kest_scx",
                "eevdf_p50_us": 55,
                "eevdf_p99_us": 3800,
                "scx_p50_us": 50,
                "scx_p99_us": 52,
            },
        }
        tbl2 = bench.format_bench_table(sample_report)
        self.assertIn("21.9 MB", tbl2)
        self.assertIn("6.8x smaller", tbl2)
        self.assertIn("Desktop & Compositor (Kest KVM, virtio-gpu-pci):", tbl2)
        self.assertIn("p50=15868 us", tbl2)
        self.assertIn("cpu_raster_us (n=60):    p50=1820 us | p99=2150 us", tbl2)
        self.assertIn("damage_frame_us (n=60):  p50=340 us", tbl2)
        self.assertIn("live_theme_switch_us:   16083 us", tbl2)
        self.assertIn("Core OS Latency (Kest KVM, IPC / StateStore / sched_ext):", tbl2)
        self.assertIn("p50=3200 ns (3.20 us)", tbl2)
        self.assertIn("sched_ext=disabled", tbl2)
        self.assertIn("sched_ext Contended Interactive Jitter (interactive burst vs CPU hogs, enabled:kest_scx):", tbl2)
        self.assertIn("kest_scx (BPF DSQ):     p50=50 us | p99=52 us (73.1x lower p99)", tbl2)

        sample_report["desktop"]["scx"] = {
            "sched_ext": "enabled:kest_scx",
            "eevdf_p50_us": 50,
            "eevdf_p99_us": 50,
            "scx_p50_us": 50,
            "scx_p99_us": 200,
        }
        tbl_reg = bench.format_bench_table(sample_report)
        self.assertIn("(4.0x higher p99)", tbl_reg)
        self.assertNotIn("lower p99", tbl_reg)

        sample_report["desktop"]["scx"]["scx_p99_us"] = 50
        tbl_eq = bench.format_bench_table(sample_report)
        self.assertIn("(equal p99)", tbl_eq)

        m_scx = bench._BENCH_SCX_RE.match(
            "BENCH_SCX_OK sched_ext=enabled:kest_scx eevdf_p50_us=51 eevdf_p99_us=3843 scx_p50_us=52 scx_p99_us=52"
        )
        self.assertIsNotNone(m_scx)
        assert m_scx is not None
        self.assertEqual(m_scx.group(1), "enabled:kest_scx")
        self.assertEqual((int(m_scx.group(3)), int(m_scx.group(5))), (3843, 52))

        m_core = bench._BENCH_CORE_RE.match(
            "BENCH_CORE_OK ipc_iters=200 ipc_p50_ns=3200 ipc_p99_ns=6100 state_iters=100 "
            "state_p50_us=48 state_p99_us=92 sched_jitter_p50_us=35 sched_jitter_p99_us=88 sched_ext=enabled:kest_scx"
        )
        self.assertIsNotNone(m_core)
        assert m_core is not None
        self.assertEqual(m_core.group(9), "enabled:kest_scx")

        m_mem = bench._KEST_MEMINFO_RE.match("KEST_MEMINFO mem_total_kb=500000 mem_avail_kb=478000 mem_used_kb=22000")
        self.assertIsNotNone(m_mem)
        assert m_mem is not None
        self.assertEqual((int(m_mem.group(1)), int(m_mem.group(2)), int(m_mem.group(3))), (500000, 478000, 22000))

        m_fr = bench._BENCH_FRAMES_RE.match(
            "BENCH_FRAMES_OK frames=60 p50_us=15800 p95_us=16600 p99_us=16700 max_us=16800 theme_switch_us=16000 raster_p50_us=1800 raster_p99_us=2100 damage_p50_us=340"
        )
        self.assertIsNotNone(m_fr)
        assert m_fr is not None
        self.assertEqual((int(m_fr.group(7)), int(m_fr.group(8)), int(m_fr.group(9))), (1800, 2100, 340))


if __name__ == "__main__":
    unittest.main()
