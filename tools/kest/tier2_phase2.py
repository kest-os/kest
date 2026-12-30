"""Phase 2 live-KVM integration tests (desktop <1s cold boot & zero-restart live theme persistence).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import TYPE_CHECKING, Callable

import look
import run_desktop
import tier2_phase1

if TYPE_CHECKING:
    import tier2

DESKTOP_COLD_BOOT_BUDGET_MS = 1000.0
DESKTOP_TEST_WIDTH = 640
DESKTOP_TEST_HEIGHT = 480
DESKTOP_TEST_MEM_MB = 256
_ALLOWED_DRM_BACKENDS = frozenset({"drm-dumb", "gbm-gles", "vulkan"})


def _extract_vmlinuz_from_cmd(cmd: list[str]) -> Path:
    try:
        idx = cmd.index("-kernel")
    except ValueError as exc:
        raise ValueError("base_qemu_cmd missing -kernel argument") from exc
    if idx + 1 >= len(cmd):
        raise ValueError("base_qemu_cmd -kernel missing path")
    return Path(cmd[idx + 1])


def _resolve_desktop_initrd(snapshot: tier2.SnapshotInfo) -> Path:
    if snapshot.desktop_initrd_path is not None and snapshot.desktop_initrd_path.is_file():
        return snapshot.desktop_initrd_path
    raise RuntimeError(
        "desktop initrd path missing from SnapshotInfo; ensure kest-desktop was built before Phase 2 KVM tests"
    )


def _parse_kv_fields(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for tok in line.split()[1:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            out[k] = v
    return out


def _find_ready_banners(vm: tier2.ForkedVm) -> list[str]:
    return [ln for ln in vm.serial.lines() if ln.startswith("KEST_DESKTOP_READY ")]


def _find_single_ready_banner(vm: tier2.ForkedVm) -> str:
    banners = _find_ready_banners(vm)
    if len(banners) != 1:
        raise AssertionError(
            f"expected exactly 1 KEST_DESKTOP_READY banner per boot, found {len(banners)}: {banners!r}"
        )
    return banners[0]


def _query_desktop_status(vm: tier2.ForkedVm) -> dict[str, str]:
    reply = vm.send_and_expect(
        "DESKTOP_STATUS",
        lambda ln: ln.startswith("DESKTOP_STATUS ") or ln.startswith("ERR "),
    )
    if not reply.startswith("DESKTOP_STATUS "):
        raise AssertionError(f"DESKTOP_STATUS failed: {reply!r}")
    return _parse_kv_fields(reply)


def _count_diff_pixels(a: look.RgbImage, b: look.RgbImage) -> int:
    if a.width != b.width or a.height != b.height:
        raise AssertionError(f"image size mismatch: {a.width}x{a.height} vs {b.width}x{b.height}")
    same = look.assert_same(a, b)
    return same.mismatched_pixels


def _poweroff_desktop_and_wait(vm: tier2.ForkedVm, *, timeout_s: float = 5.0) -> None:
    reply = vm.send_and_expect(
        "POWEROFF",
        lambda ln: ln == "POWEROFF_BEGIN" or ln.startswith("ERR "),
        timeout_s=timeout_s,
        allow_eof=True,
    )
    if reply != "POWEROFF_BEGIN":
        raise AssertionError(f"expected POWEROFF_BEGIN, got {reply!r}")
    vm.wait_for_clean_exit(timeout_s=timeout_s, require_qmp_shutdown_reason="guest-shutdown")


def test_desktop_cold_boot_under_1s(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Cold-boot Kest DRM/KMS desktop on KVM with virtio-gpu + persistent ext4 in <1000ms."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    prior_serials: list[str] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        vmlinuz = _extract_vmlinuz_from_cmd(snapshot.base_qemu_cmd)
        desktop_initrd = _resolve_desktop_initrd(snapshot)

        with tempfile.TemporaryDirectory(prefix="kest-t2-desktop-boot-", dir="/tmp") as td:
            td_path = Path(td)
            data_img = tier2_phase1.create_ext4_image(td_path / "data.ext4")
            base_cmd = run_desktop.build_desktop_qemu_cmd(
                vmlinuz=vmlinuz,
                initrd=desktop_initrd,
                width=DESKTOP_TEST_WIDTH,
                height=DESKTOP_TEST_HEIGHT,
                memory_mb=DESKTOP_TEST_MEM_MB,
                display="none",
                data_disk=data_img,
                interactive=False,
            )
            last_cmd = base_cmd

            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-deskboot-",
                timeout_s=15.0,
            ) as booted:
                vm, cold_boot_ms = booted
                last_cmd = vm.cmd
                ready = _find_single_ready_banner(vm)
                ready_kv = _parse_kv_fields(ready)

                if cold_boot_ms >= DESKTOP_COLD_BOOT_BUDGET_MS:
                    raise AssertionError(
                        f"desktop cold boot took {cold_boot_ms:.1f}ms "
                        f"(budget < {DESKTOP_COLD_BOOT_BUDGET_MS:.0f}ms)"
                    )
                backend = ready_kv.get("backend")
                if backend not in _ALLOWED_DRM_BACKENDS:
                    raise AssertionError(
                        f"desktop must use DRM/KMS scanout ({sorted(_ALLOWED_DRM_BACKENDS)}), "
                        f"got backend={backend!r} ({ready!r})"
                    )
                if ready_kv.get("width") != str(DESKTOP_TEST_WIDTH) or ready_kv.get("height") != str(DESKTOP_TEST_HEIGHT):
                    raise AssertionError(f"unexpected desktop dimensions in {ready!r}")
                if ready_kv.get("theme") != "dark" or ready_kv.get("restarts") != "0":
                    raise AssertionError(f"unexpected initial theme/restarts in {ready!r}")

                ppm_path = td_path / "desktop-boot.ppm"
                img = look._capture_stable_screendump(
                    vm.qmp, ppm_path, DESKTOP_TEST_WIDTH, DESKTOP_TEST_HEIGHT, timeout_s=3.0
                )
                bar_px = look.assert_pixel(
                    img, name="dark_status_bar", x=200, y=12, expected_hex="#121824"
                )
                if not bar_px.passed:
                    raise AssertionError(bar_px.error or "dark status bar pixel mismatch")
                term_px = look.assert_pixel(
                    img, name="dark_terminal_bg", x=120, y=200, expected_hex="#0E121A"
                )
                if not term_px.passed:
                    raise AssertionError(term_px.error or "dark terminal background pixel mismatch")

                st = _query_desktop_status(vm)
                if st.get("theme") != "dark" or st.get("restarts") != "0" or st.get("session_id") != ready_kv.get("session_id"):
                    raise AssertionError(f"unexpected DESKTOP_STATUS: {st!r}")

                _poweroff_desktop_and_wait(vm, timeout_s=5.0)
                serial_text = vm.serial.transcript()
                prior_serials.append(serial_text)
                vm_cmd = vm.cmd
                slot_id = vm.slot_id
            vm = None

            tier2_phase1.assert_ext4_clean_unmounted(data_img)
            return tier2.KvmTestResult(
                "desktop_cold_boot_under_1s",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                0.0,
                f"desktop cold boot {cold_boot_ms:.1f}ms (<1000ms), {ready}, ext4 clean (slot {slot_id})",
                serial_text=serial_text,
                qemu_cmd=vm_cmd,
                metrics={"desktop_boot_ms": cold_boot_ms, "cold_boot_ms": cold_boot_ms},
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "desktop_cold_boot_under_1s",
            t0,
            exc,
            vm=vm,
            fallback_cmd=last_cmd,
            prior_serials=prior_serials,
        )


def test_desktop_live_theme_switch_zero_restart(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Prove live Dark->Light StateStore switch preserves session/windows/typed text (0 restarts) + persists across reboot."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    prior_serials: list[str] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        vmlinuz = _extract_vmlinuz_from_cmd(snapshot.base_qemu_cmd)
        desktop_initrd = _resolve_desktop_initrd(snapshot)

        with tempfile.TemporaryDirectory(prefix="kest-t2-desktop-theme-", dir="/tmp") as td:
            td_path = Path(td)
            data_img = tier2_phase1.create_ext4_image(td_path / "data.ext4")
            base_cmd = run_desktop.build_desktop_qemu_cmd(
                vmlinuz=vmlinuz,
                initrd=desktop_initrd,
                width=DESKTOP_TEST_WIDTH,
                height=DESKTOP_TEST_HEIGHT,
                memory_mb=DESKTOP_TEST_MEM_MB,
                display="none",
                data_disk=data_img,
                interactive=False,
            )
            last_cmd = base_cmd

            # Boot 1: open a second window, type live text into focused terminal, then live-toggle
            # theme via evdev 't' and prove session_id, window count, monotonic frame count, and
            # typed terminal state ALL survive without restart!
            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-theme-b1-",
                timeout_s=15.0,
            ) as booted:
                vm, b1_ms = booted
                last_cmd = vm.cmd
                ready1 = _find_single_ready_banner(vm)
                ready1_kv = _parse_kv_fields(ready1)
                if ready1_kv.get("theme") != "dark" or ready1_kv.get("restarts") != "0":
                    raise AssertionError(f"Boot 1 expected dark restarts=0, got: {ready1!r}")
                session_id_1 = ready1_kv.get("session_id")
                if not session_id_1:
                    raise AssertionError(f"Boot 1 KEST_DESKTOP_READY missing session_id: {ready1!r}")

                scene_reply = vm.send_and_expect(
                    "SCENE_RENDER desktop_live_theme_switch",
                    lambda ln: ln.startswith("SCENE_OK ") or ln.startswith("ERR "),
                )
                if scene_reply != "SCENE_OK desktop_live_theme_switch":
                    raise AssertionError(f"SCENE_RENDER failed: {scene_reply!r}")

                # Open a 2nd live window so a session teardown/re-boot mutant collapses windows 2 -> 1!
                win_reply = vm.send_and_expect(
                    "OPEN_WINDOW Live Inspector",
                    lambda ln: ln.startswith("WINDOW_OK ") or ln.startswith("ERR "),
                )
                if "windows=2" not in win_reply:
                    raise AssertionError(f"OPEN_WINDOW failed to create 2nd window: {win_reply!r}")

                arm_reply = vm.send_and_expect(
                    "ARM_INPUT",
                    lambda ln: ln.startswith("INPUT_OK ") or ln.startswith("ERR "),
                )
                if not arm_reply.startswith("INPUT_OK "):
                    raise AssertionError(f"ARM_INPUT failed: {arm_reply!r}")

                # Type unique token "kesh" into the focused live terminal via real QMP evdev keys.
                for qcode, expected_code in (("k", 37), ("e", 18), ("s", 31), ("h", 35)):
                    look._send_qmp_key_tap(vm.qmp, qcode)
                    kr = vm.send_and_expect(
                        "WAIT_KEY",
                        lambda ln: ln.startswith("KEY_OK ") or ln.startswith("ERR "),
                        timeout_s=5.0,
                    )
                    if kr != f"KEY_OK {expected_code}":
                        raise AssertionError(f"expected KEY_OK {expected_code} for {qcode!r}, got {kr!r}")

                term_before = vm.send_and_expect(
                    "TERM_TEXT",
                    lambda ln: ln.startswith("TERM_TEXT ") or ln.startswith("ERR "),
                )
                if "kesh" not in term_before:
                    raise AssertionError(f"typed text 'kesh' not observed before toggle: {term_before!r}")

                st_before = _query_desktop_status(vm)
                if st_before.get("windows") != "2" or st_before.get("session_id") != session_id_1:
                    raise AssertionError(f"unexpected pre-toggle status: {st_before!r}")
                frames_before = int(st_before["frames"])

                ppm_path = td_path / "theme.ppm"
                dark_img = look._capture_stable_screendump(
                    vm.qmp, ppm_path, DESKTOP_TEST_WIDTH, DESKTOP_TEST_HEIGHT, timeout_s=3.0
                )
                if not look.assert_pixel(
                    dark_img, name="pre_dark_bar", x=200, y=12, expected_hex="#121824"
                ).passed:
                    raise AssertionError("pre-switch frame is not in Dark theme")

                # Trigger live Dark->Light theme switch via evdev key 't' (keycode 20).
                look._send_qmp_key_tap(vm.qmp, "t")
                key_reply = vm.send_and_expect(
                    "WAIT_KEY",
                    lambda ln: ln.startswith("KEY_OK ") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if key_reply != "KEY_OK 20":
                    raise AssertionError(f"expected KEY_OK 20 for 't', got {key_reply!r}")

                expected_marker = f"KEST_THEME_SWITCHED mode=light restarts=0 session_id={session_id_1}"
                if expected_marker not in vm.serial.transcript():
                    raise AssertionError(f"missing {expected_marker!r} after evdev 't'")

                light_img = look._capture_stable_screendump(
                    vm.qmp,
                    ppm_path,
                    DESKTOP_TEST_WIDTH,
                    DESKTOP_TEST_HEIGHT,
                    must_differ_from=dark_img,
                    timeout_s=3.0,
                )
                changed_px = _count_diff_pixels(dark_img, light_img)
                min_expected = (DESKTOP_TEST_WIDTH * DESKTOP_TEST_HEIGHT) // 2
                if changed_px < min_expected:
                    raise AssertionError(
                        f"live theme switch changed only {changed_px} px (expected >= {min_expected})"
                    )
                for pname, x, y, hex_rgb in (
                    ("light_status_bar", 200, 12, "#F8FAFD"),
                    ("light_terminal_bg", 120, 200, "#F8FAFC"),
                ):
                    pr = look.assert_pixel(light_img, name=pname, x=x, y=y, expected_hex=hex_rgb)
                    if not pr.passed:
                        raise AssertionError(pr.error or f"{pname} mismatch after live toggle")

                # Verify live session continuity: same session_id, windows still 2, frames strictly
                # increased, typed terminal text survived, and still exactly 1 READY banner!
                st_after = _query_desktop_status(vm)
                frames_after = int(st_after["frames"])
                if st_after.get("session_id") != session_id_1:
                    raise AssertionError(
                        f"session_id changed across live theme toggle: {session_id_1!r} -> {st_after.get('session_id')!r}"
                    )
                if st_after.get("theme") != "light" or st_after.get("restarts") != "0":
                    raise AssertionError(f"expected theme=light restarts=0 after toggle, got {st_after!r}")
                if st_after.get("windows") != "2":
                    raise AssertionError(
                        f"window count changed across live theme toggle (restart detected!): {st_after!r}"
                    )
                if frames_after <= frames_before:
                    raise AssertionError(
                        f"frame counter did not advance monotonically ({frames_before} -> {frames_after}; restart detected!)"
                    )

                term_after = vm.send_and_expect(
                    "TERM_TEXT",
                    lambda ln: ln.startswith("TERM_TEXT ") or ln.startswith("ERR "),
                )
                if "kesh" not in term_after:
                    raise AssertionError(
                        f"typed terminal text 'kesh' lost across live theme toggle (restart detected!): {term_after!r}"
                    )
                _find_single_ready_banner(vm)

                _poweroff_desktop_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
            vm = None

            tier2_phase1.assert_ext4_clean_unmounted(data_img)

            # Boot 2: reboot from the SAME ext4 disk and confirm Light theme persisted!
            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-theme-b2-",
                timeout_s=15.0,
            ) as booted:
                vm, b2_ms = booted
                last_cmd = vm.cmd
                ready2 = _find_single_ready_banner(vm)
                ready2_kv = _parse_kv_fields(ready2)
                if ready2_kv.get("theme") != "light" or ready2_kv.get("restarts") != "0":
                    raise AssertionError(
                        f"Boot 2 did not persist Light theme across reboot: {ready2!r}"
                    )

                ppm_b2 = td_path / "theme-b2.ppm"
                persisted_img = look._capture_stable_screendump(
                    vm.qmp, ppm_b2, DESKTOP_TEST_WIDTH, DESKTOP_TEST_HEIGHT, timeout_s=3.0
                )
                for pname, x, y, hex_rgb in (
                    ("persisted_light_bar", 200, 12, "#F8FAFD"),
                    ("persisted_light_term", 120, 200, "#F8FAFC"),
                ):
                    pr = look.assert_pixel(
                        persisted_img, name=pname, x=x, y=y, expected_hex=hex_rgb
                    )
                    if not pr.passed:
                        raise AssertionError(
                            pr.error or f"{pname} mismatch on persisted Light reboot"
                        )

                _poweroff_desktop_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
                vm_cmd = vm.cmd
            vm = None

            tier2_phase1.assert_ext4_clean_unmounted(data_img)
            return tier2.KvmTestResult(
                "desktop_live_theme_switch_zero_restart",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                0.0,
                f"live Dark->Light ({changed_px} px, session_id={session_id_1}, windows=2, frames {frames_before}->{frames_after}, text survived) persisted across reboot ({b1_ms:.0f}/{b2_ms:.0f}ms)",
                serial_text="\n---\n".join(prior_serials),
                qemu_cmd=vm_cmd,
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "desktop_live_theme_switch_zero_restart",
            t0,
            exc,
            vm=vm,
            fallback_cmd=last_cmd,
            prior_serials=prior_serials,
        )


PHASE2_KVM_TESTS: list[
    tuple[str, Callable[[tier2.SnapshotInfo, tier2.MemorySlotPool], tier2.KvmTestResult]]
] = [
    ("desktop_cold_boot_under_1s", test_desktop_cold_boot_under_1s),
    ("desktop_live_theme_switch_zero_restart", test_desktop_live_theme_switch_zero_restart),
]
