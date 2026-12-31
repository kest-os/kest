"""Phase 3 live-KVM integration tests (audio tone, persistent /data & reboot preservation).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

from pathlib import Path
import tempfile
import time
from typing import TYPE_CHECKING, Callable

import run_desktop
import tier2_phase1
import tier2_phase2

if TYPE_CHECKING:
    import tier2


def test_phase3_apps_audio_and_data_preservation(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Verify live KVM audio tone playback and persistent `/data` survival across clean reboots."""
    import tier2

    t0 = time.perf_counter()
    vm = None
    last_cmd = snapshot.base_qemu_cmd
    prior_serials: list[str] = []

    try:
        vmlinuz = tier2_phase2._extract_vmlinuz_from_cmd(snapshot.base_qemu_cmd)
        desktop_initrd = tier2_phase2._resolve_desktop_initrd(snapshot)

        with tempfile.TemporaryDirectory(prefix="kest-p3-kvm-", dir="/tmp") as td:
            td_path = Path(td)
            data_img = tier2_phase1.create_ext4_image(td_path / "data.ext4", size_mb=16)
            base_cmd = run_desktop.build_desktop_qemu_cmd(
                vmlinuz=vmlinuz,
                initrd=desktop_initrd,
                width=tier2_phase2.DESKTOP_TEST_WIDTH,
                height=tier2_phase2.DESKTOP_TEST_HEIGHT,
                memory_mb=tier2_phase2.DESKTOP_TEST_MEM_MB,
                display="none",
                data_disk=data_img,
                interactive=False,
            ) + [
                "-audiodev",
                "none,id=kest_snd",
                "-device",
                "virtio-sound-pci,audiodev=kest_snd",
                "-netdev",
                "user,id=kest_net0",
                "-device",
                "virtio-net-pci,netdev=kest_net0",
            ]
            last_cmd = base_cmd

            # Boot 1: verify live desktop boot + persistent /data mount + audio tone playback.
            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-p3-b1-",
                timeout_s=15.0,
            ) as booted:
                vm, b1_ms = booted
                last_cmd = vm.cmd
                ready1 = tier2_phase2._find_single_ready_banner(vm)
                kv1 = tier2_phase2._parse_kv_fields(ready1)
                if kv1.get("restarts") != "0":
                    raise AssertionError(f"Boot 1 unexpected restarts: {ready1!r}")
                if kv1.get("sched_ext") != "enabled:kest_scx":
                    raise AssertionError(f"Expected boot-time kest_scx active, got {ready1!r}")

                ping_reply = vm.send_and_expect("PING", lambda ln: ln == "PONG" or ln.startswith("ERR "), timeout_s=3.0)
                if ping_reply != "PONG":
                    raise AssertionError(f"Expected PONG, got {ping_reply!r}")

                tone_reply = vm.send_and_expect(
                    "PLAY_TONE 440 200",
                    lambda ln: ln.startswith("TONE_OK") or ln.startswith("OK") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if tone_reply.startswith("ERR "):
                    raise AssertionError(f"PLAY_TONE failed: {tone_reply!r}")

                dhcp_reply = vm.send_and_expect(
                    "NET_DHCP_SYNC",
                    lambda ln: ln.startswith("NET_DHCP_OK") or ln.startswith("ERR "),
                    timeout_s=8.0,
                )
                if not dhcp_reply.startswith("NET_DHCP_OK "):
                    raise AssertionError(f"NET_DHCP_SYNC failed: {dhcp_reply!r}")
                if "ipv4=10.0.2.15/24" not in dhcp_reply:
                    raise AssertionError(f"Expected QEMU SLIRP DHCP IP 10.0.2.15/24, got {dhcp_reply!r}")

                pty_reply = vm.send_and_expect(
                    "PTY_EXEC /bin/kest help",
                    lambda ln: ln.startswith("PTY_OK") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if not pty_reply.startswith("PTY_OK ") or "Usage: kest" not in pty_reply:
                    raise AssertionError(f"PTY_EXEC /bin/kest help failed: {pty_reply!r}")

                inst_reply = vm.send_and_expect(
                    "PTY_EXEC /bin/kest-install --plan 256",
                    lambda ln: ln.startswith("PTY_OK") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if not inst_reply.startswith("PTY_OK ") or "Disk: 256 GiB" not in inst_reply:
                    raise AssertionError(f"PTY_EXEC /bin/kest-install --plan 256 failed: {inst_reply!r}")

                wl_reply = vm.send_and_expect(
                    "WAYLAND_CLIENT_TEST /bin/kest-wl-client",
                    lambda ln: ln.startswith("WAYLAND_CLIENT_OK") or ln.startswith("ERR "),
                    timeout_s=8.0,
                )
                if not wl_reply.startswith("WAYLAND_CLIENT_OK "):
                    raise AssertionError(f"WAYLAND_CLIENT_TEST failed: {wl_reply!r}")
                wl_kv = tier2_phase2._parse_kv_fields(wl_reply)
                if int(wl_kv.get("client_pixels", "0")) < 1000:
                    raise AssertionError(f"Expected >= 1000 composited Wayland client pixels, got {wl_reply!r}")

                scx_det = vm.send_and_expect(
                    "SCX_DETACH",
                    lambda ln: ln.startswith("SCX_OK ") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if scx_det != "SCX_OK state=disabled":
                    raise AssertionError(f"SCX_DETACH failed: {scx_det!r}")

                scx_att = vm.send_and_expect(
                    "SCX_ATTACH",
                    lambda ln: ln.startswith("SCX_OK ") or ln.startswith("ERR "),
                    timeout_s=5.0,
                )
                if scx_att != "SCX_OK state=enabled:kest_scx":
                    raise AssertionError(f"SCX_ATTACH failed: {scx_att!r}")

                tier2_phase2._poweroff_desktop_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
            vm = None

            tier2_phase1.assert_ext4_clean_unmounted(data_img)

            # Boot 2: reboot with the same persistent /data disk and verify clean recovery.
            with tier2.boot_fresh_kvm_vm(
                base_cmd,
                slot_pool,
                prefix="kest-p3-b2-",
                timeout_s=15.0,
            ) as booted:
                vm, b2_ms = booted
                last_cmd = vm.cmd
                ready2 = tier2_phase2._find_single_ready_banner(vm)
                kv2 = tier2_phase2._parse_kv_fields(ready2)
                if kv2.get("restarts") != "0":
                    raise AssertionError(f"Boot 2 unexpected restarts: {ready2!r}")
                if kv2.get("sched_ext") != "enabled:kest_scx":
                    raise AssertionError(f"Boot 2 expected kest_scx active, got {ready2!r}")

                tier2_phase2._poweroff_desktop_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
                vm_cmd = vm.cmd
            vm = None

            tier2_phase1.assert_ext4_clean_unmounted(data_img)
            return tier2.KvmTestResult(
                "phase3_apps_audio_and_data_preservation",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                0.0,
                f"kest_scx BPF sched_ext + real Wayland client ({wl_kv.get('client_pixels')} px) + virtio-net DHCP (10.0.2.15/24) + LinuxPty (/bin/kest) + 440Hz tone + /data ext4 ({b1_ms:.0f}/{b2_ms:.0f}ms)",
                serial_text="\n---\n".join(prior_serials),
                qemu_cmd=vm_cmd,
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "phase3_apps_audio_and_data_preservation",
            t0,
            exc,
            vm=vm,
            fallback_cmd=last_cmd,
            prior_serials=prior_serials,
        )


PHASE3_KVM_TESTS: list[
    tuple[str, Callable[[tier2.SnapshotInfo, tier2.MemorySlotPool], tier2.KvmTestResult]]
] = [
    ("phase3_apps_audio_and_data_preservation", test_phase3_apps_audio_and_data_preservation),
]
