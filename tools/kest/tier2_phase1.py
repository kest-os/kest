"""Phase 1 live-KVM integration tests (shell/ACPI poweroff, SIGKILL durability, A/B rollback, sandbox escape).

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from typing import TYPE_CHECKING, Callable, Mapping

import common

if TYPE_CHECKING:
    import tier2

SHELL_COLD_BOOT_BUDGET_MS = 500.0
SIGKILL_FLUSH_WAIT_S = 1.25
DEFAULT_EXT4_SIZE_MB = 16


def create_ext4_image(img_path: Path, *, size_mb: int = DEFAULT_EXT4_SIZE_MB, label: str = "kestdata") -> Path:
    """Atomically create a fresh disposable raw ext4 disk image via `mkfs.ext4`."""
    if size_mb < 2:
        raise ValueError(f"ext4 image size_mb must be >= 2, got {size_mb}")
    mkfs = shutil.which("mkfs.ext4")
    if not mkfs:
        raise RuntimeError("mkfs.ext4 (e2fsprogs) not found in PATH")
    img_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{img_path.name}.", suffix=".tmp", dir=str(img_path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.truncate(size_mb * 1024 * 1024)
        proc = common.run([mkfs, "-q", "-F", "-L", label, str(tmp_path)])
        if proc.returncode != 0:
            raise RuntimeError(
                f"mkfs.ext4 failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}"
            )
        os.replace(tmp_path, img_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return img_path


def assert_ext4_clean_unmounted(img_path: Path) -> None:
    """Verify via `dumpe2fs -h` that an ext4 image was cleanly unmounted (`clean`, no `needs_recovery`)."""
    dumpe2fs = shutil.which("dumpe2fs")
    if not dumpe2fs:
        raise RuntimeError("dumpe2fs (e2fsprogs) not found in PATH")
    proc = common.run([dumpe2fs, "-h", str(img_path)])
    if proc.returncode != 0:
        raise RuntimeError(f"dumpe2fs -h failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")

    features_line: str | None = None
    state_line: str | None = None
    for line in proc.stdout.splitlines():
        if line.startswith("Filesystem features:"):
            features_line = line.split(":", 1)[1].strip()
        elif line.startswith("Filesystem state:"):
            state_line = line.split(":", 1)[1].strip()

    if features_line is None:
        raise AssertionError(f"dumpe2fs output missing 'Filesystem features:' for {img_path}")
    if "needs_recovery" in features_line.split():
        raise AssertionError(
            f"ext4 image {img_path} still has 'needs_recovery' in Filesystem features (unclean unmount): {features_line!r}"
        )
    if state_line is None:
        raise AssertionError(f"dumpe2fs output missing 'Filesystem state:' for {img_path}")
    state_tokens = state_line.lower().split()
    if "clean" not in state_tokens or "not" in state_tokens:
        raise AssertionError(f"ext4 image {img_path} Filesystem state is not clean: {state_line!r}")


def read_ext4_file_debugfs(img_path: Path, rel_path: str) -> bytes:
    """Read exact raw file bytes from an ext4 image via `debugfs -R 'cat <rel_path>'`."""
    debugfs = shutil.which("debugfs")
    if not debugfs:
        raise RuntimeError("debugfs (e2fsprogs) not found in PATH")
    clean_rel = rel_path.lstrip("/")
    if not clean_rel or ".." in Path(clean_rel).parts or any(c.isspace() for c in clean_rel):
        raise ValueError(f"invalid ext4 relative path for debugfs: {rel_path!r}")
    proc = subprocess.run(
        [debugfs, "-R", f"cat {clean_rel}", str(img_path)],
        capture_output=True,
        check=False,
    )
    stderr_text = proc.stderr.decode("utf-8", errors="replace")
    if proc.returncode != 0 or "File not found" in stderr_text or "Ext2 file not found" in stderr_text:
        raise AssertionError(f"debugfs failed reading {clean_rel!r} from {img_path}: {stderr_text.strip()}")
    return proc.stdout


def create_erofs_image(img_path: Path, files: Mapping[str, bytes]) -> tuple[Path, str]:
    """Create a deterministic read-only EROFS image via `mkfs.erofs` and return `(path, sha256)`."""
    if not files:
        raise ValueError("create_erofs_image requires at least one staged file")
    mkfs = shutil.which("mkfs.erofs")
    if not mkfs:
        raise RuntimeError("mkfs.erofs (erofs-utils) not found in PATH")
    img_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="kest-erofs-stage-", dir="/tmp") as td:
        stage = Path(td) / "stage"
        stage.mkdir(mode=0o755)
        for rel_path, content in sorted(files.items()):
            rel = Path(rel_path)
            if rel.is_absolute() or ".." in rel.parts:
                raise ValueError(f"invalid relative EROFS path: {rel_path!r}")
            target = stage / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            target.chmod(0o644)
        proc = common.run(
            [
                mkfs,
                "--all-root",
                "-T",
                "0",
                "-U",
                "00000000-0000-0000-0000-000000000000",
                "--quiet",
                str(img_path),
                str(stage),
            ]
        )
        if proc.returncode != 0:
            raise RuntimeError(f"mkfs.erofs failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()}")
    sha = hashlib.sha256(img_path.read_bytes()).hexdigest()
    return img_path, sha


def read_erofs_file(img_path: Path, rel_path: str) -> bytes:
    """Verify EROFS integrity and read exact file bytes via `fsck.erofs --extract=<dir>`."""
    fsck = shutil.which("fsck.erofs")
    if not fsck:
        raise RuntimeError("fsck.erofs (erofs-utils) not found in PATH")
    rel = Path(rel_path.lstrip("/"))
    if rel.is_absolute() or ".." in rel.parts or not str(rel):
        raise ValueError(f"invalid relative EROFS path: {rel_path!r}")
    with tempfile.TemporaryDirectory(prefix="kest-erofs-chk-", dir="/tmp") as td:
        out_dir = Path(td) / "out"
        proc = subprocess.run(
            [fsck, f"--extract={out_dir}", str(img_path)],
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise AssertionError(f"fsck.erofs failed verifying/extracting {img_path}: {err}")
        extracted = out_dir / rel
        if not extracted.is_file():
            raise AssertionError(f"EROFS image {img_path} missing expected file {rel_path!r}")
        return extracted.read_bytes()


def virtio_blk_args(img_path: Path, *, drive_id: str, readonly: bool = False) -> list[str]:
    """Build QEMU `-drive` + `virtio-blk-pci` arguments for a raw block image.

    Note on caching (`cache=writeback`, QEMU's default for `-drive`): QEMU serves writes
    through the host page cache and honors guest `VIRTIO_BLK_T_FLUSH` / `fsync` barriers
    before acknowledging them. This specifically tests guest `fsync` + ext4 journal durability
    across abrupt QEMU process termination (`SIGKILL`) per ROADMAP.md — guest buffers that were
    never `fsync`ed are dropped when QEMU is killed, while `fsync`ed ext4 transactions survive.
    """
    ro_opt = ",readonly=on" if readonly else ""
    escaped_file = str(img_path).replace(",", ",,")
    return [
        "-drive",
        f"file={escaped_file},format=raw,if=none,id={drive_id}{ro_opt}",
        "-device",
        f"virtio-blk-pci,drive={drive_id}",
    ]


def _expect_status_persistent(vm: tier2.ForkedVm) -> str:
    reply = vm.send_and_expect("status", lambda ln: ln.startswith("STATUS ") or ln.startswith("ERR "))
    if not reply.startswith("STATUS "):
        raise AssertionError(f"unexpected status reply: {reply!r}")
    if "mode=persistent" not in reply or "data_blk=true" not in reply:
        raise AssertionError(f"expected mode=persistent and data_blk=true in status, got: {reply!r}")
    return reply


def _poweroff_and_wait(vm: tier2.ForkedVm, *, timeout_s: float = 5.0) -> None:
    reply = vm.send_and_expect(
        "poweroff",
        lambda ln: ln == "POWEROFF_BEGIN" or ln.startswith("ERR "),
        timeout_s=timeout_s,
        allow_eof=True,
    )
    if reply != "POWEROFF_BEGIN":
        raise AssertionError(f"expected POWEROFF_BEGIN, got {reply!r}")
    vm.wait_for_clean_exit(timeout_s=timeout_s, require_qmp_shutdown_reason="guest-shutdown")


def test_shell_boot_and_acpi_poweroff(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Cold-boot to PID 1 shell in <500ms with persistent ext4, exercise shell commands, and ACPI poweroff."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    prior_serials: list[str] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        with tempfile.TemporaryDirectory(prefix="kest-t2-shell-", dir="/tmp") as td:
            data_img = create_ext4_image(Path(td) / "data.ext4")
            extra_args = virtio_blk_args(data_img, drive_id="data0")
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append="KEST_DATA_DEV=/dev/vda KEST_SYSTEM_DEV_A=",
                extra_args=extra_args,
                prefix="kest-shell-",
            ) as booted:
                vm, cold_boot_ms = booted
                last_cmd = vm.cmd
                if cold_boot_ms >= SHELL_COLD_BOOT_BUDGET_MS:
                    raise AssertionError(
                        f"shell cold boot took {cold_boot_ms:.1f}ms (budget < {SHELL_COLD_BOOT_BUDGET_MS:.0f}ms)"
                    )

                _expect_status_persistent(vm)

                help_reply = vm.send_and_expect("help", lambda ln: ln.startswith("HELP ") or ln.startswith("ERR "))
                for token in ("status", "services", "logs", "state", "store", "sandbox-check", "poweroff"):
                    if token not in help_reply:
                        raise AssertionError(f"help reply missing {token!r}: {help_reply!r}")

                svc_lines = vm.send_and_collect_until("services", "SERVICES_END")
                if not any(ln.startswith("SERVICES_BEGIN ") for ln in svc_lines):
                    raise AssertionError(f"services output missing SERVICES_BEGIN: {svc_lines!r}")

                log_lines = vm.send_and_collect_until("logs 5", "LOGS_END")
                if not any(ln.startswith("LOGS_BEGIN ") for ln in log_lines):
                    raise AssertionError(f"logs output missing LOGS_BEGIN: {log_lines!r}")

                set_reply = vm.send_and_expect(
                    "state set boot.check ok",
                    lambda ln: ln.startswith("STATE_OK ") or ln.startswith("ERR "),
                )
                if not set_reply.startswith("STATE_OK rev="):
                    raise AssertionError(f"state set failed: {set_reply!r}")

                get_reply = vm.send_and_expect(
                    "state get boot.check",
                    lambda ln: ln.startswith("STATE_VAL ") or ln.startswith("ERR "),
                )
                if get_reply != "STATE_VAL boot.check ok":
                    raise AssertionError(f"state get mismatch: expected 'STATE_VAL boot.check ok', got {get_reply!r}")

                # Queue a buffered write right before ACPI powerdown with 0s wait so ONLY a real
                # guest clean_shutdown() flushes it and cleanly unmounts ext4!
                buf_reply = vm.send_and_expect(
                    "store write-buf acpi-flush.txt survived-acpi-powerbtn",
                    lambda ln: ln.startswith("STORE_BUF_OK ") or ln.startswith("ERR "),
                )
                if not buf_reply.startswith("STORE_BUF_OK acpi-flush.txt "):
                    raise AssertionError(f"store write-buf before ACPI powerdown failed: {buf_reply!r}")

                # Trigger real ACPI power button via QMP and require clean guest-shutdown (not reset/triple-fault).
                vm.qmp.command("system_powerdown")
                vm.wait_for_clean_exit(timeout_s=5.0, require_qmp_shutdown_reason="guest-shutdown")
                serial_transcript = vm.serial.transcript()
                prior_serials.append(serial_transcript)
                vm_cmd = vm.cmd
                slot_id = vm.slot_id
            vm = None

            # Verify ext4 was cleanly unmounted (clean state, no needs_recovery) AND buffered write flushed.
            assert_ext4_clean_unmounted(data_img)
            flushed_bytes = read_ext4_file_debugfs(data_img, "home/acpi-flush.txt")
            if flushed_bytes != b"survived-acpi-powerbtn":
                raise AssertionError(
                    f"ACPI poweroff flush mismatch in home/acpi-flush.txt: got {flushed_bytes!r}"
                )

            return tier2.KvmTestResult(
                "shell_boot_and_acpi_poweroff",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                0.0,
                f"cold boot {cold_boot_ms:.1f}ms (<500ms), persistent ext4 clean unmount + ACPI flush verified (slot {slot_id})",
                serial_text=serial_transcript,
                qemu_cmd=vm_cmd,
                metrics={"cold_boot_ms": cold_boot_ms},
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "shell_boot_and_acpi_poweroff", t0, exc, vm=vm, fallback_cmd=last_cmd, prior_serials=prior_serials
        )


def test_sigkill_powercut_durability(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Two-phase SIGKILL durability test: 0s immediate kill on state/atomic, then 1.25s buffered kill."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    prior_serials: list[str] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        with tempfile.TemporaryDirectory(prefix="kest-t2-sigkill-", dir="/tmp") as td:
            data_img = create_ext4_image(Path(td) / "data.ext4")
            extra_args = virtio_blk_args(data_img, drive_id="data0")
            append = "KEST_DATA_DEV=/dev/vda KEST_SYSTEM_DEV_A="

            # Phase A (Boot 1): write transactional state + atomic file (NO buffered write) and
            # IMMEDIATELY SIGKILL (0s wait) — catches broken fsync on state/atomic writes!
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=append,
                extra_args=extra_args,
                prefix="kest-sigkill-b1-",
            ) as booted:
                vm, b1_boot_ms = booted
                last_cmd = vm.cmd
                _expect_status_persistent(vm)

                r_state = vm.send_and_expect(
                    "state set imm.key imm-survived",
                    lambda ln: ln.startswith("STATE_OK ") or ln.startswith("ERR "),
                )
                if not r_state.startswith("STATE_OK rev="):
                    raise AssertionError(f"Phase A state set failed: {r_state!r}")

                r_atomic = vm.send_and_expect(
                    "store write imm-atomic.txt imm-atomic-survived",
                    lambda ln: ln.startswith("STORE_OK ") or ln.startswith("ERR "),
                )
                if not r_atomic.startswith("STORE_OK imm-atomic.txt "):
                    raise AssertionError(f"Phase A store write failed: {r_atomic!r}")

                # Hard power cut immediately (0s wait — no background flusher window).
                prior_serials.append(vm.hard_powercut_sigkill())
            vm = None

            # Phase B (Boot 2): verify Phase A immediate writes survived, then write buffered file,
            # wait 1.25s for <1s background flusher, and SIGKILL again!
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=append,
                extra_args=extra_args,
                prefix="kest-sigkill-b2-",
            ) as booted:
                vm, b2_boot_ms = booted
                last_cmd = vm.cmd
                _expect_status_persistent(vm)

                got_imm_state = vm.send_and_expect(
                    "state get imm.key",
                    lambda ln: ln.startswith("STATE_VAL ") or ln.startswith("ERR "),
                )
                if got_imm_state != "STATE_VAL imm.key imm-survived":
                    raise AssertionError(f"Phase B post-0s-SIGKILL state mismatch: got {got_imm_state!r}")

                got_imm_atomic = vm.send_and_expect(
                    "store read imm-atomic.txt",
                    lambda ln: ln.startswith("STORE_DATA ") or ln.startswith("ERR "),
                )
                if got_imm_atomic != "STORE_DATA imm-atomic-survived":
                    raise AssertionError(f"Phase B post-0s-SIGKILL atomic file mismatch: got {got_imm_atomic!r}")

                r_buf = vm.send_and_expect(
                    "store write-buf buffered.txt buffered-1s-survived",
                    lambda ln: ln.startswith("STORE_BUF_OK ") or ln.startswith("ERR "),
                )
                if not r_buf.startswith("STORE_BUF_OK buffered.txt "):
                    raise AssertionError(f"Phase B store write-buf failed: {r_buf!r}")

                # Wait 1.25s idle while polling serial so <1s background flusher commits buffered.txt.
                deadline = time.perf_counter() + SIGKILL_FLUSH_WAIT_S
                while time.perf_counter() < deadline:
                    if vm.proc.poll() is not None:
                        raise tier2.KernelCrashError(
                            "QEMU exited prematurely during 1.25s idle flush window",
                            matched_patterns=tier2.detect_kernel_failures(vm.serial.transcript()),
                            serial_text=vm.serial.transcript(),
                            qemu_cmd=vm.cmd,
                        )
                    vm.serial.poll_once(min(0.05, max(0.0, deadline - time.perf_counter())))

                prior_serials.append(vm.hard_powercut_sigkill())
            vm = None

            # Phase C (Boot 3): verify ALL THREE writes survived intact, then cleanly poweroff.
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=append,
                extra_args=extra_args,
                prefix="kest-sigkill-b3-",
            ) as booted:
                vm, b3_boot_ms = booted
                last_cmd = vm.cmd
                _expect_status_persistent(vm)

                got_state = vm.send_and_expect(
                    "state get imm.key",
                    lambda ln: ln.startswith("STATE_VAL ") or ln.startswith("ERR "),
                )
                if got_state != "STATE_VAL imm.key imm-survived":
                    raise AssertionError(f"Phase C state mismatch: got {got_state!r}")

                got_atomic = vm.send_and_expect(
                    "store read imm-atomic.txt",
                    lambda ln: ln.startswith("STORE_DATA ") or ln.startswith("ERR "),
                )
                if got_atomic != "STORE_DATA imm-atomic-survived":
                    raise AssertionError(f"Phase C atomic file mismatch: got {got_atomic!r}")

                got_buf = vm.send_and_expect(
                    "store read buffered.txt",
                    lambda ln: ln.startswith("STORE_DATA ") or ln.startswith("ERR "),
                )
                if got_buf != "STORE_DATA buffered-1s-survived":
                    raise AssertionError(f"Phase C buffered file mismatch: got {got_buf!r}")

                _poweroff_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
                return tier2.KvmTestResult(
                    "sigkill_powercut_durability",
                    True,
                    round((time.perf_counter() - t0) * 1000.0, 2),
                    0.0,
                    f"2-phase SIGKILL (0s imm + {SIGKILL_FLUSH_WAIT_S:.2f}s buf) survived 3 boots ({b1_boot_ms:.0f}/{b2_boot_ms:.0f}/{b3_boot_ms:.0f}ms)",
                    serial_text="\n---\n".join(prior_serials),
                    qemu_cmd=vm.cmd,
                )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "sigkill_powercut_durability", t0, exc, vm=vm, fallback_cmd=last_cmd, prior_serials=prior_serials
        )


def test_ab_erofs_rollback(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Verify live 3-boot A/B EROFS update trial failure and automatic rollback to healthy Slot A."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    prior_serials: list[str] = []
    last_cmd = snapshot.base_qemu_cmd
    try:
        with tempfile.TemporaryDirectory(prefix="kest-t2-ab-", dir="/tmp") as td:
            td_path = Path(td)
            data_img = create_ext4_image(td_path / "data.ext4")
            slot_a_img, slot_a_sha = create_erofs_image(
                td_path / "slot_a.erofs",
                {"etc/slot-id": b"slot-a-v1\n", "etc/release-slot": b"A\n"},
            )
            slot_b_img, slot_b_sha = create_erofs_image(
                td_path / "slot_b.erofs",
                {"etc/slot-id": b"slot-b-v2\n", "etc/release-slot": b"B\n"},
            )
            if slot_a_sha == slot_b_sha:
                raise AssertionError(f"slot A and slot B EROFS hashes collided: {slot_a_sha}")
            if read_erofs_file(slot_a_img, "etc/slot-id") != b"slot-a-v1\n":
                raise AssertionError("slot_a.erofs missing expected etc/slot-id payload")
            if read_erofs_file(slot_b_img, "etc/slot-id") != b"slot-b-v2\n":
                raise AssertionError("slot_b.erofs missing expected etc/slot-id payload")

            extra_args = (
                virtio_blk_args(data_img, drive_id="data0")
                + virtio_blk_args(slot_a_img, drive_id="sysa", readonly=True)
                + virtio_blk_args(slot_b_img, drive_id="sysb", readonly=True)
            )
            base_append = "KEST_DATA_DEV=/dev/vda KEST_SYSTEM_DEV_A=/dev/vdb KEST_SYSTEM_DEV_B=/dev/vdc"

            # Boot 1: initialize Slot A healthy, stage Slot B (real SHA-256), activate 1 trial boot, clean poweroff.
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=base_append,
                extra_args=extra_args,
                prefix="kest-ab-b1-",
            ) as booted:
                vm, _ = booted
                last_cmd = vm.cmd
                _expect_status_persistent(vm)
                b1_logs = vm.send_and_collect_until("logs 20", "LOGS_END")
                if not any("mounted ro /dev/vdb" in ln for ln in b1_logs) or any(
                    "mounted ro /dev/vdc" in ln for ln in b1_logs
                ):
                    raise AssertionError(f"Boot 1 must mount ONLY Slot A EROFS (/dev/vdb): {b1_logs!r}")

                r_init = vm.send_and_expect(
                    f"store ab-init {slot_a_sha}",
                    lambda ln: ln.startswith("AB_INIT_OK ") or ln.startswith("ERR "),
                )
                if not r_init.startswith("AB_INIT_OK slot=a "):
                    raise AssertionError(f"ab-init failed: {r_init!r}")

                r_stage = vm.send_and_expect(
                    f"store ab-stage {slot_b_sha}",
                    lambda ln: ln.startswith("AB_STAGE_OK ") or ln.startswith("ERR "),
                )
                if not r_stage.startswith("AB_STAGE_OK slot=b "):
                    raise AssertionError(f"ab-stage failed: {r_stage!r}")

                r_act = vm.send_and_expect(
                    "store ab-activate 1",
                    lambda ln: ln.startswith("AB_ACTIVATE_OK ") or ln.startswith("ERR "),
                )
                if not r_act.startswith("AB_ACTIVATE_OK slot=b tries=1 "):
                    raise AssertionError(f"ab-activate failed: {r_act!r}")

                _poweroff_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
            vm = None

            # Boot 2: force trial health failure -> Slot B mounts (/dev/vdc) and stays unpromoted.
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=base_append + " KEST_FAIL_TRIAL_BOOT=1",
                extra_args=extra_args,
                prefix="kest-ab-b2-",
            ) as booted:
                vm, _ = booted
                last_cmd = vm.cmd
                st2 = _expect_status_persistent(vm)
                if "ab=trial:b:0" not in st2:
                    raise AssertionError(f"Boot 2 expected ab=trial:b:0, got: {st2!r}")

                store2 = vm.send_and_expect(
                    "store status",
                    lambda ln: ln.startswith("STORE_STATUS ") or ln.startswith("ERR "),
                )
                if "a=healthy:b=trial" not in store2:
                    raise AssertionError(f"Boot 2 expected a=healthy:b=trial (unpromoted), got: {store2!r}")
                b2_logs = vm.send_and_collect_until("logs 20", "LOGS_END")
                if not any("mounted ro /dev/vdc" in ln for ln in b2_logs) or any(
                    "mounted ro /dev/vdb" in ln for ln in b2_logs
                ):
                    raise AssertionError(f"Boot 2 must mount ONLY trial Slot B EROFS (/dev/vdc): {b2_logs!r}")

                _poweroff_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
            vm = None

            # Boot 3: exhausted trial automatically rolls back to healthy Slot A (/dev/vdb) and marks Slot B bad.
            with tier2.boot_fresh_kvm_vm(
                snapshot.base_qemu_cmd,
                slot_pool,
                extra_append=base_append,
                extra_args=extra_args,
                prefix="kest-ab-b3-",
            ) as booted:
                vm, _ = booted
                last_cmd = vm.cmd
                st3 = _expect_status_persistent(vm)
                if "ab=rollback:b->a" not in st3:
                    raise AssertionError(f"Boot 3 expected ab=rollback:b->a, got: {st3!r}")

                store3 = vm.send_and_expect(
                    "store status",
                    lambda ln: ln.startswith("STORE_STATUS ") or ln.startswith("ERR "),
                )
                if "active=a:trial=none" not in store3 or "a=healthy:b=bad" not in store3:
                    raise AssertionError(
                        f"Boot 3 expected active=a:trial=none and a=healthy:b=bad, got: {store3!r}"
                    )
                b3_logs = vm.send_and_collect_until("logs 20", "LOGS_END")
                if not any("mounted ro /dev/vdb" in ln for ln in b3_logs) or any(
                    "mounted ro /dev/vdc" in ln for ln in b3_logs
                ):
                    raise AssertionError(f"Boot 3 must remount ONLY fallback Slot A EROFS (/dev/vdb): {b3_logs!r}")

                _poweroff_and_wait(vm, timeout_s=5.0)
                prior_serials.append(vm.serial.transcript())
                vm_cmd = vm.cmd
            vm = None

            # Confirm staged Slot B digest persisted in ext4 and ext4 was cleanly unmounted after Boot 3.
            assert_ext4_clean_unmounted(data_img)
            staged_bytes = read_ext4_file_debugfs(data_img, "store/slot-img.b")
            if staged_bytes != slot_b_sha.encode("ascii"):
                raise AssertionError(
                    f"staged Slot B payload mismatch in store/slot-img.b: expected {slot_b_sha!r}, got {staged_bytes!r}"
                )

            return tier2.KvmTestResult(
                "ab_erofs_rollback",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                0.0,
                f"3-boot EROFS A/B trial failure rolled back b->a (slot_a={slot_a_sha[:8]} != slot_b={slot_b_sha[:8]}, b=bad)",
                serial_text="\n---\n".join(prior_serials),
                qemu_cmd=vm_cmd,
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "ab_erofs_rollback", t0, exc, vm=vm, fallback_cmd=last_cmd, prior_serials=prior_serials
        )


def test_sandbox_escape_negative(
    snapshot: tier2.SnapshotInfo, slot_pool: tier2.MemorySlotPool
) -> tier2.KvmTestResult:
    """Run live Landlock/seccomp/namespace sandbox probes AND live unsandboxed control (Law 5)."""
    import tier2

    t0 = time.perf_counter()
    vm: tier2.ForkedVm | None = None
    try:
        with tier2.fork_vm_from_snapshot(snapshot, slot_pool) as vm:
            sandboxed = vm.send_and_expect(
                "sandbox-check",
                lambda ln: ln.startswith("SANDBOX_OK ") or ln.startswith("SANDBOX_FAIL ") or ln.startswith("ERR "),
                timeout_s=8.0,
            )
            if sandboxed != "SANDBOX_OK 9/9":
                raise AssertionError(f"sandboxed escape probe failed: expected 'SANDBOX_OK 9/9', got {sandboxed!r}")

            # Law 5 live planted-violation control: unsandboxed child MUST escape all 8 restricted probes!
            unsandboxed = vm.send_and_expect(
                "sandbox-check --unsandboxed",
                lambda ln: ln.startswith("SANDBOX_OK ") or ln.startswith("SANDBOX_FAIL ") or ln.startswith("ERR "),
                timeout_s=8.0,
            )
            expected_ctrl = "SANDBOX_FAIL 1/9 escaped=8 inconclusive=0"
            if not unsandboxed.startswith(expected_ctrl):
                raise AssertionError(
                    f"unsandboxed control mismatch: expected prefix {expected_ctrl!r}, got {unsandboxed!r}"
                )

            vm.finalize_and_check_health()
            return tier2.KvmTestResult(
                "sandbox_escape_negative",
                True,
                round((time.perf_counter() - t0) * 1000.0, 2),
                vm.restore_ms,
                f"sandboxed={sandboxed}, unsandboxed control={expected_ctrl} (slot {vm.slot_id})",
                serial_text=vm.serial.transcript(),
                qemu_cmd=vm.cmd,
            )
    except BaseException as exc:
        return tier2._failure_from_exc(
            "sandbox_escape_negative", t0, exc, vm=vm, fallback_cmd=snapshot.base_qemu_cmd
        )


PHASE1_KVM_TESTS: list[tuple[str, Callable[[tier2.SnapshotInfo, tier2.MemorySlotPool], tier2.KvmTestResult]]] = [
    ("shell_boot_and_acpi_poweroff", test_shell_boot_and_acpi_poweroff),
    ("sigkill_powercut_durability", test_sigkill_powercut_durability),
    ("ab_erofs_rollback", test_ab_erofs_rollback),
    ("sandbox_escape_negative", test_sandbox_escape_negative),
]
