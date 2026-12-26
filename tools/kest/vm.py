"""Serial console shared by Kest builds and tests."""
from collections import deque
from pathlib import Path
from secrets import token_hex
import sys
import time

try:
    import pexpect
except ImportError:
    sys.exit("Install the Python pexpect package to build or test Kest")

CACHE = Path(".cache/kest")
PANIC_GRACE_TIMEOUT = 15
_DDB_BANNERS = ("KDB: enter:", "Stopped at", "Breakpoint at", "Watchpoint at")


class _EnteredDDB(Exception):
    def __init__(self, output):
        self.output = output


def login(vm):
    match = vm.expect(["Autoboot in", "login:", "db> "])
    if match == 0:
        vm.send("\r")
        match = vm.expect(["login:", "db> "]) + 1
    if match == 2:
        raise _EnteredDDB(vm.before + "db> ")
    vm.send("root\r")
    # FreeBSD's resizewin asks for the cursor position at the bottom
    # right. Report the console size instead of waiting for a timeout.
    if vm.expect_exact(["\x1b[6n", "# "]) == 0:
        vm.send("\x1b[24;80R")
        vm.expect_exact("# ")
    vm.send("set +o emacs; stty -echo -icanon\r")
    vm.expect("# ")


def shutdown_error(output):
    """Check only the console text after the command's exit status."""
    # QEMU can also exit successfully on an unexpected reset.
    if "panic:" in output:
        return "Guest panicked during shutdown"
    shutdown, reboot, _ = output.rpartition("Rebooting...")
    if not reboot:
        return "Guest did not reboot cleanly"
    # bufshutdown() reports either an immediate sync or a final sync after
    # waiting for writes. FreeBSD can still reboot if it gives up on buffers.
    synced = "All buffers synced." in shutdown or "Final sync complete" in shutdown
    if not synced or "Giving up on " in shutdown:
        return "Guest did not sync disks"
    return None


def _has_kernel_panic(output):
    return ("KDB: stack backtrace:" in output
            or ("panic:" in output and ("cpuid = " in output or "KDB: enter:" in output)))


def _panic_tail(output):
    """Preserve the full panic and stack backtrace when present, else last 10 lines."""
    lines = output.replace("\r", "").rstrip().splitlines()
    for i in range(len(lines) - 1, -1, -1):
        if "panic:" in lines[i]:
            return lines[i:][-40:]
    return lines[-10:]


def run(log, argv, command):
    """Stream a guest command's output and check its status and VM shutdown."""
    def fail(reason, output="", *, code=1, panic=False):
        # Startup and shutdown output goes only to the log on success.
        tail = _panic_tail(output) if panic else output.replace("\r", "").rstrip().splitlines()[-10:]
        print(*tail, f"{reason}. See {log.name}", sep="\n", file=sys.stderr)
        sys.exit(code)

    # A test's captured output can itself contain a status line.
    marker = f"KEST_EXIT_{token_hex(8)}="
    status = None
    panicked = False
    panic_deadline = None
    recent = deque(maxlen=40)
    try:
        with pexpect.spawn(argv[0], argv[1:], timeout=120,
                           encoding="utf-8", codec_errors="replace") as vm:
            vm.logfile_read = log
            login(vm)
            script = f"{command}; echo {marker}$?\r"
            # A single long write can overrun the guest's serial input buffer.
            for offset in range(0, len(script), 64):
                vm.send(script[offset:offset + 64])
            partial = ""
            while True:
                if panic_deadline is not None:
                    timeout = panic_deadline - time.monotonic()
                    if timeout <= 0:
                        raise pexpect.TIMEOUT("panic grace deadline exceeded")
                else:
                    timeout = 3600
                match = vm.expect_exact(["\n", "db> ", pexpect.EOF], timeout=timeout)
                if match == 1:
                    chunk = partial + vm.before
                    prior = "\n".join(recent)
                    if not chunk.strip("\r") and (
                        _has_kernel_panic(prior)
                        or any(l.startswith(_DDB_BANNERS) for l in recent)
                    ):
                        raise _EnteredDDB(prior + "\ndb> ")
                    partial = chunk + "db> "
                    continue
                line = (partial + (vm.before or "")).rstrip("\r")
                partial = ""
                if match == 2:
                    if line:
                        recent.append(line)
                        yield line
                    break
                recent.append(line)
                if panic_deadline is None and _has_kernel_panic("\n".join(recent)):
                    # Enforce one monotonic deadline even if a panicked guest keeps logging.
                    panicked = True
                    panic_deadline = time.monotonic() + PANIC_GRACE_TIMEOUT
                # A command can leave output on the same line as its status.
                prefix, found, code = line.partition(marker)
                if found and code.isdecimal():
                    if prefix:
                        yield prefix
                    status = code
                    # Shutdown can discard queued serial output. Wait for
                    # the status first. Both launchers exit on reboot after
                    # disk sync, without FreeBSD's five-second poweroff wait.
                    vm.send("shutdown -r now\r")
                    vm.expect(pexpect.EOF, timeout=120)
                    break
                yield line
    except _EnteredDDB as ddb:
        fail("Guest entered kernel debugger (DDB)", ddb.output, panic=True)
    except pexpect.EOF:
        combined = "\n".join(recent) + "\n" + (vm.before or "")
        if _has_kernel_panic(combined):
            fail("Guest panicked", combined, panic=True)
        fail("VM console closed unexpectedly", vm.before or "")
    except pexpect.TIMEOUT:
        combined = "\n".join(recent) + "\n" + (vm.before or "")
        if panicked or _has_kernel_panic(combined):
            fail("Guest panicked (stalled before reboot)", combined, panic=True)
        fail("VM console timed out", combined)
    if vm.signalstatus is not None:
        fail(f"VM stopped by signal {vm.signalstatus}")
    if vm.exitstatus != 0:
        fail(f"VM exited with status {vm.exitstatus}")
    if status is None:
        combined = "\n".join(recent) + "\n" + (vm.before or "")
        if _has_kernel_panic(combined):
            fail("Guest panicked", combined, panic=True)
        fail("VM exited before reporting the command status")
    if error := shutdown_error(vm.before):
        fail(error, vm.before, panic="panic:" in vm.before)
    # A larger exit status can wrap to zero when passed to the host shell.
    if len(status) > 3 or (exit_code := int(status)) > 255:
        fail("Invalid guest status")
    if exit_code:
        fail(f"Guest command exited with status {exit_code}", code=exit_code)
