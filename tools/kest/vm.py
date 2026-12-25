"""Serial console shared by Kest builds and tests."""
from pathlib import Path
from secrets import token_hex
import sys

try:
    import pexpect
except ImportError:
    sys.exit("Install the Python pexpect package to build or test Kest")

CACHE = Path(".cache/kest")


def run(log, argv, command):
    """Stream a guest command's output and check its status and VM shutdown."""
    def fail(reason, output=""):
        # Startup and shutdown output goes only to the log on success.
        tail = output.replace("\r", "").rstrip().splitlines()[-10:]
        sys.exit("\n".join([*tail, f"{reason}. See {log.name}"]))

    # A test's captured output can itself contain a status line.
    marker = f"KEST_EXIT_{token_hex(8)}="
    status = None
    try:
        with pexpect.spawn(argv[0], argv[1:], timeout=120,
                           encoding="utf-8", codec_errors="replace") as vm:
            vm.logfile_read = log
            if vm.expect(["Autoboot in", "login:"]) == 0:
                vm.send("\r")
                vm.expect("login:")
            vm.send("root\r")
            # FreeBSD's resizewin asks for the cursor position at the bottom
            # right. Report the console size instead of waiting for a timeout.
            if vm.expect_exact(["\x1b[6n", "# "]) == 0:
                vm.send("\x1b[24;80R")
                vm.expect_exact("# ")
            vm.send("set +o emacs; stty -echo -icanon\r")
            vm.expect("# ")
            script = f"{command}; echo {marker}$?\r"
            # A single long write can overrun the guest's serial input buffer.
            for offset in range(0, len(script), 64):
                vm.send(script[offset:offset + 64])
            vm.timeout = 3600
            for raw in vm:
                line = raw.rstrip("\r\n")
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
    except pexpect.EOF:
        fail("VM console closed unexpectedly", vm.before)
    except pexpect.TIMEOUT:
        fail("VM console timed out", vm.before)
    if vm.signalstatus is not None:
        fail(f"VM stopped by signal {vm.signalstatus}")
    if vm.exitstatus != 0:
        fail(f"VM exited with status {vm.exitstatus}")
    if status is None:
        fail("VM exited before reporting the command status")
    # QEMU can also exit successfully on an unexpected reset.
    if "panic:" in vm.before:
        fail("Guest panicked during shutdown", vm.before)
    shutdown, reboot, _ = vm.before.rpartition("Rebooting...")
    if not reboot:
        fail("Guest did not reboot cleanly", vm.before)
    # bufshutdown() reports either an immediate sync or a final sync after
    # waiting for writes. FreeBSD can still reboot if it gives up on buffers.
    synced = "All buffers synced." in shutdown or "Final sync complete" in shutdown
    if not synced or "Giving up on " in shutdown:
        fail("Guest did not sync disks", vm.before)
    if status != "0":
        fail(f"Guest command exited with status {status}")
