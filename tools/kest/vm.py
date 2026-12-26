"""Serial console shared by Kest builds and tests."""
from pathlib import Path
from secrets import token_hex
import sys

try:
    import pexpect
except ImportError:
    sys.exit("Install the Python pexpect package to build or test Kest")

CACHE = Path(".cache/kest")


def login(vm):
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


def run(log, argv, command):
    """Stream a guest command's output and check its status and VM shutdown."""
    def fail(reason, output="", *, code=1):
        # Startup and shutdown output goes only to the log on success.
        tail = output.replace("\r", "").rstrip().splitlines()[-10:]
        print(*tail, f"{reason}. See {log.name}", sep="\n", file=sys.stderr)
        sys.exit(code)

    # A test's captured output can itself contain a status line.
    marker = f"KEST_EXIT_{token_hex(8)}="
    status = None
    try:
        with pexpect.spawn(argv[0], argv[1:], timeout=120,
                           encoding="utf-8", codec_errors="replace") as vm:
            vm.logfile_read = log
            login(vm)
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
    if error := shutdown_error(vm.before):
        fail(error, vm.before)
    # A larger exit status can wrap to zero when passed to the host shell.
    if len(status) > 3 or (exit_code := int(status)) > 255:
        fail("Invalid guest status")
    if exit_code:
        fail(f"Guest command exited with status {exit_code}", code=exit_code)
