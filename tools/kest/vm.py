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
    # A test's captured output can itself contain a status line.
    marker = f"KEST_EXIT_{token_hex(8)}="
    success = False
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
            # A single long write can overrun the guest's serial input buffer.
            script = f"{command}; echo {marker}$?; poweroff\r"
            for offset in range(0, len(script), 64):
                vm.send(script[offset:offset + 64])
            vm.timeout = 3600
            for raw in vm:
                line = raw.rstrip("\r\n")
                if line.startswith(marker):
                    success = line == marker + "0"
                    vm.expect(pexpect.EOF, timeout=120)
                    break
                yield line
    except (pexpect.EOF, pexpect.TIMEOUT):
        sys.exit(f"Lost the VM console. See {log.name}")
    if not success or vm.exitstatus != 0:
        sys.exit(f"VM check failed. See {log.name}")
