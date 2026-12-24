"""Build the working tree in FreeBSD and boot the result before publishing it."""
import fcntl
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

try:
    import pexpect
except ImportError:
    sys.exit("Install the Python pexpect package to run ./kest build")

CACHE = Path(".cache/kest")


def snapshot(archive):
    paths = subprocess.check_output([
        "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
    ]).split(b"\0")
    # Put the guest script first so tar -q can read it before mounting /work.
    script = b"tools/kest/build.sh"
    files = [script] + [p for p in paths if p != script and os.path.lexists(p)]
    subprocess.run(
        ["tar", "-cf", archive, "--no-recursion", "--null", "-T", "-"],
        input=b"\0".join(files) + b"\0", check=True,
    )


def guest(log, argv, command):
    """Run one serial session and return the kernel digest printed by sha256."""
    digest = None
    success = False
    with pexpect.spawn(argv[0], argv[1:], timeout=120,
                       encoding="utf-8", codec_errors="replace") as vm:
        vm.logfile_read = log
        if vm.expect(["Autoboot in", "login:"]) == 0:
            vm.send("\r")
            vm.expect("login:")
        vm.send("root\r")
        vm.expect("# ")
        vm.send("set +o emacs; stty -echo\r")
        vm.expect("# ")
        vm.send(command + "; echo KEST_EXIT=$?; poweroff\r")
        vm.timeout = 3600
        for raw in vm:
            line = raw.strip()
            if line.startswith("KEST_EXIT="):
                success = line == "KEST_EXIT=0"
                vm.expect(pexpect.EOF, timeout=120)
                break
            if re.fullmatch("[0-9a-f]{64}", line):
                digest = line
                print(f"Kernel SHA-256 {digest}")
            else:
                print(line)
    if not success or vm.exitstatus != 0 or not digest:
        sys.exit("VM check failed. See .cache/kest/build.log")
    return digest


def blank_disk(path, gib):
    with path.open("xb") as disk:
        disk.truncate(gib << 30)


def build(image, firmware, target, jobs, tmp, log):
    work = CACHE / "work.raw"
    disk = tmp / "system.raw"
    if target == "kernel":
        mode = "kernel"
        subprocess.run(["cp", "--reflink=auto", CACHE / "system.raw", disk], check=True)
    else:
        if not work.exists():
            blank_disk(work, 64)
        # An interrupted first boot may have left the sparse disk unwritten.
        mode = "new" if work.stat().st_blocks == 0 else "reuse"
        blank_disk(disk, 12)
    blank_disk(tmp / "swap.raw", 12)

    print("Archiving working tree")
    snapshot(tmp / "src.tar")
    print(f"Building with {jobs} CPUs and {jobs + 2} GiB of RAM")
    builder = [
        "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-smp", str(jobs),
        "-m", f"{jobs + 2}G", "-bios", firmware, "-smbios", "type=1,product=KestBuilder",
        "-display", "none", "-vga", "none", "-nic", "none", "-no-reboot",
        "-monitor", "none", "-serial", "stdio",
        "-drive", f"file=file:{image.replace(',', ',,')},format=qcow2,if=virtio,snapshot=on",
        "-drive", f"file={tmp}/src.tar,format=raw,if=virtio,readonly=on",
        "-drive", f"file={work},format=raw,if=virtio,cache=none",
        "-drive", f"file={disk},format=raw,if=virtio,cache=none",
        "-drive", f"file={tmp}/swap.raw,format=raw,if=virtio,cache=none",
    ]
    installed = guest(log, builder,
                      "cd /tmp && tar -xqf /dev/vtbd1 tools/kest/build.sh && "
                      f"sh tools/kest/build.sh {mode}")
    print("Booting the new disk")
    booted = guest(log, ["./kest", "run", str(disk)],
                   "uname -a && mount | grep -F '/dev/gpt/kestroot on / (ufs,' "
                   "&& sha256 -q /boot/kernel/kernel")
    if booted != installed:
        sys.exit("The booted kernel does not match the installed kernel")
    disk.replace(CACHE / "system.raw")
    print("Boot with ./kest run .cache/kest/system.raw")


def main(image, firmware, target):
    # Budget one GiB per job, two more for FreeBSD and four for the host.
    ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") >> 30
    default = min(16, os.cpu_count() or 1, max(1, ram - 6))
    jobs = os.environ.get("JOBS", str(default))
    if not jobs.isdecimal() or int(jobs) < 1:
        sys.exit("JOBS must be a positive integer")

    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("A build is already running in this checkout")
        with TemporaryDirectory(dir=CACHE) as tmp, (CACHE / "build.log").open("w") as log:
            build(image, firmware, target, int(jobs), CACHE / Path(tmp).name, log)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (pexpect.EOF, pexpect.TIMEOUT):
        sys.exit("Lost the VM console. See .cache/kest/build.log")
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
