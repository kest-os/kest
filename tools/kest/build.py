"""Build the working tree in FreeBSD and boot the result before publishing it."""
import fcntl
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

from vm import CACHE, run


def snapshot(tmp, target):
    """Return the snapshot's start marker for publication after a verified boot."""
    # An edit made during a build can predate the object built from the old
    # source. Count changes since the snapshot started, even on a coarse clock.
    stamp = tmp / f"{target}.stamp"
    stamp.touch()
    # A full build also updates the kernel. A kernel build leaves userland alone.
    stamps = {CACHE / "full.stamp", CACHE / stamp.name}
    since_ns = max((p.stat().st_mtime_ns for p in stamps if p.is_file()), default=0)
    archive(tmp, since_ns)
    return stamp


def archive(tmp, since_ns=0):
    paths = subprocess.check_output([
        "git", "ls-files", "-z", "--cached", "--others", "--exclude-standard",
    ]).split(b"\0")
    # Put the guest script first so tar -q can read it before mounting /work.
    script = b"tools/kest/build.sh"
    changed, unchanged = [script], []
    for path in paths:
        if not path or path == script:
            continue
        try:
            # Linux updates ctime even when an editor preserves mtime.
            ctime_ns = os.lstat(path).st_ctime_ns
        except (FileNotFoundError, NotADirectoryError):
            continue
        if ctime_ns >= since_ns:
            changed.append(path)
        else:
            unchanged.append(path)

    def tar(files, *options):
        subprocess.run(
            ["tar", *options, "-f", tmp / "src.tar", "--no-recursion", "--null", "-T", "-"],
            input=b"\0".join(files) + b"\0", check=True,
        )

    tar(changed, "--create", "--mtime=now")
    if unchanged:
        tar(unchanged, "--append")


def guest(log, argv, command):
    """Run one serial session and return the kernel digest printed by sha256."""
    digest = None
    for line in run(log, argv, command):
        if re.fullmatch("[0-9a-f]{64}", line):
            digest = line
            print(f"Kernel SHA-256 {digest}")
        else:
            print(line)
    if not digest:
        sys.exit(f"Missing kernel digest. See {log.name}")
    return digest


def blank_disk(path, gib):
    with path.open("xb") as disk:
        disk.truncate(gib << 30)


def builder(image, firmware, jobs, tmp, *args):
    """Boot a disposable FreeBSD image with the source archive attached read-only."""
    argv = [
        "qemu-system-x86_64", "-accel", "kvm", "-cpu", "host", "-smp", str(jobs),
        "-m", f"{jobs + 2}G", "-bios", firmware, "-smbios", "type=1,product=KestBuilder",
        "-display", "none", "-vga", "none", "-nic", "none", "-no-reboot",
        "-monitor", "none", "-serial", "stdio",
        "-drive", f"file=file:{image.replace(',', ',,')},format=qcow2,if=virtio,snapshot=on",
        "-drive", f"file={tmp}/src.tar,format=raw,if=virtio,readonly=on",
    ]
    command = ("cd /tmp && tar -xqf /dev/vtbd1 tools/kest/build.sh && "
               "sh tools/kest/build.sh " + shlex.join(args))
    return argv, command


def build(image, firmware, target, jobs, tmp, log):
    work = CACHE / "work.raw"
    disk = tmp / "system.raw"
    if target == "kernel":
        mode = "kernel"
        subprocess.run(["cp", "--reflink=auto", CACHE / "system.raw", disk], check=True)
    else:
        if not work.exists():
            blank_disk(work, 64)
            # No object can predate a new disk. Keep this baseline so a
            # retry can reuse work completed before the first build failed.
            baseline = CACHE / "full.stamp"
            if not baseline.exists():
                baseline.touch(exist_ok=False)
        # An interrupted first boot may have left the sparse disk unwritten.
        mode = "new" if work.stat().st_blocks == 0 else "reuse"
        blank_disk(disk, 12)
    blank_disk(tmp / "swap.raw", 12)

    print("Archiving working tree")
    stamp = snapshot(tmp, target)
    print(f"Building with {jobs} CPUs and {jobs + 2} GiB of RAM")
    argv, command = builder(image, firmware, jobs, tmp, mode)
    argv += [
        "-drive", f"file={work},format=raw,if=virtio,cache=none",
        "-drive", f"file={disk},format=raw,if=virtio,cache=none",
        "-drive", f"file={tmp}/swap.raw,format=raw,if=virtio,cache=none",
    ]
    installed = guest(log, argv, command)
    print("Booting the new disk")
    booted = guest(log, ["./kest", "run", str(disk)],
                   "uname -a && mount | grep -F '/dev/gpt/kestroot on / (ufs,' "
                   "&& sha256 -q /boot/kernel/kernel")
    if booted != installed:
        sys.exit("The booted kernel does not match the installed kernel")
    stamp.replace(CACHE / stamp.name)
    disk.replace(CACHE / "system.raw")
    print("Boot with ./kest run .cache/kest/system.raw")


def main(image, firmware, target):
    # Budget one GiB per job, two more for FreeBSD and four for the host.
    ram = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") >> 30
    default = min(16, os.cpu_count() or 1, max(1, ram - 6))
    jobs = int(os.environ.get("JOBS", default))

    CACHE.mkdir(parents=True, exist_ok=True)
    with (CACHE / "lock").open("w") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            sys.exit("A build is already running in this checkout")
        with TemporaryDirectory(dir=CACHE) as tmp, (CACHE / "build.log").open("w") as log:
            build(image, firmware, target, jobs, CACHE / Path(tmp).name, log)


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
