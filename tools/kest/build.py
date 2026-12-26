"""Build the working tree in FreeBSD and boot the result before publishing it."""
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

from vm import CACHE, run


def snapshot(tmp, target, *, new=False):
    """Return the snapshot's start marker for publication after a verified boot."""
    # An edit made during a build can predate the object built from the old
    # source. Count changes since the snapshot started, even on a coarse clock.
    stamp = tmp / f"{target}.stamp"
    stamp.touch()

    def verified(name):
        path = CACHE / f"{name}.stamp"
        return path.stat().st_mtime_ns if path.exists() else 0

    full = verified("full")
    last = max(full, verified("kernel"))
    since = last if target == "kernel" else full

    # Moving a directory preserves its files' change times. Track the parent
    # of each file by device and inode, even if an ancestor was renamed.
    history = CACHE / "directories.json"
    previous = json.loads(history.read_bytes()) if not new and history.exists() else {}
    current = {}

    def changed(path, ctime_ns):
        directory = os.fsdecode(os.path.dirname(path)) or "."
        if directory not in current:
            st = os.stat(directory)
            identity = [st.st_dev, st.st_ino]
            entry = previous.get(directory)
            # The most recent verified build may still have objects for
            # the old directory. A new object disk has none.
            if not entry or entry[:2] != identity:
                entry = identity + [0 if new else last]
            current[directory] = entry
        return max(ctime_ns, current[directory][2]) >= since

    archive(tmp, changed)
    # A failed make can still update objects. Record this attempt before
    # booting so restoring the original directory also triggers a rebuild.
    record = tmp / history.name
    record.write_text(json.dumps(current))
    record.replace(history)
    return stamp


def archive(tmp, refresh=None):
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
            fresh = refresh is None or refresh(path, ctime_ns)
        except (FileNotFoundError, NotADirectoryError):
            continue
        if fresh:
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
    """Run one serial session and return (build_id, sha256) for the kernel."""
    build_id = digest = None
    for line in run(log, argv, command):
        print(line)
        if m := re.fullmatch(r"Kernel build-id ([0-9a-f]{40})", line):
            build_id = m.group(1)
        elif m := re.fullmatch(r"Kernel SHA-256 ([0-9a-f]{64})", line):
            digest = m.group(1)
    if not build_id or not digest:
        sys.exit(f"Missing kernel identity. See {log.name}")
    return build_id, digest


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
            blank_disk(work, 16)
            # No object can predate a new disk. Keep this baseline so a
            # retry can reuse work completed before the first build failed.
            baseline = CACHE / "full.stamp"
            if not baseline.exists():
                baseline.touch(exist_ok=False)
        # An interrupted first boot may have left the sparse disk unwritten.
        mode = "new" if work.stat().st_blocks == 0 else "reuse"
        blank_disk(disk, 4)
    blank_disk(tmp / "swap.raw", 4)

    print("Archiving working tree")
    stamp = snapshot(tmp, target, new=(mode == "new"))
    print(f"Building with {jobs} CPUs and {jobs + 2} GiB of RAM")
    argv, command = builder(image, firmware, jobs, tmp, mode)
    argv += [
        "-drive", f"file={work},format=raw,if=virtio,cache=none",
        "-drive", f"file={disk},format=raw,if=virtio,cache=none",
        "-drive", f"file={tmp}/swap.raw,format=raw,if=virtio,cache=none",
    ]
    installed = guest(log, argv, command)
    print("Booting the new disk")
    booted = guest(
        log, ["./kest", "run", str(disk)],
        "uname -a && mount | grep -F '/dev/gpt/kestroot on / (ufs,' "
        "&& printf 'Kernel build-id %s\\nKernel SHA-256 %s\\n' "
        '"$(sysctl -n kern.build_id)" "$(sha256 -q /boot/kernel/kernel)"',
    )
    if booted != installed:
        sys.exit("The booted kernel does not match the installed kernel")
    disk.replace(CACHE / "system.raw")
    stamp.replace(CACHE / stamp.name)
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
