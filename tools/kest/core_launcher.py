#!/usr/bin/env python3
"""Start Kest Core 0.1 on x86-64 Linux/KVM."""

import argparse
import fcntl
import hashlib
import json
import os
import platform
import secrets
import select
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import termios
import time
import tty
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PAYLOAD = ROOT / "boot"
SEED = PAYLOAD / "blank.ext4"
PROMPT = b"kest $ "


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def sha256_stream(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def qemu_escape(value):
    return str(value).replace(",", ",,")


def preflight():
    sums = json.loads((ROOT / "checksums.json").read_text(encoding="utf-8"))
    required = {
        "kest",
        "boot/vmlinuz",
        "boot/initrd",
        "boot/qemu.json",
        "boot/blank.ext4",
        "boot/system.erofs",
        "boot/network.json",
        "boot/core.json",
    }
    check(
        isinstance(sums, dict) and required.issubset(sums),
        "Incomplete checksums. Extract a fresh copy.",
    )
    root_resolved = ROOT.resolve()
    for name, expected in sums.items():
        check(
            isinstance(name, str) and not Path(name).is_absolute() and ".." not in Path(name).parts,
            f"Invalid checksum path: {name!r}",
        )
        path = ROOT / name
        check(
            not path.is_symlink()
            and path.is_file()
            and path.resolve().is_relative_to(root_resolved)
            and sha256_stream(path) == expected,
            f"{name} is missing or damaged. Extract a fresh copy of the release.",
        )
    check(
        platform.system() == "Linux" and platform.machine() == "x86_64",
        "Kest Core 0.1 requires an x86-64 Linux host.",
    )
    binary = shutil.which("qemu-system-x86_64")
    check(binary, "Install QEMU with qemu-system-x86_64 and PC firmware.")
    try:
        with open("/dev/kvm", "r+b", buffering=0) as kvm:
            check(fcntl.ioctl(kvm, 0xAE00) == 12, "Unsupported KVM API.")
    except OSError as exc:
        raise RuntimeError(
            "KVM unavailable. Check virtualization and access to /dev/kvm."
        ) from exc
    return str(Path(binary).resolve())


def header(path):
    with path.open("rb") as disk:
        disk.seek(1024)
        return disk.read(128)


def validate(disk):
    check(
        not disk.is_symlink()
        and disk.is_file()
        and disk.stat().st_size == SEED.stat().st_size,
        f"Unexpected home disk at {disk}. Move it aside or use --fresh.",
    )
    # ext4 superblock magic (0xEF53), clean state (0x0001), no needs_recovery flag, matching UUID.
    key = header(disk)
    check(
        key[56:60] == b"\x53\xef\x01\x00"
        and not (key[96] & 4)
        and key[104:120] == header(SEED)[104:120],
        f"Incompatible or unclean home disk at {disk}. Keep it for recovery and use --fresh.",
    )


def disk_identity(path):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    return (st.st_dev, st.st_ino)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def remember_home(marker):
    if disk_identity(marker) is not None:
        return
    marker.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".core-0.1.saved.", dir=str(marker.parent))
    try:
        os.fchmod(fd, 0o600)
        os.write(fd, b"1\n")
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_name, marker)
    sync_dir(marker.parent)


def qmp_powerdown(qmp_path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as qmp:
            qmp.settimeout(3.0)
            qmp.connect(str(qmp_path))
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"qmp_capabilities"}\n')
            qmp.recv(4096)
            qmp.sendall(b'{"execute":"system_powerdown"}\n')
            qmp.recv(4096)
    except OSError:
        pass


def batch(serial, proc, command):
    token = secrets.token_hex(12)
    begin = b"\x1e" + token.encode() + b"="
    end = b"\x1e" + token.encode() + b":"
    script = (
        f"printf '\\036{token}='; /bin/bash --noprofile --norc -c "
        + shlex.quote(command)
        + f" </dev/null; printf '\\036{token}:%d\\n' \"$?\""
    )
    serial.sendall(script.encode() + b"\n")
    serial.settimeout(300)
    buf = b""
    started = False
    while True:
        chunk = serial.recv(8192)
        if not chunk:
            # Wait cleanly for QEMU exit (e.g., when the command invoked `kest poweroff`
            # and closed the serial socket slightly before QEMU terminated).
            try:
                rc = proc.wait(timeout=12.0)
            except subprocess.TimeoutExpired:
                raise RuntimeError("Guest disconnected during command.") from None
            if rc == 0:
                if started and buf:
                    sys.stdout.buffer.write(buf)
                    sys.stdout.buffer.flush()
                return 0
            raise RuntimeError(f"Guest disconnected during command (rc={rc}).")
        buf += chunk
        if not started:
            if begin not in buf:
                buf = buf[-len(begin) :]
                continue
            buf = buf.split(begin, 1)[1]
            started = True
        if end in buf:
            output, result = buf.split(end, 1)
            if b"\n" not in result:
                continue
            sys.stdout.buffer.write(output)
            sys.stdout.buffer.flush()
            return int(result.splitlines()[0])
        split = buf.rfind(end[:1])
        if split < 0 or not end.startswith(buf[split:]):
            split = len(buf)
        if split:
            sys.stdout.buffer.write(buf[:split])
            sys.stdout.buffer.flush()
            buf = buf[split:]


def relay(serial, proc, command, qmp_path):
    data = b""
    deadline = time.monotonic() + 15
    while PROMPT not in data:
        check(
            select.select([serial], [], [], max(0, deadline - time.monotonic()))[0],
            "Timed out starting the shell.",
        )
        chunk = serial.recv(4096)
        check(chunk, "Boot failed. " + data[-500:].decode(errors="replace"))
        data = (data + chunk)[-4096:]
    if b"Network unavailable" in data:
        print("Network unavailable. Continuing offline.", file=sys.stderr)
    if b"Profile damaged" in data:
        print("Damaged profile. Run `kest verify` or `kest install nano`.", file=sys.stderr)
    if command is not None:
        return batch(serial, proc, command)

    try:
        cols, rows = os.get_terminal_size(sys.stdout.fileno())
        if rows > 0 and cols > 0:
            serial.sendall(f" stty rows {rows} cols {cols}\n".encode())
            sync_deadline = time.monotonic() + 2.0
            drained = b""
            while PROMPT not in drained and time.monotonic() < sync_deadline:
                r, _, _ = select.select([serial], [], [], 0.2)
                if not r:
                    break
                c = serial.recv(4096)
                if not c:
                    break
                drained += c
    except OSError:
        pass

    sys.stdout.buffer.write(PROMPT)
    sys.stdout.buffer.flush()
    stdin_fd = sys.stdin.fileno()
    saved = termios.tcgetattr(stdin_fd)
    try:
        tty.setraw(stdin_fd)
        while True:
            r, _, _ = select.select([serial, stdin_fd], [], [], 0.25)
            if serial in r:
                chunk = serial.recv(4096)
                if not chunk:
                    break
                sys.stdout.buffer.write(chunk)
                sys.stdout.buffer.flush()
            if stdin_fd in r:
                keys = os.read(stdin_fd, 4096)
                if not keys:
                    break
                if b"\x1d" in keys:  # Ctrl+]
                    qmp_powerdown(qmp_path)
                    break
                serial.sendall(keys)
            if proc.poll() is not None:
                break
    finally:
        termios.tcsetattr(stdin_fd, termios.TCSADRAIN, saved)
        sys.stdout.buffer.write(b"\r\n")
        sys.stdout.buffer.flush()
    return 0


def boot(binary, disk, network, command):
    qemu_args = json.loads((PAYLOAD / "qemu.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="kest-run-") as td:
        td_path = Path(td)
        serial_sock = td_path / "serial.sock"
        qmp_sock = td_path / "qmp.sock"
        stderr_path = td_path / "qemu.stderr"
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(str(serial_sock))
        srv.listen(1)
        cmd = [
            binary,
            *qemu_args,
            *network,
            "-drive",
            f"file={qemu_escape(disk)},format=raw,if=none,id=data",
            "-device",
            "virtio-blk-pci,drive=data",
            "-chardev",
            f"socket,id=con,path={qemu_escape(serial_sock)}",
            "-serial",
            "chardev:con",
            "-qmp",
            f"unix:{qemu_escape(qmp_sock)},server=on,wait=off",
        ]
        with stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(
                cmd,
                cwd=PAYLOAD,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_file,
            )
        conn = None
        try:
            srv.settimeout(10.0)
            conn, _ = srv.accept()
            status = relay(conn, proc, command, qmp_sock)
            if proc.poll() is None:
                qmp_powerdown(qmp_sock)
                proc.wait(timeout=12.0)
            else:
                proc.wait(timeout=5.0)
            err_tail = stderr_path.read_text(encoding="utf-8", errors="replace").strip()[-500:]
            check(
                proc.returncode == 0,
                f"Guest exited unexpectedly (rc={proc.returncode}): {err_tail}",
            )
            validate(disk)
            return status
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError:
                    pass
            srv.close()
            if proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fresh", action="store_true", help="Start with an empty temporary home"
    )
    mode.add_argument(
        "--trial",
        action="store_true",
        help="Try this image on a copy of your saved home and discard changes",
    )
    parser.add_argument(
        "--offline", action="store_true", help="Omit the virtual network adapter"
    )
    parser.add_argument(
        "--exec",
        dest="command",
        metavar="COMMAND",
        help="Run one trusted shell command, save on clean shutdown and return its status",
    )
    args = parser.parse_args()
    binary = preflight()
    command = args.command
    if command is None:
        check(
            sys.stdin.isatty() and sys.stdout.isatty(),
            "Open a terminal or use --exec COMMAND.",
        )
        meta = json.loads((PAYLOAD / "core.json").read_text(encoding="utf-8"))
        version = meta["version"]
        label = (
            "temporary home"
            if args.fresh
            else "trial · changes discarded"
            if args.trial
            else "persistent home"
        )
        print(
            f"{version}  /  {'offline' if args.offline else 'online'}  /  {label}",
            flush=True,
        )
        print("kest help  ·  kest poweroff or Ctrl+] to save and power off", flush=True)
    else:
        check(
            len(command.encode()) <= 1024 and all(ch.isprintable() for ch in command),
            "Use a printable command of at most 1024 bytes.",
        )
    network = [] if args.offline else json.loads((PAYLOAD / "network.json").read_text(encoding="utf-8"))
    if args.fresh:
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "home.ext4"
            shutil.copyfile(SEED, work)
            work.chmod(0o600)
            status = boot(binary, work, network, command)
        if command is None:
            print("Powered off. Temporary home discarded.")
        return status

    base = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share")
    folder = base / "kest/core-0.1"
    disk = folder / "home.ext4"
    marker = folder.parent / "core-0.1.saved"
    missing = f"Missing saved home at {disk}. Restore it from backup or use --fresh for a disposable session."
    if disk_identity(folder) is None:
        check(disk_identity(marker) is None, missing)
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = folder / "session.lock"
    with lock_path.open("a+b") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("This home is already in use. Try --fresh.") from None
        # `marker` is written atomically only AFTER the first clean save of `home.ext4`,
        # so an aborted first boot or concurrent launch never locks out a fresh user.
        original = disk_identity(disk)
        if original is None:
            check(disk_identity(marker) is None, missing)
            check(not args.trial, "No saved home to try. Use --fresh.")
            source = SEED
        else:
            source = disk
        validate(source)
        if original is not None and not args.trial:
            remember_home(marker)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            work = Path(tmp) / "home.ext4"
            shutil.copyfile(source, work)
            work.chmod(0o600)
            status = boot(binary, work, network, command)
            if not args.trial:
                with work.open("rb") as f:
                    os.fsync(f.fileno())
                check(
                    disk_identity(disk) == original,
                    f"Home disk changed during the session at {disk}. Session not saved.",
                )
                os.replace(work, disk)
                sync_dir(folder)
                if original is None:
                    remember_home(marker)
        if command is None:
            print("Trial changes discarded." if args.trial else f"Home saved to {disk}")
        return status


if __name__ == "__main__":
    try:
        sys.exit(run())
    except KeyboardInterrupt:
        sys.exit("Interrupted. No home saved.")
    except subprocess.TimeoutExpired:
        sys.exit("Shutdown timed out. Previous home preserved.")
    except (RuntimeError, OSError, ValueError) as exc:
        sys.exit(f"Kest: {exc}")
