"""Run tests or a command on a verified disk, or try one directory on the release."""
import fcntl
from pathlib import Path
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

import build
from vm import CACHE, run

SMOKE = ["bin/cat", "sys/kern/pipe/pipe_kqueue_test"]


def show_results(lines):
    # Keep the verbose report in the log. Show the failing cases and their output.
    show = True
    report = False
    for line in lines:
        if line == "===> Execution context":
            report = True
        if report and line.startswith("===> "):
            show = False
            if ":" in line:
                print(line)
        elif line in ("Standard output:", "Standard error:"):
            show = True
        if show and line and not line.startswith("Results saved to "):
            print(line)


def check_filters(filters, *, directory):
    for f in filters:
        program, colon, case = f.partition(":")
        if (not program or (colon and not case) or not f.isprintable()
                or program.startswith(("-", "/")) or ".." in program.split("/")):
            example = "cat_test:align" if directory else "bin/cat/cat_test:align"
            sys.exit(f"Use relative Kyua filters, e.g. {example}")


def kyua(filters, listing=False, suite=None):
    check_filters(filters, directory=bool(suite))
    if suite:
        filters = [f"{suite}/{f}" for f in filters] or [suite]
    args = shlex.join(filters)
    if listing:
        return f"cd /usr/tests && kyua list -- {args}"
    # Print failure details before the disposable VM loses the results database.
    return (f"cd /usr/tests && (kyua test -r /tmp/kest.db -- {args} || "
            "{ kyua report -r /tmp/kest.db --verbose --results-filter=failed,broken; false; })")


def execute(name, argv, command):
    # Lock before truncating so concurrent invocations never mix output.
    with (CACHE / name).open("a") as log:
        fcntl.flock(log, fcntl.LOCK_EX)
        log.truncate(0)
        yield from run(log, argv, command)


def installed(name, command):
    disk = CACHE / "system.raw"
    if not disk.is_file():
        sys.exit("Missing system.raw. Run ./kest build first.")
    return execute(name, ["./kest", "run", str(disk)], command)


def run_command(args):
    if not args or not args[0] or not all(arg.isprintable() for arg in args):
        sys.exit("Use a program and printable arguments, e.g. ./kest exec uname -a")
    # The login shell must survive exec to report status and shut down.
    # Reserve stdin for the VM client and ask tools like LLDB for plain text.
    command = f"(TERM=dumb exec -- {shlex.join(args)} </dev/null)"
    for line in installed("exec.log", command):
        print(line)


def main(filters):
    listing = filters[:1] == ["--list"]
    if listing:
        filters = filters[1:]
    command = kyua(filters or SMOKE, listing)
    show_results(installed("test.log", command))


def try_build(image, firmware, directory, *filters):
    suite = directory.removeprefix("tests/")
    command = kyua(filters, suite=suite)
    CACHE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as name:
        tmp = CACHE / Path(name).name
        print(f"Building {directory} on the disposable FreeBSD release VM")
        build.archive(tmp)
        argv, setup = build.builder(image, firmware, 2, tmp, "try", directory, suite)
        show_results(execute("try.log", argv, setup + " && " + command))


if __name__ == "__main__":
    try:
        if sys.argv[1] == "check-try":
            check_filters(sys.argv[2:], directory=True)
        elif sys.argv[1] == "try":
            try_build(*sys.argv[2:])
        elif sys.argv[1] == "exec":
            run_command(sys.argv[2:])
        else:
            main(sys.argv[2:])
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
