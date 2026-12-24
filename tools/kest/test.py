"""Run selected FreeBSD tests on the last verified Kest disk."""
import fcntl
import shlex
import sys

from vm import CACHE, run

SMOKE = ["bin/cat", "sys/kern/pipe/pipe_kqueue_test"]


def show_results(lines):
    # Keep the verbose report in the log. Show the failing cases and their output.
    show = True
    for line in lines:
        if line.startswith("===> "):
            show = False
            if ":" in line:
                print(line)
        elif line in ("Standard output:", "Standard error:"):
            show = True
        if show and line and not line.startswith("Results saved to "):
            print(line)


def main(filters):
    listing = filters[:1] == ["--list"]
    if listing:
        filters = filters[1:]
    if any(not f or not f.isprintable() or f.startswith(("-", "/")) for f in filters):
        sys.exit("Use Kyua filters relative to /usr/tests, e.g. bin/cat/cat_test:align")

    disk = CACHE / "system.raw"
    if not disk.is_file():
        sys.exit("Missing system.raw. Run ./kest build first.")

    args = shlex.join(filters or SMOKE)
    if listing:
        command = f"kyua list -- {args}"
    else:
        # Print failure details before the disposable VM loses the results database.
        command = (f"kyua test -r /tmp/kest.db -- {args} || "
                   "{ kyua report -r /tmp/kest.db --verbose --results-filter=failed,broken; false; }")

    # Lock before truncating so concurrent invocations never mix output.
    with (CACHE / "test.log").open("a") as log:
        fcntl.flock(log, fcntl.LOCK_EX)
        log.truncate(0)
        show_results(run(log, ["./kest", "run", str(disk)], "cd /usr/tests && " + command))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except OSError as error:
        sys.exit(str(error))
