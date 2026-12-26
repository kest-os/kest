"""Run tests or a command on a verified disk, or try one directory on the release."""
import fcntl
from pathlib import Path
import re
from secrets import token_hex
import shlex
import subprocess
import sys
from tempfile import TemporaryDirectory

import build
from vm import CACHE, run

SMOKE = ["bin/cat", "sys/kern/pipe/pipe_kqueue_test"]
RELEASE_REV = "188a89823921121b43c933fdee8060a1775d8dab"

_SUMMARY_SQL = (
    "SELECT 'passed=' || COUNT(CASE WHEN result_type='passed' THEN 1 END)"
    " || ' xfail=' || COUNT(CASE WHEN result_type='expected_failure' THEN 1 END)"
    " || ' skipped=' || COUNT(CASE WHEN result_type='skipped' THEN 1 END)"
    " || ' failed=' || COUNT(CASE WHEN result_type='failed' THEN 1 END)"
    " || ' broken=' || COUNT(CASE WHEN result_type='broken' THEN 1 END)"
    " || ' total=' || COUNT(*) FROM test_results"
)

_SUMMARY_RE = re.compile(
    r"passed=(\d+) xfail=(\d+) skipped=(\d+) failed=(\d+) broken=(\d+) total=(\d+)$"
)


def show_results(lines, *, marker=None):
    # Keep the verbose report in the log. Show the failing cases and their output.
    show = True
    report = False
    counts = None
    prefix_token = f"{marker} " if marker else None
    for line in lines:
        if prefix_token and prefix_token in line:
            before, _, rest = line.partition(prefix_token)
            if before:
                print(before)
            if m := _SUMMARY_RE.match(rest.strip()):
                counts = dict(zip(
                    ("passed", "xfail", "skipped", "failed", "broken", "total"),
                    (int(v) for v in m.groups()),
                ))
                print(
                    f"Summary: {counts['passed']} passed, {counts['xfail']} xfail, "
                    f"{counts['skipped']} skipped, {counts['failed']} failed, "
                    f"{counts['broken']} broken ({counts['total']} total)"
                )
            continue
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
    if marker is not None:
        if counts is None:
            sys.exit("Missing Kyua result summary")
        if counts["failed"] or counts["broken"]:
            sys.exit(f"Kyua reported {counts['failed']} failed, {counts['broken']} broken")
        if counts["passed"] + counts["xfail"] == 0:
            sys.exit(f"No tests executed ({counts['skipped']} skipped, {counts['total']} total)")


def check_filters(filters, *, directory):
    for f in filters:
        program, colon, case = f.partition(":")
        if (not program or (colon and not case) or not f.isprintable()
                or program.startswith(("-", "/")) or ".." in program.split("/")):
            example = "cat_test:align" if directory else "bin/cat/cat_test:align"
            sys.exit(f"Use relative Kyua filters, e.g. {example}")


def parse_test_args(args):
    listing = False
    all_tests = False
    filters = []
    for arg in args:
        if arg == "--list" and not filters:
            listing = True
        elif arg == "--all" and not filters:
            all_tests = True
        elif arg == "--all":
            sys.exit("Cannot combine --all with test filters")
        else:
            filters.append(arg)
    if all_tests and filters:
        sys.exit("Cannot combine --all with test filters")
    return listing, ([] if all_tests else (filters or SMOKE))


def kyua(filters, listing=False, suite=None, marker=None):
    check_filters(filters, directory=bool(suite))
    if suite:
        filters = [f"{suite}/{f}" for f in filters] or [suite]
    target = f" -- {shlex.join(filters)}" if filters else ""
    if listing:
        return f"cd /usr/tests && kyua list{target}"
    marker = marker or f"KEST_RESULTS_{token_hex(8)}"
    query = shlex.quote(_SUMMARY_SQL)
    # Query Kyua's SQLite DB before the disposable VM discards /tmp/kest.db
    # so counts are exact even if kernel messages interleave serial output.
    return (
        f"cd /usr/tests && (rc=0; kyua test -r /tmp/kest.db{target} || rc=$?; "
        "if [ \"$rc\" -ne 0 ] && [ -f /tmp/kest.db ]; then "
        "kyua report -r /tmp/kest.db --verbose --results-filter=failed,broken || true; fi; "
        "if [ -f /tmp/kest.db ]; then "
        f"summary=$(kyua db-exec -r /tmp/kest.db {query} | tail -n 1); "
        f"printf '\\n%s %s\\n' {marker} \"$summary\"; fi; "
        "exit \"$rc\")"
    )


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
    listing, selected = parse_test_args(filters)
    if listing:
        command = kyua(selected, listing=True)
        for line in installed("test.log", command):
            print(line)
        return
    marker = f"KEST_RESULTS_{token_hex(8)}"
    command = kyua(selected, marker=marker)
    show_results(installed("test.log", command), marker=marker)


def baseline_makefile(directory):
    """Return the FreeBSD 15.2 release Makefile for directory, failing closed if absent."""
    if directory.startswith("tests/"):
        return None
    # Require the pinned FreeBSD 15.2 release commit; never fall back to HEAD/main,
    # which could already contain a committed rename (e.g. PROGNAME=install-new).
    if subprocess.run(["git", "cat-file", "-e", f"{RELEASE_REV}^{{commit}}"],
                      capture_output=True).returncode != 0:
        sys.exit(
            f"Missing FreeBSD 15.2 baseline commit {RELEASE_REV[:12]} for ./kest try.\n"
            f"Run: git fetch --filter=blob:none --depth 1 origin {RELEASE_REV}"
        )
    target = f"{directory}/Makefile"
    # Confirm path existence from the local tree before reading the blob so a
    # failed lazy blob fetch under --filter=blob:none fails closed.
    tree = subprocess.run(["git", "ls-tree", "--name-only", RELEASE_REV, "--", target],
                          capture_output=True, text=True)
    if tree.returncode != 0:
        sys.exit(f"Failed to inspect FreeBSD 15.2 baseline {RELEASE_REV[:12]} for {target}")
    if not tree.stdout.strip():
        # A brand-new Kest directory has no FreeBSD 15.2 release counterpart to shadow.
        return None
    probe = subprocess.run(["git", "show", f"{RELEASE_REV}:{target}"], capture_output=True)
    if probe.returncode != 0:
        sys.exit(f"Failed to read {target} from FreeBSD 15.2 baseline {RELEASE_REV[:12]}")
    return probe.stdout


def try_build(image, firmware, directory, *filters):
    suite = directory.removeprefix("tests/")
    marker = f"KEST_RESULTS_{token_hex(8)}"
    command = kyua(filters, suite=suite, marker=marker)
    baseline = baseline_makefile(directory)
    CACHE.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=CACHE) as name:
        tmp = CACHE / Path(name).name
        print(f"Building {directory} on the disposable FreeBSD release VM")
        build.archive(tmp)
        if baseline is not None:
            (tmp / ".kest-baseline.mk").write_bytes(baseline)
            subprocess.run(
                ["tar", "--append", "-f", tmp / "src.tar", "-C", tmp, ".kest-baseline.mk"],
                check=True,
            )
        argv, setup = build.builder(image, firmware, 2, tmp, "try", directory, suite)
        show_results(execute("try.log", argv, setup + " && " + command), marker=marker)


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
