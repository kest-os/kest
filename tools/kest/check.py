"""Offline host checks for Kest tools and OS tree coherence."""
import contextlib
import io
import os
from pathlib import Path
import re
import shutil
import site
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import build
import test
import vm


def is_sparse_checkout():
    """Return True only when Git sparse-checkout actually omits tracked files."""
    probe = subprocess.run(["git", "sparse-checkout", "list"],
                           capture_output=True, text=True)
    if probe.returncode != 0:
        return False
    files = subprocess.run(["git", "ls-files", "-t", "--sparse"],
                           capture_output=True, text=True)
    if files.returncode != 0:
        files = subprocess.run(["git", "ls-files", "-t"],
                               capture_output=True, text=True)
    return any(line.startswith("S ") for line in files.stdout.splitlines())


def parse_src_conf(text):
    """Parse active KEY=VALUE assignments, ignoring comments and blank lines."""
    values = {}
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def parse_kernel_conf(text):
    """Parse kernel config directives in order, matching config(8) lang.l and config.y."""
    parsed = {
        "options": {}, "makeoptions": {}, "device": set(),
        "includes": [], "unknown": [], "duplicates": [],
    }
    add_map = {
        "option": "options", "options": "options",
        "makeoption": "makeoptions", "makeoptions": "makeoptions",
    }
    del_map = {
        "nooption": "options", "nooptions": "options",
        "nomakeoption": "makeoptions", "nomakeoptions": "makeoptions",
    }
    known_scalar = {"cpu", "ident", "machine", "maxusers", "profile"}
    # Match usr.sbin/config/lang.l: strip # comments, collapse only a newline
    # immediately followed by space/tab, and treat all other newlines as ';'.
    no_comments = re.sub(r"#[^\n]*", "", text.replace("\r\n", "\n"))
    normalized = re.sub(r"\n(?=[ \t])", " ", no_comments).replace("\n", ";")
    for stmt in normalized.split(";"):
        stmt = stmt.strip()
        if not stmt:
            continue
        parts = stmt.split(None, 1)
        if len(parts) < 2:
            parsed["unknown"].append(stmt)
            continue
        kw, rest = parts[0], parts[1]
        items = [tok.strip().strip('"') for tok in rest.split(",") if tok.strip()]
        if kw in add_map:
            bucket = parsed[add_map[kw]]
            for item in items:
                if "+=" in item:
                    key, val = item.split("+=", 1)
                    key, val = key.strip(), val.strip().strip('"')
                    prev = bucket.get(key)
                    bucket[key] = f"{prev} {val}".strip() if isinstance(prev, str) else val
                    continue
                key, sep, val = item.partition("=")
                key = key.strip()
                val = val.strip().strip('"') if sep else True
                # Match usr.sbin/config/config.y newopt(): first definition wins on duplicates.
                if key in bucket:
                    parsed["duplicates"].append(key)
                else:
                    bucket[key] = val
        elif kw in del_map:
            bucket = parsed[del_map[kw]]
            for item in items:
                bucket.pop(item.partition("=")[0].strip(), None)
        elif kw in ("device", "devices"):
            parsed["device"].update(items)
        elif kw in ("nodevice", "nodevices"):
            parsed["device"].difference_update(items)
        elif kw == "include":
            parsed["includes"].append(rest.strip())
        elif kw not in known_scalar:
            parsed["unknown"].append(stmt)
    return parsed


class Tools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # Inherited Git settings could point the test at the caller's index.
        env = {"HOME": self.tmp.name, "PATH": os.environ["PATH"]}
        self.enterContext(patch.dict(os.environ, env, clear=True))

    def test_help_and_errors_before_download(self):
        # Isolate PATH so the test cannot access QEMU or the network.
        for name in ("dirname", "realpath"):
            (self.root / name).symlink_to(shutil.which(name))
        env = {"PATH": str(self.root), "HOME": str(self.root), "OVMF": "/dev/null", "JOBS": "0"}
        help_text = subprocess.run(["./kest", "--help"], env=env, text=True, capture_output=True)
        self.assertEqual(help_text.returncode, 0)
        self.assertIn("last verified", help_text.stdout)
        self.assertIn("./kest exec", help_text.stdout)
        self.assertEqual(help_text.stderr, "")
        missing = subprocess.run(["./kest", "exec"], env=env, text=True, capture_output=True)
        self.assertEqual(missing.returncode, 2)
        self.assertEqual(missing.stderr, help_text.stdout)
        for command, error in [("build", "JOBS"), ("run", "qemu-system-x86_64")]:
            with self.subTest(command=command):
                result = subprocess.run(["./kest", command], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertIn(error, result.stderr)
                self.assertFalse((self.root / ".cache").exists())

    def init_tree(self):
        self.enterContext(contextlib.chdir(self.root))
        subprocess.run(["git", "init", "-q"], check=True)
        script = Path("tools/kest/build.sh")
        script.parent.mkdir(parents=True)
        script.touch()
        Path(".gitignore").write_text(".cache\n")
        build.CACHE.mkdir(parents=True)
        return script

    def test_sparse_build_explains_how_to_get_sources(self):
        launcher = Path("kest").resolve()
        self.init_tree()
        shutil.copy(launcher, "kest")
        Path("sys").mkdir()
        Path("sys/skipped").touch()
        subprocess.run(["git", "add", "."], check=True)
        subprocess.run(["git", "sparse-checkout", "set", "--sparse-index", "tools/kest"], check=True)
        self.assertFalse(Path("sys/skipped").exists())
        # Missing firmware keeps the test offline even if the guard regresses.
        os.environ["OVMF"] = str(self.root / "missing.fd")
        for args in (["build"], ["build", "kernel"], ["try", "bin/cat"]):
            result = subprocess.run(["./kest", *args], text=True, capture_output=True)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr,
                             "The build needs the full source tree. Run git sparse-checkout disable.\n")

    def test_snapshot_uses_working_tree(self):
        script = self.init_tree()
        Path("edited").write_text("old")
        Path("deleted").touch()
        subprocess.run(["git", "add", "."], check=True)

        Path("edited").write_text("new")
        Path("deleted").unlink()
        Path("-new file").symlink_to("edited")
        build.snapshot(Path(".cache"), "full")
        with tarfile.open(".cache/src.tar") as tar:
            self.assertEqual(tar.getnames()[0], str(script))
            self.assertCountEqual(tar.getnames(), [str(script), ".gitignore", "edited", "-new file"])
            self.assertEqual(tar.extractfile("edited").read(), b"new")
            self.assertEqual(tar.getmember("-new file").linkname, "edited")

    def test_backdated_edit_across_builds(self):
        self.init_tree()
        source = Path("edited")
        source.write_text("new")
        os.utime(source, (1, 1))

        def archived_time(target):
            build.snapshot(Path(".cache"), target)
            with tarfile.open(".cache/src.tar") as tar:
                return tar.getmember("edited").mtime

        # Observe the directory before testing changes to the file alone.
        build.snapshot(Path(".cache"), "full")
        # An edit in the same clock tick as the snapshot counts as new.
        changed = source.stat().st_ctime_ns
        full = build.CACHE / "full.stamp"
        full.touch()
        os.utime(full, ns=(changed, changed))
        self.assertGreater(archived_time("kernel"), 1)

        # Only the kernel has been rebuilt since the edit.
        kernel = build.CACHE / "kernel.stamp"
        kernel.touch()
        later = changed + 1_000_000_000
        os.utime(kernel, ns=(later, later))
        self.assertEqual(archived_time("kernel"), 1)
        self.assertGreater(archived_time("full"), 1)
        # A subsequent full build covers both targets.
        kernel.replace(full)
        self.assertEqual(archived_time("kernel"), 1)
        self.assertEqual(source.stat().st_mtime, 1)

        # An existing disk without directory history needs a refresh.
        (build.CACHE / "directories.json").unlink()
        self.assertGreater(archived_time("full"), 1)
        # An empty disk has no stale objects. A first retry can reuse work.
        build.snapshot(Path(".cache"), "full", new=True)
        self.assertEqual(archived_time("full"), 1)

    def test_moving_a_directory_refreshes_its_files(self):
        self.init_tree()
        source = Path("lib/sub/file")
        saved, other = Path(".cache/saved"), Path(".cache/other")
        for root, data in ((Path("lib"), "original"), (other, "different")):
            path = root / "sub/file"
            path.parent.mkdir(parents=True)
            path.write_text(data)
            os.utime(path, (1, 1))

        tick = max(source.stat().st_ctime_ns, (other / "sub/file").stat().st_ctime_ns)

        def capture(target, *, failed=False):
            nonlocal tick
            stamp = build.snapshot(Path(".cache"), target)
            with tarfile.open(".cache/src.tar") as tar:
                self.assertEqual(tar.extractfile(str(source)).read(), source.read_bytes())
                refreshed = tar.getmember(str(source)).mtime > 1
            if not failed:
                # Keep the verified snapshots in separate clock ticks.
                tick += 1_000_000_000
                os.utime(stamp, ns=(tick, tick))
                stamp.replace(build.CACHE / stamp.name)
            return refreshed

        capture("full")
        self.assertFalse(capture("kernel"))
        Path("lib").rename(saved)
        other.rename("lib")
        # A failed full build may update objects used by a kernel retry.
        self.assertTrue(capture("full", failed=True))
        self.assertTrue(capture("kernel", failed=True))
        Path("lib").rename(other)
        saved.rename("lib")
        self.assertTrue(capture("kernel"))
        self.assertFalse(capture("kernel"))
        self.assertTrue(capture("full"))
        self.assertFalse(capture("full"))

    def test_failed_first_build_keeps_cache_baseline(self):
        self.init_tree()
        with (
            patch.object(build, "guest", side_effect=SystemExit("compiler error")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(SystemExit, "compiler error"):
                build.main("reference", "firmware", "full")
        self.assertTrue((build.CACHE / "full.stamp").is_file())
        self.assertFalse((build.CACHE / "system.raw").exists())

    def test_kernel_identity_requires_build_id_and_hash(self):
        bid, digest = "a" * 40, "b" * 64
        incomplete = [
            ["Installed files SHA-256 " + digest],
            ["Kernel SHA-256 " + digest],
            ["Kernel build-id " + bid],
        ]
        for lines in incomplete:
            with (
                self.subTest(lines=lines),
                (self.root / "log").open("w") as log,
                patch.object(build, "run", return_value=lines),
                contextlib.redirect_stdout(io.StringIO()),
                self.assertRaisesRegex(SystemExit, "Missing kernel identity"),
            ):
                build.guest(log, [], "")
        with (
            (self.root / "log").open("w") as log,
            patch.object(build, "run",
                         return_value=[f"Kernel build-id {bid}", f"Kernel SHA-256 {digest}"]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(build.guest(log, [], ""), (bid, digest))

    def test_kernel_mismatch_keeps_previous_disk(self):
        self.init_tree()
        disk = build.CACHE / "system.raw"
        disk.write_bytes(b"verified")
        stamp = build.CACHE / "full.stamp"
        stamp.touch()
        os.utime(stamp, (1, 1))
        # Even if the file hash matches, a different running kern.build_id must fail.
        with (
            patch.object(build, "guest", side_effect=[("a" * 40, "c" * 64), ("b" * 40, "c" * 64)]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(SystemExit, "does not match"):
                build.main("reference", "firmware", "full")
        self.assertEqual(disk.read_bytes(), b"verified")
        self.assertEqual(stamp.stat().st_mtime, 1)

    def test_disk_publish_failure_keeps_previous_stamp(self):
        self.init_tree()
        disk = build.CACHE / "system.raw"
        disk.write_bytes(b"verified")
        stamp = build.CACHE / "full.stamp"
        stamp.touch()
        os.utime(stamp, (1, 1))
        real_replace = Path.replace

        def fail_disk_replace(self_path, target):
            if target == build.CACHE / "system.raw":
                raise OSError("disk publish failed")
            return real_replace(self_path, target)

        identity = ("a" * 40, "c" * 64)
        with (
            patch.object(build, "guest", side_effect=[identity, identity]),
            patch.object(Path, "replace", fail_disk_replace),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            with self.assertRaisesRegex(OSError, "disk publish failed"):
                build.main("reference", "firmware", "full")
        self.assertEqual(disk.read_bytes(), b"verified")
        self.assertEqual(stamp.stat().st_mtime, 1)

    def test_try_uses_only_reference_and_local_sources(self):
        self.init_tree()
        Path("bin/cat").mkdir(parents=True)
        Path("bin/cat/Makefile").write_text("PROG=cat\n")
        Path("bin/cat/source").write_text("base")
        subprocess.run(["git", "add", "."], check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example",
                        "commit", "-q", "-m", "release"], check=True)
        release_rev = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
        # Even a committed rename on HEAD must still receive the pinned release Makefile.
        Path("bin/cat/Makefile").write_text("PROG=cat\nPROGNAME=cat-new\n")
        Path("bin/cat/source").write_text("edit")
        subprocess.run(["git", "add", "."], check=True)
        subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example",
                        "commit", "-q", "-m", "committed rename"], check=True)

        # Without the pinned release commit, try must fail closed instead of falling back to HEAD.
        with (
            patch.object(test, "run", side_effect=AssertionError("should not boot VM")),
            self.assertRaisesRegex(SystemExit, "Missing FreeBSD 15.2 baseline commit"),
        ):
            test.try_build("ref", "firmware", "bin/cat", "cat_test:align")

        # A failed lazy blob fetch when the path exists in the release tree must fail closed.
        real_run = subprocess.run

        def fail_blob_show(cmd, *args, **kwargs):
            if cmd[:2] == ["git", "show"] and cmd[2] == f"{release_rev}:bin/cat/Makefile":
                return subprocess.CompletedProcess(cmd, 128, b"", b"fetch failed")
            return real_run(cmd, *args, **kwargs)

        with (
            patch.object(test, "RELEASE_REV", release_rev),
            patch.object(subprocess, "run", side_effect=fail_blob_show),
            self.assertRaisesRegex(SystemExit, "Failed to read bin/cat/Makefile"),
        ):
            test.baseline_makefile("bin/cat")

        def guest(log, argv, command):
            drives = [argv[i + 1] for i, arg in enumerate(argv) if arg == "-drive"]
            self.assertEqual(len(drives), 2)
            self.assertIn("file=file:ref,format=qcow2,if=virtio,snapshot=on", drives)
            self.assertTrue(drives[1].endswith(",format=raw,if=virtio,readonly=on"))
            with tarfile.open(drives[1].split(",")[0].removeprefix("file=")) as tar:
                self.assertEqual(tar.extractfile("bin/cat/source").read(), b"edit")
                self.assertEqual(tar.extractfile(".kest-baseline.mk").read(), b"PROG=cat\n")
            self.assertIn("build.sh try bin/cat bin/cat && cd /usr/tests", command)
            self.assertIn("kyua test -r /tmp/kest.db -- bin/cat/cat_test:align", command)
            m = re.search(r"KEST_RESULTS_[0-9a-f]{16}", command)
            self.assertIsNotNone(m)
            yield "===> tests (all)"
            yield "1/1 passed"
            yield f"{m.group(0)} passed=1 xfail=0 skipped=0 failed=0 broken=0 total=1"

        with (
            patch.object(test, "RELEASE_REV", release_rev),
            patch.object(test, "run", guest),
            contextlib.redirect_stdout(io.StringIO()) as out,
        ):
            test.try_build("ref", "firmware", "bin/cat", "cat_test:align")
        self.assertIn("1/1 passed", out.getvalue())
        self.assertIn("Summary: 1 passed, 0 xfail, 0 skipped, 0 failed, 0 broken (1 total)",
                      out.getvalue())
        self.assertEqual(list(vm.CACHE.iterdir()), [vm.CACHE / "try.log"])

    def test_all_and_list_arguments(self):
        self.assertEqual(test.parse_test_args([]), (False, test.SMOKE))
        self.assertEqual(test.parse_test_args(["--list"]), (True, test.SMOKE))
        self.assertEqual(test.parse_test_args(["--all"]), (False, []))
        self.assertEqual(test.parse_test_args(["--list", "--all"]), (True, []))
        self.assertEqual(test.parse_test_args(["--all", "--list"]), (True, []))
        self.assertEqual(test.parse_test_args(["bin/cat"]), (False, ["bin/cat"]))
        for bad in (["--all", "bin/cat"], ["bin/cat", "--all"], ["--list", "--all", "bin/cat"]):
            with self.subTest(bad=bad), self.assertRaisesRegex(SystemExit, "Cannot combine --all"):
                test.parse_test_args(bad)
        self.assertEqual(test.kyua([], listing=True), "cd /usr/tests && kyua list")
        self.assertIn("kyua test -r /tmp/kest.db || rc=$?", test.kyua([], marker="M"))

    def test_results_summary_and_zero_executed_gate(self):
        marker = "KEST_RESULTS_test"
        with contextlib.redirect_stdout(io.StringIO()) as out:
            test.show_results([
                "epair0a: link state changed" + f"{marker} passed=3 xfail=1 skipped=2 failed=0 broken=0 total=6",
            ], marker=marker)
        self.assertIn("epair0a: link state changed", out.getvalue())
        self.assertIn("Summary: 3 passed, 1 xfail, 2 skipped, 0 failed, 0 broken (6 total)",
                      out.getvalue())

        # An xfail-only selection still executed and distinguishes xfail from passed.
        with contextlib.redirect_stdout(io.StringIO()) as out:
            test.show_results([f"{marker} passed=0 xfail=2 skipped=0 failed=0 broken=0 total=2"],
                              marker=marker)
        self.assertIn("Summary: 0 passed, 2 xfail, 0 skipped, 0 failed, 0 broken (2 total)",
                      out.getvalue())

        # An all-skipped selection must fail instead of false-passing.
        with (
            contextlib.redirect_stdout(io.StringIO()) as out,
            self.assertRaisesRegex(SystemExit, r"No tests executed \(9 skipped, 9 total\)"),
        ):
            test.show_results([f"{marker} passed=0 xfail=0 skipped=9 failed=0 broken=0 total=9"],
                              marker=marker)
        self.assertIn("Summary: 0 passed, 0 xfail, 9 skipped, 0 failed, 0 broken (9 total)",
                      out.getvalue())

        # Missing summary marker must fail.
        with (
            contextlib.redirect_stdout(io.StringIO()),
            self.assertRaisesRegex(SystemExit, "Missing Kyua result summary"),
        ):
            test.show_results(["bin/cat/cat_test:align  ->  passed"], marker=marker)

    def test_filter_syntax_before_boot(self):
        self.enterContext(contextlib.chdir(self.root))
        for arg in ("", "-v", "/bin/cat", "a\nb", "../cat", "a/../cat",
                    ":align", "cat_test:", "sub/..:align"):
            with self.subTest(arg=arg), self.assertRaisesRegex(SystemExit, "Kyua filters"):
                test.main([arg])
            with self.subTest(arg=arg), self.assertRaisesRegex(SystemExit, "Kyua filters"):
                test.kyua([arg], suite="bin/cat")
        # Only the first colon separates the program from the case name.
        self.assertIn("bin/cat/cat_test:case:", test.kyua(["cat_test:case:"], suite="bin/cat"))

    def test_try_checks_filters_before_download(self):
        launcher = Path("kest").resolve()
        self.enterContext(contextlib.chdir(self.root))
        subprocess.run(["git", "init", "-q"], check=True)
        shutil.copy(launcher, "kest")
        Path("tools").symlink_to(launcher.parent / "tools")
        Path("bin/cat").mkdir(parents=True)
        Path("bin/cat/Makefile").touch()
        os.environ["PYTHONUSERBASE"] = site.getuserbase()
        os.environ["OVMF"] = str(self.root / "missing.fd")
        for arg in ("../other", "cat_test:", ":align"):
            with self.subTest(arg=arg):
                result = subprocess.run(["./kest", "try", "bin/cat", "cat_test:align", arg],
                                        capture_output=True, text=True)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stderr, "Use relative Kyua filters, e.g. cat_test:align\n")
                self.assertFalse(Path(".cache").exists())

    def test_exec_on_verified_disk(self):
        self.enterContext(contextlib.chdir(self.root))
        for args in ([], [""], ["echo", "a\nb"], ["echo", "\x01c"]):
            with self.subTest(args=args), self.assertRaisesRegex(SystemExit, "printable"):
                test.run_command(args)
        with self.assertRaisesRegex(SystemExit, "Missing system.raw"):
            test.run_command(["uname"])
        vm.CACHE.mkdir(parents=True)
        disk = vm.CACHE / "system.raw"
        disk.touch()

        def guest(log, argv, command):
            self.assertEqual(log.name, str(vm.CACHE / "exec.log"))
            self.assertEqual(argv, ["./kest", "run", str(disk)])
            self.assertEqual(command, "(TERM=dumb exec -- echo 'a b' '' '$HOME; exit' </dev/null)")
            yield "Results saved to /tmp/output"
            yield ""

        with patch.object(test, "run", guest), contextlib.redirect_stdout(io.StringIO()) as out:
            test.run_command(["echo", "a b", "", "$HOME; exit"])
        self.assertEqual(out.getvalue(), "Results saved to /tmp/output\n\n")

    def assert_vm_error(self, lines, message, status=1):
        with (
            contextlib.redirect_stderr(io.StringIO()) as err,
            self.assertRaises(SystemExit) as raised,
        ):
            list(lines)
        self.assertEqual(raised.exception.code, status)
        self.assertIn(message, err.getvalue())

    def test_vm_startup_error_reaches_terminal(self):
        with (self.root / "serial").open("w") as log:
            argv = ["sh", "-c", "echo 'Missing firmware' >&2; exit 1"]
            self.assert_vm_error(vm.run(log, argv, "true"), "Missing firmware")

    def test_panic_and_ddb_fast_fail(self):
        class Console(vm.pexpect.spawn):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.delaybeforesend = None

        self.enterContext(patch.object(vm.pexpect, "spawn", Console))

        # 1. Boot-time drop into DDB fails immediately instead of waiting for login timeout.
        boot_ddb = "echo 'panic: early boot'; echo 'cpuid = 0'; printf 'db> '; sleep 30"
        with (self.root / "boot_ddb").open("w") as log:
            self.assert_vm_error(vm.run(log, ["sh", "-c", boot_ddb], "true"),
                                 "Guest entered kernel debugger (DDB)")

        # 2. Runtime drop into DDB (with intervening thread/Stopped lines and no newline after db> ).
        runtime_ddb = """
            echo login:; read -r u; echo '# '; read -r s; echo '# '; read -r c
            echo 'panic: runtime fault'
            echo 'cpuid = 1'
            echo 'KDB: stack backtrace:'
            echo '#0 frame_top'
            echo 'KDB: enter: panic'
            echo '[ thread pid 940 tid 100043 ]'
            echo 'Stopped at      kdb_enter+0x33: movq    $0,0x6b8132(%rip)'
            printf 'db> '
            sleep 30
        """
        with (self.root / "rt_ddb").open("w") as log, contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                list(vm.run(log, ["sh", "-c", runtime_ddb], "true"))
        self.assertIn("Guest entered kernel debugger (DDB)", err.getvalue())
        self.assertIn("panic: runtime fault", err.getvalue())
        self.assertIn("#0 frame_top", err.getvalue())

        # 3. Unattended panic + reboot preserves the full backtrace (>10 lines) on EOF.
        unattended = """
            echo login:; read -r u; echo '# '; read -r s; echo '# '; read -r c
            echo 'panic: unattended fault'
            echo 'cpuid = 0'
            echo 'KDB: stack backtrace:'
            for i in $(seq 1 15); do echo "#$i stack_frame_$i"; done
            echo 'Rebooting...'
            exit 0
        """
        with (self.root / "unatt").open("w") as log, contextlib.redirect_stderr(io.StringIO()) as err:
            with self.assertRaises(SystemExit):
                list(vm.run(log, ["sh", "-c", unattended], "true"))
        self.assertIn("Guest panicked", err.getvalue())
        self.assertIn("panic: unattended fault", err.getvalue())
        self.assertIn("#1 stack_frame_1", err.getvalue())

        # 4. Breakpoint / Watchpoint DDB banners (without panic:) fail immediately.
        for banner in ("Breakpoint at   foo+0x10: int3", "Watchpoint at   bar+0x4: movq"):
            script = f"""
                echo login:; read -r u; echo '# '; read -r s; echo '# '; read -r c
                echo '[ thread pid 10 tid 100010 ]'
                echo '{banner}'
                printf 'db> '
                sleep 30
            """
            with self.subTest(banner=banner), (self.root / "bp_ddb").open("w") as log:
                self.assert_vm_error(vm.run(log, ["sh", "-c", script], "true"),
                                     "Guest entered kernel debugger (DDB)")

        # 5. A panicked guest (even one continuously emitting lines) hits the monotonic deadline.
        for name, tail_cmd in (
            ("silent", "sleep 30"),
            ("chatty", "while true; do echo 'still spamming'; sleep 0.1; done"),
        ):
            stalled = f"""
                echo login:; read -r u; echo '# '; read -r s; echo '# '; read -r c
                echo 'panic: stalled fault'
                echo 'cpuid = 0'
                echo 'KDB: stack backtrace:'
                echo '#0 stalled_frame'
                {tail_cmd}
            """
            with (
                self.subTest(case=name),
                patch.object(vm, "PANIC_GRACE_TIMEOUT", 0.5),
                (self.root / f"stalled_{name}").open("w") as log,
                contextlib.redirect_stderr(io.StringIO()) as err,
            ):
                with self.assertRaises(SystemExit):
                    list(vm.run(log, ["sh", "-c", stalled], "true"))
            self.assertIn("Guest panicked (stalled before reboot)", err.getvalue())
            self.assertIn("#0 stalled_frame", err.getvalue())

        # 6. A timeout during login() reports cleanly without UnboundLocalError.
        class FastTimeoutConsole(Console):
            def __init__(self, *args, **kwargs):
                kwargs["timeout"] = 0.2
                super().__init__(*args, **kwargs)

        with (
            patch.object(vm.pexpect, "spawn", FastTimeoutConsole),
            (self.root / "login_to").open("w") as log,
        ):
            self.assert_vm_error(vm.run(log, ["sh", "-c", "sleep 5"], "true"),
                                 "VM console timed out")

        # 7. Harmless userland output starting with 'KDB: enter:' followed by newline still succeeds.
        harmless = """
            echo login:; read -r u; echo '# '; read -r s; echo '# '; read -r c
            echo 'KDB: enter: harmless test line'
            echo 'next line'
            marker=${c#*echo }
            echo "${marker%%=*}=0"
            read -r shut
            echo 'All buffers synced.'
            echo 'Rebooting...'
        """
        with (self.root / "harmless").open("w") as log:
            lines = list(vm.run(log, ["sh", "-c", harmless], "true"))
        self.assertIn("KDB: enter: harmless test line", lines)
        self.assertIn("next line", lines)

    def test_config_parsers_reject_comments_and_substrings(self):
        src = parse_src_conf("# WITHOUT_TOOLCHAIN=yes\nWITHOUT_LIB32=no\nWITH_SYSTEM_LINKER=yes # inline\n")
        self.assertNotIn("WITHOUT_TOOLCHAIN", src)
        self.assertEqual(src["WITHOUT_LIB32"], "no")
        self.assertEqual(src["WITH_SYSTEM_LINKER"], "yes")

        kern = parse_kernel_conf(
            "# options WITNESS\n"
            "options WITNESS_SKIPSPIN;\n"
            "options KDB_UNATTENDED; options INVARIANTS,\n"
            "\tDDB\n"
            "options PANIC_REBOOT_WAIT_TIME=15\n"
            "options PANIC_REBOOT_WAIT_TIME=0\n"
            "makeoptions DEBUG=-g0\n"
            "makeoptions DEBUG=-g\n"
            "makeoptions NO_MODULES=yes\n"
            "device epair\n"
            "\n"
            "\tnooptions KDB_UNATTENDED;\n"
            "# blank/comment line separates statements per lang.l\n"
            "\tnooptions\n"
            "\tDDB\n"
            "nomakeoptions NO_MODULES;\n"
            "nodevice epair;\n"
        )
        self.assertNotIn("WITNESS", kern["options"])
        self.assertIn("WITNESS_SKIPSPIN", kern["options"])
        self.assertIn("INVARIANTS", kern["options"])
        self.assertNotIn("KDB_UNATTENDED", kern["options"])
        self.assertNotIn("DDB", kern["options"])
        # config.y retains the first definition when a duplicate appears.
        self.assertEqual(kern["options"]["PANIC_REBOOT_WAIT_TIME"], "15")
        self.assertEqual(kern["makeoptions"]["DEBUG"], "-g0")
        self.assertEqual(kern["duplicates"], ["PANIC_REBOOT_WAIT_TIME", "DEBUG"])
        self.assertNotIn("NO_MODULES", kern["makeoptions"])
        self.assertNotIn("epair", kern["device"])
        self.assertEqual(kern["unknown"], [])

    def test_sparse_checkout_detection_and_missing_kernel_conf(self):
        self.init_tree()
        Path("sys/amd64/conf").mkdir(parents=True)
        Path("sys/amd64/conf/KEST").touch()
        subprocess.run(["git", "add", "."], check=True)
        self.assertFalse(is_sparse_checkout())
        subprocess.run(["git", "sparse-checkout", "set", "--sparse-index", "tools/kest"], check=True)
        self.assertTrue(is_sparse_checkout())

    def test_kest_build_config(self):
        src = parse_src_conf(Path("tools/kest/src.conf").read_text())
        for key in ("WITHOUT_TOOLCHAIN", "WITHOUT_CROSS_COMPILER",
                    "WITH_SYSTEM_COMPILER", "WITH_SYSTEM_LINKER", "WITHOUT_LIB32"):
            self.assertEqual(src.get(key), "yes", f"Expected {key}=yes in tools/kest/src.conf")
        if is_sparse_checkout():
            self.skipTest("sparse checkout omits sys/amd64/conf/KEST")
        kernel = Path("sys/amd64/conf/KEST")
        self.assertTrue(kernel.is_file(), "Missing sys/amd64/conf/KEST in complete checkout")
        conf = parse_kernel_conf(kernel.read_text())
        self.assertEqual(conf["includes"], [], "KEST must remain self-contained (no include)")
        self.assertEqual(conf["unknown"], [], "Unexpected directives in KEST")
        self.assertEqual(conf["duplicates"], [], "Duplicate options/makeoptions in KEST")
        for opt in ("INVARIANTS", "INVARIANT_SUPPORT", "WITNESS", "KDB",
                    "KDB_TRACE", "KDB_UNATTENDED", "DDB", "VIMAGE"):
            self.assertIs(conf["options"].get(opt), True, f"Missing active option {opt} in KEST")
        self.assertEqual(conf["options"].get("PANIC_REBOOT_WAIT_TIME"), "0")
        self.assertEqual(conf["makeoptions"].get("NO_MODULES"), "yes")
        self.assertEqual(conf["makeoptions"].get("DEBUG"), "-g")
        shells = [line.strip() for line in Path("etc/shells").read_text().splitlines()
                  if line.strip() and not line.strip().startswith("#")]
        self.assertIn("/bin/sh", shells)
        if src.get("WITHOUT_TCSH") == "yes":
            self.assertNotIn("/bin/csh", shells)
            self.assertNotIn("/bin/tcsh", shells)

    def test_makefile_coherence(self):
        if is_sparse_checkout():
            self.skipTest("sparse checkout omits OS Makefiles")
        self.assertTrue(Path("sys/amd64/conf/KEST").is_file(),
                        "Missing sys/amd64/conf/KEST in complete checkout")
        # Include untracked nonignored files so new edits are validated before git add.
        files = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard"], text=True
        ).splitlines()
        subdir_re = re.compile(r"^\s*(?:SUBDIR|TESTS_SUBDIRS)(?:\.[^\s+:=]+)?\s*[+?:]?=\s*(.*)$")
        path_re = re.compile(r"^\s*\.PATH(?:\.[^:\s]+)?:\s*(.*)$")
        orphaned_subdirs, dangling_paths = [], []
        for rel in files:
            if rel.startswith(("contrib/", "sys/contrib/")):
                continue
            base = os.path.basename(rel)
            if not (base == "Makefile" or base.startswith("Makefile.") or base.endswith(".mk")):
                continue
            path = Path(rel)
            if not path.is_file():
                continue
            lines = path.read_text(errors="replace").splitlines()
            joined, buf, start = [], "", 1
            for lineno, line in enumerate(lines, 1):
                code = line.split("#", 1)[0]
                if not buf:
                    start = lineno
                if code.rstrip().endswith("\\"):
                    buf += code.rstrip()[:-1] + " "
                else:
                    joined.append((start, buf + code))
                    buf = ""
            for lineno, text in joined:
                if base == "Makefile" or base.startswith("Makefile."):
                    m = subdir_re.match(text)
                    if m:
                        for tok in m.group(1).split():
                            if tok.startswith(("$", "_")) or tok == ".WAIT":
                                continue
                            if not (path.parent / tok).is_dir():
                                orphaned_subdirs.append(f"{rel}:{lineno}: {tok}")
                m = path_re.match(text)
                if m:
                    for tok in m.group(1).split():
                        if tok.startswith("${SRCTOP}/") and "$" not in tok[10:]:
                            if not Path(tok[10:]).exists():
                                dangling_paths.append(f"{rel}:{lineno}: {tok}")
        self.assertEqual(orphaned_subdirs, [], "Orphaned SUBDIR/TESTS_SUBDIRS entries")
        self.assertEqual(dangling_paths, [], "Dangling .PATH ${SRCTOP} entries")

        top_makefiles = [
            "Makefile.inc1", "bin/Makefile", "sbin/Makefile", "lib/Makefile",
            "libexec/Makefile", "usr.bin/Makefile", "usr.sbin/Makefile",
            "stand/Makefile", "stand/efi/Makefile", "share/Makefile",
            "include/Makefile", "etc/Makefile", "tests/Makefile",
            "tests/sys/Makefile", "tests/sys/fs/Makefile",
            "tests/sys/geom/class/Makefile", "tests/sys/kern/Makefile",
        ]
        empty_ifs = []
        for mf in top_makefiles:
            stack = []
            for lineno, line in enumerate(Path(mf).read_text(errors="replace").splitlines(), 1):
                s = line.strip()
                if re.match(r"^\.if\b", s):
                    stack.append([lineno, False])
                elif re.match(r"^\.(elif|else)\b", s):
                    if stack:
                        stack[-1][1] = True
                elif re.match(r"^\.endif\b", s):
                    if stack:
                        start, has_body = stack.pop()
                        if not has_body:
                            empty_ifs.append(f"{mf}:{start}-{lineno}")
                elif s and not s.startswith("#"):
                    for frame in stack:
                        frame[1] = True
        self.assertEqual(empty_ifs, [], "Empty .if/.endif blocks")

    def test_kernel_coherence(self):
        if is_sparse_checkout():
            self.skipTest("sparse checkout omits sys/")
        self.assertTrue(Path("sys/amd64/conf/KEST").is_file(),
                        "Missing sys/amd64/conf/KEST in complete checkout")
        std_files, missing_std = set(), []
        for cf in ("sys/conf/files", "sys/conf/files.amd64", "sys/conf/files.x86"):
            for lineno, line in enumerate(Path(cf).read_text(errors="replace").splitlines(), 1):
                parts = line.split("#", 1)[0].split()
                if len(parts) >= 2 and parts[1] == "standard" and "/" in parts[0]:
                    if parts[0].endswith((".o", ".h")):
                        continue
                    src = Path("sys") / parts[0]
                    if not src.exists():
                        missing_std.append(f"{cf}:{lineno}: {src}")
                    elif not parts[0].endswith(".m"):
                        std_files.add(str(src))
        self.assertEqual(missing_std, [], "Missing standard files in sys/conf/files*")

        tracked = subprocess.check_output(
            ["git", "ls-files", "--cached", "--others", "--exclude-standard", "sys/"], text=True
        ).splitlines()
        inc_re = re.compile(r'^\s*#\s*include\s+[<"]([^>"]+)[>"]')
        if_re = re.compile(r"^\s*#\s*if")
        ifndef_re = re.compile(r"^\s*#\s*ifndef\s+_[A-Za-z0-9_]+")
        endif_re = re.compile(r"^\s*#\s*endif")
        prefixes = ("dev/", "fs/", "geom/", "compat/", "amd64/", "security/",
                    "netpfil/", "cddl/", "net/", "netinet/", "netinet6/",
                    "vm/", "ufs/", "kern/", "sys/")
        dangling_inc = []
        for rel in tracked:
            if not rel.endswith((".c", ".h", ".S")):
                continue
            if not (rel.startswith(("sys/kern/", "sys/vm/", "sys/ufs/", "sys/amd64/"))
                    or rel in std_files):
                continue
            depth, guard_depth, saw_if = 0, 0, False
            is_hdr = rel.endswith(".h")
            for lineno, line in enumerate(Path(rel).read_text(errors="replace").splitlines(), 1):
                if if_re.match(line):
                    depth += 1
                    if is_hdr and not saw_if and ifndef_re.match(line):
                        guard_depth = 1
                    saw_if = True
                elif endif_re.match(line):
                    depth = max(0, depth - 1)
                elif depth <= guard_depth:
                    m = inc_re.match(line)
                    if not m:
                        continue
                    hdr = m.group(1)
                    if hdr.endswith("_if.h") or hdr.startswith("opt_"):
                        continue
                    if hdr.startswith("x86/"):
                        cands = [Path("sys/x86/include") / hdr[4:], Path("sys") / hdr]
                    elif hdr.startswith("machine/"):
                        cands = [Path("sys/amd64/include") / hdr[8:]]
                    elif hdr.startswith(prefixes):
                        cands = [Path("sys") / hdr]
                        if hdr.startswith("amd64/"):
                            cands.append(Path("sys/amd64/include") / hdr[6:])
                    else:
                        continue
                    if not any(c.exists() for c in cands):
                        dangling_inc.append(f"{rel}:{lineno}: <{hdr}>")
        self.assertEqual(dangling_inc, [], "Dangling unconditional kernel #includes")

    def test_guest_status(self):
        # The local shell reads a PTY, so it needs no delay between sends.
        class Console(vm.pexpect.spawn):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.delaybeforesend = None

        self.enterContext(patch.object(vm.pexpect, "spawn", Console))
        # Play just the login dialogue. The host must see its own status marker
        # and a clean VM exit, even when the test output looks like success.
        console = """
            echo login:
            read -r user
            if [ "$1" = 0 ]; then
                stty -echo -icanon min 0 time 10
                printf '\033[6n'
                reply=$(dd bs=1 count=8 2>/dev/null)
                [ "$reply" = '\033[24;80R' ] || exit 1
                stty icanon
            fi
            echo '# '
            read -r setup
            echo '# '
            read -r command
            echo "$command"
            echo KEST_EXIT_fake=0
            echo 'panic: example from test output'
            echo 'All buffers synced.'
            echo 'Rebooting...'
            [ "$1" != missing ] || exit "$2"
            # An early shutdown can discard the console's pending output.
            case "$command" in
                *'shutdown -r now'*) exit 0 ;;
            esac
            marker=${command#*echo }
            printf '%s' "$4"
            echo "${marker%%=*}=$1"
            read -r shutdown
            [ "$shutdown" = 'shutdown -r now' ] || exit 1
            echo "$3"
            exit "$2"
        """
        reboot = "All buffers synced.\nRebooting..."
        cases = [
            (0, 0, reboot, "", 0, None),
            (0, 0, "Final sync complete\nRebooting...", "", 0, None),
            (0, 0, reboot, "last fragment", 0, None),
            (7, 0, reboot, "last fragment", 7, "Guest command exited with status 7"),
            (255, 0, reboot, "", 255, "Guest command exited with status 255"),
            (256, 0, reboot, "", 1, "Invalid guest status"),
            (7, 4, reboot, "", 1, "VM exited with status 4"),
            ("missing", 0, "", "", 1, "VM exited before reporting"),
            (0, 0, "", "", 1, "Guest did not reboot cleanly"),
            (0, 0, "Rebooting...", "", 1, "Guest did not sync disks"),
            (0, 0, "All buffers synced.\nGiving up on 2 buffers\nRebooting...", "", 1,
             "Guest did not sync disks"),
            (0, 0, "panic: shutdown\n" + reboot, "", 1, "Guest panicked during shutdown"),
        ]
        for guest, host, shutdown, fragment, expected, error in cases:
            with (
                self.subTest(guest=guest, host=host, shutdown=shutdown, fragment=fragment),
                (self.root / "serial").open("w") as log,
            ):
                argv = ["sh", "-c", console, "sh", str(guest), str(host), shutdown, fragment]
                output = vm.run(log, argv, "true")
                if expected:
                    self.assert_vm_error(output, error, expected)
                else:
                    lines = list(output)
                    self.assertIn("KEST_EXIT_fake=0", lines)
                    if fragment:
                        self.assertEqual(lines[-1], fragment)


if __name__ == "__main__":
    unittest.main()
