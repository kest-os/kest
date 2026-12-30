"""Fast unit tests for `tools/kest/sim.py` (no slow Cargo builds)."""

from __future__ import annotations

import argparse
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import sim  # noqa: E402


class TestSimResolution(unittest.TestCase):
    def test_seed_default_env_and_cli_priority(self) -> None:
        self.assertEqual(sim.resolve_seed(None, {}), sim.DEFAULT_SEED)
        self.assertEqual(sim.resolve_seed(None, {"SEED": "12345"}), 12345)
        self.assertEqual(sim.resolve_seed("99", {"SEED": "12345"}), 99)
        self.assertEqual(sim.resolve_seed(0, {"SEED": "12345"}), 0)
        self.assertEqual(sim.resolve_seed(str(sim.MAX_U64), {}), sim.MAX_U64)

    def test_seed_rejects_invalid_values(self) -> None:
        for bad in ("", "abc", "-1", str(sim.MAX_U64 + 1), "12.3"):
            with self.assertRaises(ValueError):
                sim.resolve_seed(bad, {})
        with self.assertRaises(ValueError):
            sim.resolve_seed(None, {"SEED": "not-an-int"})
        with self.assertRaises(ValueError):
            sim.resolve_seed(True, {})

    def test_iterations_resolution_bounds_and_validation(self) -> None:
        self.assertEqual(sim.resolve_iterations(None, {}), sim.DEFAULT_ITERATIONS)
        self.assertEqual(sim.resolve_iterations(None, {"KEST_SIM_ITERS": "128"}), 128)
        self.assertEqual(sim.resolve_iterations("16", {"KEST_SIM_ITERS": "128"}), 16)
        self.assertEqual(sim.resolve_iterations(str(sim.MAX_ITERATIONS), {}), sim.MAX_ITERATIONS)
        for bad in ("", "0", "-5", "xyz", str(sim.MAX_ITERATIONS + 1)):
            with self.assertRaises(ValueError):
                sim.resolve_iterations(bad, {})


class TestCargoOutputParsing(unittest.TestCase):
    def test_parses_multiple_suites(self) -> None:
        out = """\
running 7 tests
test a ... ok
test result: ok. 7 passed; 0 failed; 1 ignored; 0 measured; 2 filtered out; finished in 0.01s

running 3 tests
test b ... ok
test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
"""
        s = sim.parse_cargo_test_output(out)
        self.assertEqual(s.suites, 2)
        self.assertEqual(s.passed, 10)
        self.assertEqual(s.failed, 0)
        self.assertEqual(s.ignored, 1)
        self.assertEqual(s.filtered_out, 2)
        self.assertFalse(s.any_suite_failed)

    def test_parses_failed_suite(self) -> None:
        out = "test result: FAILED. 5 passed; 2 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.02s\n"
        s = sim.parse_cargo_test_output(out)
        self.assertEqual(s.suites, 1)
        self.assertEqual(s.passed, 5)
        self.assertEqual(s.failed, 2)
        self.assertTrue(s.any_suite_failed)

    def test_empty_output_yields_zero_passed(self) -> None:
        s = sim.parse_cargo_test_output("compiling...\n")
        self.assertEqual(s.suites, 0)
        self.assertEqual(s.passed, 0)

    def test_parses_sim_metrics_standalone_and_interleaved_with_nocapture(self) -> None:
        out = (
            "test sim_power_cut_10k ... KEST_SIM_METRIC crate=kest-state power_cuts=10000 crashes=0\n"
            "ok\n"
            "KEST_SIM_METRIC crate=kest-store power_cuts=10005 crashes=0\n"
            "test sim_supervisor_10k ... KEST_SIM_METRIC crate=kest-init power_cuts=1001 crashes=10000\n"
            "ok\n"
        )
        total_cuts, total_crashes, per_crate = sim.parse_sim_metrics(out)
        self.assertEqual(total_cuts, 21006)
        self.assertEqual(total_crashes, 10000)
        self.assertEqual(
            per_crate,
            {
                "kest-state": {"power_cuts": 10000, "crashes": 0},
                "kest-store": {"power_cuts": 10005, "crashes": 0},
                "kest-init": {"power_cuts": 1001, "crashes": 10000},
            },
        )


class TestCmdSim(unittest.TestCase):
    def test_rejects_zero_tests_executed_even_on_zero_exit(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["cargo", "test"],
            returncode=0,
            stdout="running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
            stderr="",
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sim.common, "run", return_value=fake_proc),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            rc = sim.cmd_sim(Path("/tmp"), seed=42)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", stdout.getvalue())
        self.assertIn("Reproduce with: SEED=42 ./kest sim", stdout.getvalue())
        self.assertIn("zero simulation tests executed", stderr.getvalue())

    def test_rejects_ignored_tests_as_silent_skips(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["cargo", "test"],
            returncode=0,
            stdout="test result: ok. 10 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out\n",
            stderr="",
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sim.common, "run", return_value=fake_proc),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            rc = sim.cmd_sim(Path("/tmp"), seed=42)
        self.assertEqual(rc, 1)
        self.assertIn("FAIL", stdout.getvalue())
        self.assertIn("1 ignored test(s) (zero silent skips)", stderr.getvalue())

    def test_runs_all_workspace_tests_with_locked_and_no_fail_fast(self) -> None:
        captured: dict[str, object] = {}

        def fake_run(cmd: list[str], *, cwd: Path | None = None, env: dict[str, str] | None = None):
            captured["cmd"] = cmd
            captured["env"] = env
            return subprocess.CompletedProcess(
                args=cmd,
                returncode=0,
                stdout="test result: ok. 17 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n",
                stderr="",
            )

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Cargo.lock").write_text("# lock\n", encoding="utf-8")
            stdout = io.StringIO()
            with (
                mock.patch.object(sim.common, "run", side_effect=fake_run),
                mock.patch.object(sys, "stdout", stdout),
            ):
                rc = sim.cmd_sim(root, seed="777", iterations="128", filter_pat="power_cut")

        self.assertEqual(rc, 0)
        self.assertEqual(
            captured["cmd"],
            ["cargo", "test", "--workspace", "--locked", "--no-fail-fast", "--", "power_cut", "--nocapture"],
        )
        env = captured["env"]
        assert isinstance(env, dict)
        self.assertEqual(env["SEED"], "777")
        self.assertEqual(env["KEST_SIM_ITERS"], "128")
        out = stdout.getvalue()
        self.assertIn(
            "kest sim: PASS (17 passed, 0 failed, 0 ignored, power_cuts=0, crashes=0, seed=777, iters=128",
            out,
        )
        self.assertIn("Reproduce with: SEED=777 ./kest sim --iterations 128 --filter power_cut", out)

    def test_json_output_emits_sim_metrics_totals(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["cargo", "test"],
            returncode=0,
            stdout=(
                "test sim_power_cut_10k ... KEST_SIM_METRIC crate=kest-state power_cuts=10000 crashes=0\n"
                "KEST_SIM_METRIC crate=kest-store power_cuts=10002 crashes=0\n"
                "KEST_SIM_METRIC crate=kest-init power_cuts=1005 crashes=10003\n"
                "test result: ok. 142 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n"
            ),
            stderr="",
        )
        stdout = io.StringIO()
        with (
            mock.patch.object(sim.common, "run", return_value=fake_proc),
            mock.patch.object(sys, "stdout", stdout),
        ):
            rc = sim.cmd_sim(Path("/tmp"), seed=42, as_json=True)
        self.assertEqual(rc, 0)
        data = json.loads(stdout.getvalue())
        self.assertTrue(data["ok"])
        self.assertEqual(data["passed"], 142)
        self.assertEqual(data["total_power_cuts"], 21007)
        self.assertEqual(data["total_crashes"], 10003)
        self.assertEqual(data["sim_metrics"]["kest-init"], {"power_cuts": 1005, "crashes": 10003})

    def test_json_output_preserves_cargo_diagnostics_on_failure(self) -> None:
        fake_proc = subprocess.CompletedProcess(
            args=["cargo", "test"],
            returncode=101,
            stdout="test result: FAILED. 6 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n",
            stderr="error[E0425]: cannot find value `x` in this scope",
        )
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch.object(sim.common, "run", return_value=fake_proc),
            mock.patch.object(sys, "stdout", stdout),
            mock.patch.object(sys, "stderr", stderr),
        ):
            rc = sim.cmd_sim(Path("/tmp"), seed=9, as_json=True)
        self.assertEqual(rc, 1)
        data = json.loads(stdout.getvalue())
        self.assertFalse(data["ok"])
        self.assertEqual(data["seed"], 9)
        self.assertEqual(data["passed"], 6)
        self.assertEqual(data["failed"], 1)
        self.assertEqual(data["reproduce"], "SEED=9 ./kest sim")
        self.assertIn("error[E0425]", data["output"])
        self.assertIn("error[E0425]", stderr.getvalue())

    def test_invalid_seed_and_iterations_report_error_to_stderr(self) -> None:
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, {"SEED": "bad-seed"}, clear=False):
            with mock.patch.object(sys, "stderr", stderr):
                rc = sim.cmd_sim(Path("/tmp"))
        self.assertEqual(rc, 2)
        self.assertIn("invalid SEED value", stderr.getvalue())

        stderr2 = io.StringIO()
        with mock.patch.object(sys, "stderr", stderr2):
            rc2 = sim.cmd_sim(Path("/tmp"), seed=1, iterations=str(sim.MAX_ITERATIONS + 1))
        self.assertEqual(rc2, 2)
        self.assertIn("invalid --iterations value", stderr2.getvalue())

    def test_add_subparser_wiring(self) -> None:
        parser = argparse.ArgumentParser(prog="./kest")
        sub = parser.add_subparsers(dest="command", required=True)
        sim.add_subparser(sub)
        args = parser.parse_args(
            ["sim", "--seed", "1337", "--iterations", "32", "--filter", "determinism", "--json"]
        )
        self.assertEqual(args.command, "sim")
        self.assertEqual(args.seed, "1337")
        self.assertEqual(args.iterations, "32")
        self.assertEqual(args.filter, "determinism")
        self.assertTrue(args.json)


if __name__ == "__main__":
    unittest.main()
