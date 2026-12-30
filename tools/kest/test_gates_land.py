"""Fast unit tests for Phase 0 gates, audit cadence, `./kest land`, and CI workflow."""

from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cli  # noqa: E402
import common  # noqa: E402
import gates  # noqa: E402
import land  # noqa: E402
import status  # noqa: E402
import work  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFIED_SHA = "1234567890abcdef1234567890abcdef12345678"


def _write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content), encoding="utf-8")


def _all_passing_metrics() -> dict:
    return {
        "check": {"passed": True, "elapsed_s": 0.45, "crates": 17},
        "self_tests": {"passed": True, "elapsed_s": 0.25},
        "sim": {
            "passed": True,
            "elapsed_s": 0.65,
            "passed_tests": 261,
            "total_power_cuts": 21000,
            "total_crashes": 10000,
            "wcag_passed": True,
        },
        "test": {
            "passed": True,
            "cold_boot_ms": 110.0,
            "avg_restore_ms": 65.0,
            "total_ms": 1500.0,
            "shell_boot_passed": True,
            "shell_boot_ms": 115.0,
            "sigkill_durability_passed": True,
            "ab_rollback_passed": True,
            "sandbox_escape_passed": True,
            "desktop_boot_passed": True,
            "desktop_boot_ms": 120.0,
            "desktop_theme_switch_passed": True,
            "apps_ab_preservation_passed": True,
        },
        "look": {"passed": True, "scenes": 4, "desktop_scenes_passed": 3, "total_ms": 1800.0},
        "profile": {"passed": True, "total_boot_ms": 420.0},
        "bench": {"passed": True, "kest_boot_ms": 115.0, "ubuntu_boot_ms": 2000.0, "boot_speedup_x": 17.39},
        "ci": {"verify_workflow_present": True},
    }


def _cp(cmd: list[str], rc: int = 0, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(cmd, rc, stdout, stderr)


class GatesConfigAndEvalTests(unittest.TestCase):
    def test_real_gates_toml_loads_and_uses_live_bench_cold_boot(self) -> None:
        cfg = gates.load_gates_config(REPO_ROOT)
        self.assertEqual(cfg["phase"]["number"], 4)
        self.assertEqual(cfg["phase"]["title"], "Phase 4 — Reference Laptop Enablement (Dell Latitude 5420)")
        self.assertEqual(cfg["audit"]["interval_landings"], 10)
        self.assertEqual(cfg["audit"]["audit_commit_prefix"], "[audit]")
        self.assertEqual(len(cfg["gates"]), 29)

        by_id = {g["id"]: g for g in cfg["gates"]}
        # I8: cold boot gate uses fresh live bench.kest_boot_ms (<500ms for Phase 1).
        self.assertEqual(by_id["tier2_cold_boot_under_500ms"]["metric"], "bench.kest_boot_ms")
        self.assertEqual(by_id["tier2_cold_boot_under_500ms"]["target"], 500.0)
        self.assertEqual(by_id["tier2_shell_boot_under_500ms"]["metric"], "test.shell_boot_ms")
        self.assertEqual(by_id["tier2_shell_boot_under_500ms"]["target"], 500.0)
        self.assertEqual(by_id["tier1_sim_tests_min"]["target"], 100)
        self.assertEqual(by_id["tier1_sim_power_cuts_10k"]["metric"], "sim.total_power_cuts")
        self.assertEqual(by_id["tier1_sim_power_cuts_10k"]["target"], 10000)
        self.assertEqual(by_id["tier1_sim_crashes_10k"]["metric"], "sim.total_crashes")
        self.assertEqual(by_id["tier1_sim_crashes_10k"]["target"], 10000)
        for gid in (
            "tier2_shell_boot_pass",
            "tier2_sigkill_durability_pass",
            "tier2_ab_rollback_pass",
            "tier2_sandbox_escape_pass",
            "phase2_wcag_enforcement_pass",
            "phase2_desktop_boot_pass",
            "phase2_desktop_boot_under_1s",
            "phase2_desktop_theme_switch_pass",
            "phase2_look_desktop_scenes_pass",
        ):
            self.assertIn(gid, by_id)
        self.assertEqual(by_id["phase2_desktop_boot_under_1s"]["metric"], "test.desktop_boot_ms")
        self.assertEqual(by_id["phase2_desktop_boot_under_1s"]["target"], 1000.0)
        self.assertEqual(by_id["phase2_look_desktop_scenes_pass"]["target"], 3)

        rep = gates.evaluate_gates(cfg, _all_passing_metrics())
        self.assertTrue(rep["all_green"])
        self.assertEqual(rep["passed_count"], 29)
        self.assertEqual(rep["total_count"], 29)
        self.assertEqual(rep["verdict"], "Phase 4: ALL GATES GREEN")

    def test_gates_toml_rejects_invalid_operator_missing_key_and_bad_target(self) -> None:
        cases = [
            (
                "unknown operator",
                """\
                [phase]
                number = 0
                title = "Phase 0"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "bad_op"
                description = "bad"
                tier = "tier0"
                metric = "check.passed"
                op = "neq"
                target = true
                """,
            ),
            (
                "missing required key",
                """\
                [phase]
                number = 0
                title = "Phase 0"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "missing_target"
                description = "bad"
                tier = "tier0"
                metric = "check.passed"
                op = "eq"
                """,
            ),
            (
                "bool target for lt",
                """\
                [phase]
                number = 0
                title = "Phase 0"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "bool_lt"
                description = "bad"
                tier = "tier0"
                metric = "check.elapsed_s"
                op = "lt"
                target = true
                """,
            ),
            (
                "nan target for lt",
                """\
                [phase]
                number = 0
                title = "Phase 0"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "nan_lt"
                description = "bad"
                tier = "tier0"
                metric = "check.elapsed_s"
                op = "lt"
                target = nan
                """,
            ),
        ]
        for label, toml_text in cases:
            with self.subTest(label=label), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _write_text(root / "tools" / "kest" / "gates.toml", toml_text)
                with self.assertRaises(ValueError):
                    gates.load_gates_config(root)

    def test_single_failing_missing_overflow_or_stale_gate_is_not_ready(self) -> None:
        cfg = gates.load_gates_config(REPO_ROOT)

        # Single numeric regression -> NOT READY
        slow = _all_passing_metrics()
        slow["bench"]["kest_boot_ms"] = 650.0
        rep_slow = gates.evaluate_gates(cfg, slow)
        self.assertFalse(rep_slow["all_green"])
        self.assertEqual(rep_slow["verdict"], "Phase 4: NOT READY")
        self.assertEqual(rep_slow["passed_count"], 28)
        by_id = {g["id"]: g for g in rep_slow["gates"]}
        self.assertFalse(by_id["tier2_cold_boot_under_500ms"]["passed"])
        self.assertEqual(by_id["tier2_cold_boot_under_500ms"]["status"], "FAIL")

        # Huge integer causing float OverflowError fails cleanly without crashing
        huge = _all_passing_metrics()
        huge["bench"]["kest_boot_ms"] = 10**400
        rep_huge = gates.evaluate_gates(cfg, huge)
        self.assertFalse(rep_huge["all_green"])
        by_id_h = {g["id"]: g for g in rep_huge["gates"]}
        self.assertFalse(by_id_h["tier2_cold_boot_under_500ms"]["passed"])

        # Missing metric -> MISSING & NOT READY
        missing = _all_passing_metrics()
        del missing["look"]
        rep_missing = gates.evaluate_gates(cfg, missing)
        self.assertFalse(rep_missing["all_green"])
        by_id_m = {g["id"]: g for g in rep_missing["gates"]}
        self.assertEqual(by_id_m["tier2_look_pass"]["status"], "MISSING")
        self.assertFalse(by_id_m["tier2_look_pass"]["passed"])
        self.assertEqual(by_id_m["phase2_look_desktop_scenes_pass"]["status"], "MISSING")

        # Stale evidence invalidates all non-live gates
        rep_stale = gates.evaluate_gates(
            cfg,
            _all_passing_metrics(),
            stale_reason="cached SHA mismatch",
            live_metrics={"ci": {"verify_workflow_present": True}},
        )
        self.assertFalse(rep_stale["all_green"])
        self.assertEqual(rep_stale["passed_count"], 1)
        by_id_s = {g["id"]: g for g in rep_stale["gates"]}
        self.assertTrue(by_id_s["ci_workflow_present"]["passed"])
        self.assertEqual(by_id_s["tier0_check_pass"]["status"], "STALE")

        # Dirty working tree prevents ALL GATES GREEN even when all 25 metrics pass
        rep_dirty = gates.evaluate_gates(cfg, _all_passing_metrics(), working_tree_clean=False)
        self.assertFalse(rep_dirty["all_green"])
        self.assertEqual(rep_dirty["passed_count"], 29)
        self.assertEqual(rep_dirty["verdict"], "Phase 4: NOT READY")

    def test_extract_phase1_test_metrics_strict_and_missing_test_fails_gates(self) -> None:
        cfg = gates.load_gates_config(REPO_ROOT)

        # Empty or missing tests array MUST default every Phase 1 boolean to False (never True!).
        empty = gates.extract_phase1_test_metrics({"passed": True})
        self.assertFalse(empty["shell_boot_passed"])
        self.assertIsNone(empty["shell_boot_ms"])
        self.assertFalse(empty["sigkill_durability_passed"])
        self.assertFalse(empty["ab_rollback_passed"])
        self.assertFalse(empty["sandbox_escape_passed"])

        # Full passing tests array extracts exact booleans + cold_boot_ms.
        full = gates.extract_phase1_test_metrics(
            {
                "passed": True,
                "tests": [
                    {
                        "name": "shell_boot_and_acpi_poweroff",
                        "passed": True,
                        "metrics": {"cold_boot_ms": 112.5},
                    },
                    {"name": "sigkill_powercut_durability", "passed": True},
                    {"name": "ab_erofs_rollback", "passed": True},
                    {"name": "sandbox_escape_negative", "passed": True},
                ],
            }
        )
        self.assertTrue(full["shell_boot_passed"])
        self.assertEqual(full["shell_boot_ms"], 112.5)
        self.assertTrue(full["sigkill_durability_passed"])
        self.assertTrue(full["ab_rollback_passed"])
        self.assertTrue(full["sandbox_escape_passed"])

        # Missing a single Phase 1 test or failing one -> gate fails hard!
        partial = gates.extract_phase1_test_metrics(
            {
                "passed": True,
                "tests": [
                    {
                        "name": "shell_boot_and_acpi_poweroff",
                        "passed": True,
                        "metrics": {"cold_boot_ms": 520.0},
                    },
                    {"name": "sigkill_powercut_durability", "passed": False},
                    {"name": "sandbox_escape_negative", "passed": True},
                    # ab_erofs_rollback intentionally omitted!
                ],
            }
        )
        self.assertFalse(partial["sigkill_durability_passed"])
        self.assertFalse(partial["ab_rollback_passed"])
        self.assertEqual(partial["shell_boot_ms"], 520.0)

        m = _all_passing_metrics()
        m["sim"]["passed_tests"] = 99
        m["sim"]["total_power_cuts"] = 9999
        m["sim"]["total_crashes"] = 9999
        m["test"].update(partial)
        rep = gates.evaluate_gates(cfg, m)
        self.assertFalse(rep["all_green"])
        by_id = {g["id"]: g for g in rep["gates"]}
        self.assertFalse(by_id["tier1_sim_tests_min"]["passed"])
        self.assertFalse(by_id["tier1_sim_power_cuts_10k"]["passed"])
        self.assertFalse(by_id["tier1_sim_crashes_10k"]["passed"])
        self.assertFalse(by_id["tier2_shell_boot_under_500ms"]["passed"])
        self.assertFalse(by_id["tier2_sigkill_durability_pass"]["passed"])
        self.assertFalse(by_id["tier2_ab_rollback_pass"]["passed"])
        self.assertTrue(by_id["tier2_sandbox_escape_pass"]["passed"])

        # M4: duplicate test names MUST be rejected (marked False) and cold_boot_ms <= 0 rejected (None)!
        dup = gates.extract_phase1_test_metrics(
            {
                "passed": True,
                "tests": [
                    {"name": "sigkill_powercut_durability", "passed": False},
                    {"name": "sigkill_powercut_durability", "passed": True},
                    {"name": "ab_erofs_rollback", "passed": True},
                    {"name": "ab_erofs_rollback", "passed": True},
                    {
                        "name": "shell_boot_and_acpi_poweroff",
                        "passed": True,
                        "metrics": {"cold_boot_ms": 0.0},
                    },
                    {"name": "sandbox_escape_negative", "passed": True},
                ],
            }
        )
        self.assertFalse(dup["sigkill_durability_passed"])
        self.assertFalse(dup["ab_rollback_passed"])
        self.assertTrue(dup["shell_boot_passed"])
        self.assertIsNone(dup["shell_boot_ms"])
        self.assertTrue(dup["sandbox_escape_passed"])

        neg_boot = gates.extract_phase1_test_metrics(
            {
                "passed": True,
                "tests": [
                    {
                        "name": "shell_boot_and_acpi_poweroff",
                        "passed": True,
                        "metrics": {"cold_boot_ms": -12.5},
                    },
                ],
            }
        )
        self.assertIsNone(neg_boot["shell_boot_ms"])

    def test_extract_phase2_test_metrics_strict_and_missing_test_fails_gates(self) -> None:
        cfg = gates.load_gates_config(REPO_ROOT)

        empty = gates.extract_phase2_test_metrics({"passed": True})
        self.assertFalse(empty["desktop_boot_passed"])
        self.assertIsNone(empty["desktop_boot_ms"])
        self.assertFalse(empty["desktop_theme_switch_passed"])

        full = gates.extract_phase2_test_metrics(
            {
                "passed": True,
                "tests": [
                    {
                        "name": "desktop_cold_boot_under_1s",
                        "passed": True,
                        "metrics": {"desktop_boot_ms": 107.1},
                    },
                    {"name": "desktop_live_theme_switch_zero_restart", "passed": True},
                ],
            }
        )
        self.assertTrue(full["desktop_boot_passed"])
        self.assertEqual(full["desktop_boot_ms"], 107.1)
        self.assertTrue(full["desktop_theme_switch_passed"])

        # Duplicate test names & non-positive desktop_boot_ms MUST be rejected.
        bad = gates.extract_phase2_test_metrics(
            {
                "passed": True,
                "tests": [
                    {"name": "desktop_cold_boot_under_1s", "passed": True, "metrics": {"desktop_boot_ms": 0.0}},
                    {"name": "desktop_live_theme_switch_zero_restart", "passed": False},
                    {"name": "desktop_live_theme_switch_zero_restart", "passed": True},
                ],
            }
        )
        self.assertTrue(bad["desktop_boot_passed"])
        self.assertIsNone(bad["desktop_boot_ms"])
        self.assertFalse(bad["desktop_theme_switch_passed"])

        # Failing WCAG, slow desktop boot, missing theme switch, or <3 desktop look scenes -> NOT READY.
        m = _all_passing_metrics()
        m["sim"]["wcag_passed"] = False
        m["test"]["desktop_boot_ms"] = 1050.0
        m["test"]["desktop_theme_switch_passed"] = False
        m["look"]["desktop_scenes_passed"] = 2
        rep = gates.evaluate_gates(cfg, m)
        self.assertFalse(rep["all_green"])
        by_id = {g["id"]: g for g in rep["gates"]}
        self.assertFalse(by_id["phase2_wcag_enforcement_pass"]["passed"])
        self.assertFalse(by_id["phase2_desktop_boot_under_1s"]["passed"])
        self.assertFalse(by_id["phase2_desktop_theme_switch_pass"]["passed"])
        self.assertFalse(by_id["phase2_look_desktop_scenes_pass"]["passed"])

    def test_collect_and_save_evidence_wires_all_phase2_metrics_and_25_gates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Copy real gates.toml and create non-empty verify.yml so live CI check passes.
            (root / "tools" / "kest").mkdir(parents=True, exist_ok=True)
            (root / "tools" / "kest" / "gates.toml").write_text(
                (REPO_ROOT / "tools" / "kest" / "gates.toml").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            _write_text(root / ".github" / "workflows" / "verify.yml", "name: Verify\n")

            def fake_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                if cmd[:2] == ["git", "rev-parse"]:
                    return _cp(cmd, 0, VERIFIED_SHA + "\n")
                if cmd[:2] == ["git", "status"]:
                    return _cp(cmd, 0, "")
                if "-m" in cmd and "unittest" in cmd:
                    return _cp(cmd, 0, "OK\n")
                if len(cmd) >= 3 and cmd[2] == "sim":
                    return _cp(
                        cmd,
                        0,
                        json.dumps(
                            {
                                "ok": True,
                                "elapsed_s": 2.9,
                                "passed": 261,
                                "total_power_cuts": 21005,
                                "total_crashes": 10000,
                                "wcag_passed": True,
                            }
                        ),
                    )
                if len(cmd) >= 3 and cmd[2] == "test":
                    return _cp(
                        cmd,
                        0,
                        json.dumps(
                            {
                                "passed": True,
                                "avg_restore_ms": 58.0,
                                "total_ms": 2200.0,
                                "snapshot": {"cold_boot_ms": 115.0},
                                "tests": [
                                    {
                                        "name": "shell_boot_and_acpi_poweroff",
                                        "passed": True,
                                        "metrics": {"cold_boot_ms": 128.4},
                                    },
                                    {"name": "sigkill_powercut_durability", "passed": True},
                                    {"name": "ab_erofs_rollback", "passed": True},
                                    {"name": "sandbox_escape_negative", "passed": True},
                                    {
                                        "name": "desktop_cold_boot_under_1s",
                                        "passed": True,
                                        "metrics": {"desktop_boot_ms": 107.1},
                                    },
                                    {"name": "desktop_live_theme_switch_zero_restart", "passed": True},
                                    {"name": "phase3_apps_audio_and_data_preservation", "passed": True},
                                ],
                            }
                        ),
                    )
                if len(cmd) >= 3 and cmd[2] == "look":
                    return _cp(
                        cmd,
                        0,
                        json.dumps(
                            {
                                "passed": True,
                                "desktop_scenes_passed": 3,
                                "scenes": [{"name": "a"}, {"name": "b"}, {"name": "c"}, {"name": "d"}],
                                "total_ms": 1500.0,
                            }
                        ),
                    )
                if len(cmd) >= 3 and cmd[2] == "profile":
                    return _cp(cmd, 0, json.dumps({"passed": True, "total_boot_ms": {"median": 310.0}}))
                if len(cmd) >= 3 and cmd[2] == "bench":
                    return _cp(
                        cmd,
                        0,
                        json.dumps(
                            {
                                "passed": True,
                                "kest": {"cold_boot_ms": {"median": 118.0}},
                                "ubuntu": {"cold_boot_ms": {"median": 2100.0}},
                                "ratios": {"boot_speedup_x": 17.8},
                            }
                        ),
                    )
                return _cp(cmd, 0, "")

            passing_checks = [gates.checks.CheckResult("cargo", True, "ok", [], 50.0)]
            fake_crates = [root / "crates" / f"c{i}" for i in range(17)]
            with (
                mock.patch.object(gates.checks, "run_all_checks", return_value=passing_checks),
                mock.patch.object(common, "iter_crate_dirs", return_value=fake_crates),
                mock.patch.object(common, "run", side_effect=fake_run),
            ):
                report = gates.collect_and_save_evidence(root)

            self.assertTrue(report["all_green"])
            self.assertEqual(report["passed_count"], 29)
            self.assertEqual(report["total_count"], 29)
            self.assertEqual(report["metrics"]["sim"]["total_power_cuts"], 21005)
            self.assertEqual(report["metrics"]["sim"]["total_crashes"], 10000)
            self.assertTrue(report["metrics"]["sim"]["wcag_passed"])
            self.assertTrue(report["metrics"]["test"]["shell_boot_passed"])
            self.assertEqual(report["metrics"]["test"]["shell_boot_ms"], 128.4)
            self.assertTrue(report["metrics"]["test"]["sigkill_durability_passed"])
            self.assertTrue(report["metrics"]["test"]["ab_rollback_passed"])
            self.assertTrue(report["metrics"]["test"]["sandbox_escape_passed"])
            self.assertTrue(report["metrics"]["test"]["desktop_boot_passed"])
            self.assertEqual(report["metrics"]["test"]["desktop_boot_ms"], 107.1)
            self.assertTrue(report["metrics"]["test"]["desktop_theme_switch_passed"])
            self.assertEqual(report["metrics"]["look"]["desktop_scenes_passed"], 3)
            self.assertTrue(gates.evidence_path(root).is_file())

    def test_detect_phase_prefers_gates_toml_over_roadmap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "ROADMAP.md", "## Phase 0 — Build & Verification\n")
            _write_text(
                root / "tools" / "kest" / "gates.toml",
                """\
                [phase]
                number = 1
                title = "Phase 1 — Core OS & Boot"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "g1"
                description = "g"
                tier = "tier0"
                metric = "check.passed"
                op = "eq"
                target = true
                """,
            )
            self.assertEqual(status.detect_phase_from_roadmap(root), "Phase 1 — Core OS & Boot")

    def test_load_valid_evidence_schema_utf8_head_and_untracked_all(self) -> None:
        head_a = "a" * 40
        head_b = "b" * 40
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ev_path = gates.evidence_path(root)
            ev_path.parent.mkdir(parents=True, exist_ok=True)

            # Non-UTF8 corrupt file -> stale reason, no crash
            ev_path.write_bytes(b"\xff\xfe\xfd\x80")
            metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNone(metrics)
            self.assertIn("unreadable", reason or "")

            # Schema mismatch -> stale
            ev_path.write_text(
                json.dumps(
                    {
                        "schema": 999,
                        "git_head": head_a,
                        "working_tree_clean": True,
                        "timestamp_utc": "2026-12-29T20:00:00Z",
                        "metrics": _all_passing_metrics(),
                    }
                ),
                encoding="utf-8",
            )
            metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNone(metrics)
            self.assertIn("schema mismatch", reason or "")

            # Valid payload
            ev_path.write_text(
                json.dumps(
                    {
                        "schema": gates.EVIDENCE_SCHEMA_VERSION,
                        "git_head": head_a,
                        "working_tree_clean": True,
                        "timestamp_utc": "2026-12-29T20:00:00Z",
                        "metrics": _all_passing_metrics(),
                    }
                ),
                encoding="utf-8",
            )

            # Verify is_working_tree_clean passes --untracked-files=all
            seen_cmds: list[list[str]] = []

            def fake_git(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_cmds.append(cmd)
                if cmd[:2] == ["git", "rev-parse"]:
                    return _cp(cmd, 0, head_a + "\n")
                if cmd[:2] == ["git", "status"]:
                    return _cp(cmd, 0, "")
                return _cp(cmd, 0, "")

            with mock.patch.object(common, "run", side_effect=fake_git):
                metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNotNone(metrics)
            self.assertIsNone(reason)
            status_cmd = next(c for c in seen_cmds if c[:2] == ["git", "status"])
            self.assertIn("--untracked-files=all", status_cmd)

            # Different HEAD -> stale
            with (
                mock.patch.object(gates, "get_git_head", return_value=head_b),
                mock.patch.object(gates, "is_working_tree_clean", return_value=True),
            ):
                metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNone(metrics)
            self.assertIn("stale", reason or "")

            # Dirty current tree -> stale
            with (
                mock.patch.object(gates, "get_git_head", return_value=head_a),
                mock.patch.object(gates, "is_working_tree_clean", return_value=False),
            ):
                metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNone(metrics)
            self.assertIn("uncommitted changes", reason or "")

            # Captured on dirty tree -> stale
            ev_path.write_text(
                json.dumps(
                    {
                        "schema": gates.EVIDENCE_SCHEMA_VERSION,
                        "git_head": head_a,
                        "working_tree_clean": False,
                        "timestamp_utc": "2026-12-29T20:00:00Z",
                        "metrics": _all_passing_metrics(),
                    }
                ),
                encoding="utf-8",
            )
            with (
                mock.patch.object(gates, "get_git_head", return_value=head_a),
                mock.patch.object(gates, "is_working_tree_clean", return_value=True),
            ):
                metrics, reason = gates.load_valid_evidence(root)
            self.assertIsNone(metrics)
            self.assertIn("dirty working tree", reason or "")

    def test_compute_audit_status_uses_first_parent_origin_main_and_surfaces_errors(self) -> None:
        # 1) Uses `git log --first-parent ... origin/main` when origin/main exists
        calls: list[list[str]] = []
        audit_sha = "f" * 40
        log_10 = "\n".join(
            [f"{i:040x}\x1fFeature #{i}" for i in range(10)]
            + [f"{audit_sha}\x1f[audit] Periodic audit #1"]
        )

        def fake_origin_main(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(cmd)
            if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[-1] == "refs/remotes/origin/main":
                return _cp(cmd, 0, "abc\n")
            if cmd[:2] == ["git", "log"]:
                return _cp(cmd, 0, log_10)
            return _cp(cmd, 1, "", "unexpected")

        with mock.patch.object(common, "run", side_effect=fake_origin_main):
            st = gates.compute_audit_status(Path("."))
        self.assertEqual(st["landings_since_audit"], 10)
        self.assertTrue(st["audit_due"])
        self.assertEqual(st["last_audit_commit"], audit_sha)
        self.assertEqual(st["ref"], "origin/main")
        log_cmd = next(c for c in calls if c[:2] == ["git", "log"])
        self.assertIn("--first-parent", log_cmd)
        self.assertEqual(log_cmd[-1], "origin/main")

        # 2) Falls back to local `main` only when `origin/main` does not exist
        calls2: list[list[str]] = []
        log_6 = "\n".join(
            [f"{i:040x}\x1fLanding {i}" for i in range(6, 0, -1)]
            + [f"{0:040x}\x1fInitial root"]
        )

        def fake_local_main(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls2.append(cmd)
            if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[-1] == "refs/remotes/origin/main":
                return _cp(cmd, 1, "", "")
            if cmd[:3] == ["git", "rev-parse", "--verify"] and cmd[-1] == "refs/heads/main":
                return _cp(cmd, 0, "abc\n")
            if cmd[:2] == ["git", "log"]:
                return _cp(cmd, 0, log_6)
            return _cp(cmd, 1, "", "")

        with mock.patch.object(common, "run", side_effect=fake_local_main):
            st2 = gates.compute_audit_status(Path("."))
        self.assertEqual(st2["landings_since_audit"], 6)
        self.assertFalse(st2["audit_due"])
        self.assertEqual(st2["ref"], "main")

        # 3) Git failure surfaces explicit error (never silently 0 / not due)
        with mock.patch.object(common, "run", return_value=_cp(["git"], 128, "", "not a git repo")):
            st_err = gates.compute_audit_status(Path("."))
        self.assertIsNone(st_err["landings_since_audit"])
        self.assertIsNone(st_err["audit_due"])
        self.assertIn("error", st_err)

    def test_status_verify_exit_code_missing_gates_warning_and_json_error(self) -> None:
        cfg = gates.load_gates_config(REPO_ROOT)

        # Missing gates.toml emits a warning in build_status (non-verify) instead of silent omit
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_text(root / "tools" / "kest" / "budgets.toml", "[dependencies]\nmax_direct_deps=25\nmax_transitive_deps=120\n")
            rep = status.build_status(root, [], open_milestones=[])
            self.assertTrue(any("gates.toml missing" in w for w in rep["warnings"]))

        # cmd_status --verify returns 1 when NOT READY and 0 ONLY when ALL GATES GREEN (I7)
        red_rep = gates.evaluate_gates(cfg, _all_passing_metrics(), working_tree_clean=False)
        green_rep = gates.evaluate_gates(cfg, _all_passing_metrics(), working_tree_clean=True)
        audit_ok = {"landings_since_audit": 6, "interval": 10, "audit_due": False, "last_audit_commit": None}

        with (
            mock.patch.object(work, "fetch_github_issues", return_value=[]),
            mock.patch.object(status, "fetch_open_milestones", return_value=([], None)),
            mock.patch.object(gates, "collect_and_save_evidence", return_value=red_rep),
            mock.patch.object(gates, "compute_audit_status", return_value=audit_ok),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(status.cmd_status(REPO_ROOT, verify=True), 1)

        with (
            mock.patch.object(work, "fetch_github_issues", return_value=[]),
            mock.patch.object(status, "fetch_open_milestones", return_value=([], None)),
            mock.patch.object(gates, "collect_and_save_evidence", return_value=green_rep),
            mock.patch.object(gates, "compute_audit_status", return_value=audit_ok),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(status.cmd_status(REPO_ROOT, verify=True), 0)

        # status --json error path emits valid JSON {"ok": false, "error": ...}
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with (
            mock.patch.object(work, "fetch_github_issues", side_effect=RuntimeError("gh auth failed")),
            mock.patch("sys.stdout", out_buf),
            mock.patch("sys.stderr", err_buf),
        ):
            rc = status.cmd_status(REPO_ROOT, as_json=True)
        self.assertEqual(rc, 1)
        err_payload = json.loads(out_buf.getvalue())
        self.assertFalse(err_payload["ok"])
        self.assertIn("gh auth failed", err_payload["error"])


class LandPipelineTests(unittest.TestCase):
    def _base_fake_run(
        self,
        *,
        branch: str = "issue-7-gates",
        ahead_count: int = 1,
        diff_z: str = "README.md\0",
        commit_log: str = "[Phase 0] Update docs\n\nCloses #7\n",
        issue_json: dict | None = None,
        prs_json: list | None = None,
        rules_json: list | None = None,
        pr_view_json: dict | None = None,
        head_sha: str = VERIFIED_SHA,
        default_ref: str = "origin/main",
        recorded_calls: list[list[str]] | None = None,
    ):
        issue_payload = issue_json if issue_json is not None else {"number": 7, "state": "open"}
        prs_payload = prs_json if prs_json is not None else []
        rules_payload = rules_json if rules_json is not None else [{"type": "merge_queue"}]
        view_payload = (
            pr_view_json
            if pr_view_json is not None
            else {"state": "OPEN", "mergeQueueEntry": {"position": 1}, "autoMergeRequest": None}
        )

        def _fake(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if recorded_calls is not None:
                recorded_calls.append(cmd)
            if cmd[:2] == ["git", "status"]:
                return _cp(cmd, 0, "")
            if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
                return _cp(cmd, 0, branch + "\n")
            if cmd[:2] == ["git", "symbolic-ref"]:
                return _cp(cmd, 0, default_ref + "\n")
            if cmd[:3] == ["git", "rev-parse", "--verify"]:
                return _cp(cmd, 0, "abc\n")
            if cmd == ["git", "rev-parse", "HEAD"]:
                return _cp(cmd, 0, head_sha + "\n")
            if cmd[:3] == ["git", "rev-list", "--count"]:
                return _cp(cmd, 0, f"{ahead_count}\n")
            if cmd[:2] == ["git", "diff"]:
                return _cp(cmd, 0, diff_z)
            if cmd[:2] == ["git", "log"]:
                return _cp(cmd, 0, commit_log)
            if cmd[:2] == ["gh", "api"] and "/issues/" in cmd[2]:
                return _cp(cmd, 0, json.dumps(issue_payload))
            if cmd[:2] == ["gh", "api"] and "/rules/branches/" in cmd[2]:
                return _cp(cmd, 0, json.dumps(rules_payload))
            if cmd[:2] == ["gh", "api"] and "/protection" in cmd[2]:
                return _cp(cmd, 1, "", "404 Not Found")
            if cmd[:3] == ["gh", "api", "graphql"]:
                return _cp(
                    cmd,
                    0,
                    json.dumps({"data": {"repository": {"pullRequest": view_payload}}}),
                )
            if cmd[:3] == ["gh", "pr", "list"]:
                return _cp(cmd, 0, json.dumps(prs_payload))
            if cmd[:3] == ["gh", "pr", "create"]:
                return _cp(cmd, 0, "https://github.com/kest-os/kest/pull/42\n")
            if cmd[:3] == ["gh", "pr", "view"]:
                if "--json" in cmd and "mergeQueueEntry" in cmd[cmd.index("--json") + 1]:
                    return _cp(cmd, 1, "", 'Unknown JSON field: "mergeQueueEntry"')
                return _cp(cmd, 0, json.dumps(view_payload))
            return _cp(cmd, 0, "")

        return _fake

    def test_issue_inference_strict_and_non_ascii_sensitive_detection(self) -> None:
        # Strict branch & Closes patterns only (generic `#99` in prose must NOT match!)
        self.assertEqual(land.infer_issue_id(7, "feat-x", ""), 7)
        self.assertEqual(land.infer_issue_id(None, "issue-7-gates-ci", ""), 7)
        self.assertEqual(land.infer_issue_id(None, "fix/12-race", ""), 12)
        self.assertEqual(land.infer_issue_id(None, "feat-gates", "Implement gates\n\nCloses #19\n"), 19)
        self.assertIsNone(land.infer_issue_id(None, "feat-gates", "Mentions #19 casually without keyword"))

        # Non-ASCII filenames and renamed-path detection via -z
        sensitive = land.detect_sensitive_paths(
            [
                "README.md",
                "tools/kest/café.py",
                "kernel/Kconfig.kest",
                "crates/kest-pal/src/lib.rs",
                "crates/kest-proto/src/lib.rs",
            ]
        )
        self.assertEqual(
            sensitive,
            ["crates/kest-pal/src/lib.rs", "kernel/Kconfig.kest", "tools/kest/café.py"],
        )

    def test_land_refuses_dirty_main_even_with_custom_base_and_zero_commits(self) -> None:
        # 1) Dirty tree uses --untracked-files=all
        seen: list[list[str]] = []

        def fake_dirty(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            seen.append(cmd)
            return _cp(cmd, 0, "?? tools/kest/untracked.py\n")

        err = io.StringIO()
        with mock.patch.object(common, "run", side_effect=fake_dirty), mock.patch("sys.stderr", err):
            rc = land.cmd_land(REPO_ROOT, issue_id=7, dry_run=True)
        self.assertEqual(rc, 1)
        self.assertIn("--untracked-files=all", seen[0])

        # 2) I5: Running on `main` is refused EVEN when `--base release` is passed!
        err = io.StringIO()
        with (
            mock.patch.object(common, "run", side_effect=self._base_fake_run(branch="main")),
            mock.patch("sys.stderr", err),
        ):
            rc = land.cmd_land(REPO_ROOT, issue_id=7, base="release", dry_run=True)
        self.assertEqual(rc, 1)
        self.assertIn("protected/base branch 'main'", err.getvalue())

        # 3) I2: Zero commits ahead of base is refused
        err = io.StringIO()
        with (
            mock.patch.object(common, "run", side_effect=self._base_fake_run(ahead_count=0)),
            mock.patch("sys.stderr", err),
        ):
            rc = land.cmd_land(REPO_ROOT, issue_id=7, dry_run=True)
        self.assertEqual(rc, 1)
        self.assertIn("no commits ahead", err.getvalue())

    def test_land_rejects_closed_or_pr_issue_id(self) -> None:
        # Closed issue rejected (I2)
        err = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(issue_json={"number": 7, "state": "closed"}),
            ),
            mock.patch("sys.stderr", err),
        ):
            rc = land.cmd_land(REPO_ROOT, issue_id=7, dry_run=True)
        self.assertEqual(rc, 1)
        self.assertIn("not open", err.getvalue())

        # Pull request ID rejected (I2)
        err = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    issue_json={"number": 7, "state": "open", "pull_request": {"url": "..."}}
                ),
            ),
            mock.patch("sys.stderr", err),
        ):
            rc = land.cmd_land(REPO_ROOT, issue_id=7, dry_run=True)
        self.assertEqual(rc, 1)
        self.assertIn("pull request, not a tracked issue", err.getvalue())

    def test_land_rebase_conflict_and_failed_abort_reported_honestly(self) -> None:
        # Failed rebase where `git rebase --abort` ALSO fails must report manual cleanup (I6)
        calls: list[list[str]] = []
        base = self._base_fake_run(recorded_calls=calls)

        def fake_conflict(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["git", "rebase", "origin/main"]:
                calls.append(cmd)
                return _cp(cmd, 1, "", "CONFLICT in tools/kest/cli.py")
            if cmd[:3] == ["git", "rebase", "--abort"]:
                calls.append(cmd)
                return _cp(cmd, 128, "", "fatal: could not remove rebase-merge")
            return base(cmd, **kwargs)

        err = io.StringIO()
        with mock.patch.object(common, "run", side_effect=fake_conflict), mock.patch("sys.stderr", err):
            rc = land.cmd_land(REPO_ROOT)
        self.assertEqual(rc, 1)
        self.assertIn("manual cleanup required", err.getvalue())
        self.assertFalse(any(c[:2] == ["git", "push"] for c in calls))

    def test_land_runs_cargo_fmt_first_and_detects_head_mutation_after_verify(self) -> None:
        # I1 + I4: cargo fmt runs FIRST; if HEAD mutates during verification, abort BEFORE push!
        calls: list[list[str]] = []
        head_reads = 0
        base = self._base_fake_run(recorded_calls=calls)

        def fake_mutated_head(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            nonlocal head_reads
            if cmd == ["git", "rev-parse", "HEAD"]:
                calls.append(cmd)
                head_reads += 1
                sha = VERIFIED_SHA if head_reads == 1 else ("f" * 40)
                return _cp(cmd, 0, sha + "\n")
            return base(cmd, **kwargs)

        err = io.StringIO()
        with mock.patch.object(common, "run", side_effect=fake_mutated_head), mock.patch("sys.stderr", err):
            rc = land.cmd_land(REPO_ROOT, no_rebase=True)
        self.assertEqual(rc, 1)
        self.assertIn("HEAD changed during verification", err.getvalue())
        self.assertFalse(any(c[:2] == ["git", "push"] for c in calls))

        # Verify `cargo fmt --all -- --check` ran BEFORE `./kest check`
        fmt_idx = next(i for i, c in enumerate(calls) if c[:2] == ["cargo", "fmt"])
        chk_idx = next(i for i, c in enumerate(calls) if len(c) >= 3 and c[2] == "check")
        self.assertLess(fmt_idx, chk_idx)

    def test_land_merge_queue_no_delete_branch_match_head_and_guarded_base(self) -> None:
        # 1) C1 + C2 + C3 + I4: Happy path on non-sensitive file with merge_queue ruleset
        calls: list[list[str]] = []
        out = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    diff_z="README.md\0",
                    recorded_calls=calls,
                ),
            ),
            mock.patch("sys.stdout", out),
        ):
            rc = land.cmd_land(REPO_ROOT, as_json=True)
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["merge_status"], "queued")

        # Verify git diff used --no-renames -z (I3)
        diff_cmd = next(c for c in calls if c[:2] == ["git", "diff"])
        self.assertIn("--no-renames", diff_cmd)
        self.assertIn("-z", diff_cmd)

        # Verify push used exact <verified_sha>:refs/heads/<branch> + --force-if-includes (I4)
        push_cmd = next(c for c in calls if c[:2] == ["git", "push"])
        self.assertIn("--force-with-lease", push_cmd)
        self.assertIn("--force-if-includes", push_cmd)
        self.assertIn(f"{VERIFIED_SHA}:refs/heads/issue-7-gates", push_cmd)

        # Verify gh pr merge has NO --delete-branch (C1) and HAS --match-head-commit <sha> (C3)
        merge_cmd = next(c for c in calls if c[:3] == ["gh", "pr", "merge"])
        self.assertNotIn("--delete-branch", merge_cmd)
        self.assertNotIn("-d", merge_cmd)
        self.assertIn("--auto", merge_cmd)
        self.assertIn("--squash", merge_cmd)
        self.assertEqual(merge_cmd[merge_cmd.index("--match-head-commit") + 1], VERIFIED_SHA)

        # 2) C2: Unguarded base (no merge_queue and no required_status_checks) refuses auto-merge!
        calls_unprot: list[list[str]] = []
        err = io.StringIO()
        out2 = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    diff_z="README.md\0",
                    rules_json=[],
                    recorded_calls=calls_unprot,
                ),
            ),
            mock.patch("sys.stderr", err),
            mock.patch("sys.stdout", out2),
        ):
            rc2 = land.cmd_land(REPO_ROOT, no_rebase=True, as_json=True)
        self.assertEqual(rc2, 1)
        self.assertIn("refusing unguarded auto-merge", err.getvalue())
        self.assertFalse(any(c[:3] == ["gh", "pr", "merge"] for c in calls_unprot))

    def test_land_rejects_fork_pr_and_enforces_sensitive_review_gate(self) -> None:
        # 1) C3: Cross-repo fork PR with same branch name is ignored (never hijacked!)
        fork_pr = {
            "number": 999,
            "url": "https://github.com/kest-os/kest/pull/999",
            "body": "Fork hijack attempt",
            "isCrossRepository": True,
            "headRefOid": VERIFIED_SHA,
            "baseRefName": "main",
            "reviewDecision": "APPROVED",
        }
        calls: list[list[str]] = []
        err = io.StringIO()
        out = io.StringIO()
        # 2) C4: Sensitive file WITHOUT --reviewed-by creates PR cleanly, then STOPS before merge (exit 1)!
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    diff_z="tools/kest/gates.py\0",
                    prs_json=[fork_pr],
                    recorded_calls=calls,
                ),
            ),
            mock.patch("sys.stderr", err),
            mock.patch("sys.stdout", out),
        ):
            rc = land.cmd_land(REPO_ROOT, no_rebase=True, as_json=True)
        self.assertEqual(rc, 1)
        self.assertTrue(any(c[:3] == ["gh", "pr", "create"] for c in calls))  # fork PR ignored
        self.assertFalse(any(c[:3] == ["gh", "pr", "edit"] for c in calls))
        self.assertFalse(any(c[:3] == ["gh", "pr", "merge"] for c in calls))
        res = json.loads(out.getvalue())
        self.assertEqual(res["merge_status"], "awaiting-review")

        # 3) C4: Sensitive file WITH --reviewed-by records reviewer in PR body AND enqueues!
        calls_rev: list[list[str]] = []
        out_rev = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    diff_z="tools/kest/gates.py\0",
                    recorded_calls=calls_rev,
                ),
            ),
            mock.patch("sys.stdout", out_rev),
        ):
            rc_rev = land.cmd_land(
                REPO_ROOT,
                no_rebase=True,
                reviewed_by="Claude Opus 5.6",
                as_json=True,
            )
        self.assertEqual(rc_rev, 0)
        create_cmd = next(c for c in calls_rev if c[:3] == ["gh", "pr", "create"])
        body_arg = create_cmd[create_cmd.index("--body") + 1]
        self.assertIn("Independent review: Claude Opus 5.6", body_arg)
        self.assertTrue(any(c[:3] == ["gh", "pr", "merge"] for c in calls_rev))

        # 4) C4: Updating an existing matching PR ALSO records `Independent review:`
        existing_pr = {
            "number": 42,
            "url": "https://github.com/kest-os/kest/pull/42",
            "body": "Closes #7\n",
            "isCrossRepository": False,
            "headRefOid": VERIFIED_SHA,
            "baseRefName": "main",
            "reviewDecision": "",
        }
        calls_upd: list[list[str]] = []
        out_upd = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(
                    diff_z="tools/kest/gates.py\0",
                    prs_json=[existing_pr],
                    recorded_calls=calls_upd,
                ),
            ),
            mock.patch("sys.stdout", out_upd),
        ):
            rc_upd = land.cmd_land(
                REPO_ROOT,
                no_rebase=True,
                reviewed_by="Claude Opus 5.6",
                as_json=True,
            )
        self.assertEqual(rc_upd, 0)
        edit_cmd = next(c for c in calls_upd if c[:3] == ["gh", "pr", "edit"])
        self.assertIn("Independent review: Claude Opus 5.6", edit_cmd[edit_cmd.index("--body") + 1])

    def test_skip_look_records_skipped_in_pr_body_and_implies_no_merge(self) -> None:
        # I11: --skip-look records SKIPPED in PR body and implies --no-merge
        calls: list[list[str]] = []
        out = io.StringIO()
        with (
            mock.patch.object(
                common,
                "run",
                side_effect=self._base_fake_run(diff_z="README.md\0", recorded_calls=calls),
            ),
            mock.patch("sys.stdout", out),
        ):
            rc = land.cmd_land(REPO_ROOT, no_rebase=True, skip_look=True, as_json=True)
        self.assertEqual(rc, 0)
        payload = json.loads(out.getvalue())
        self.assertTrue(payload["effective_no_merge"])
        self.assertFalse(payload["merge_submitted"])
        self.assertIn("--skip-look implies --no-merge", payload["merge_status"])
        self.assertFalse(any(c[:3] == ["gh", "pr", "merge"] for c in calls))
        create_cmd = next(c for c in calls if c[:3] == ["gh", "pr", "create"])
        self.assertIn("Tier 2 (./kest look): SKIPPED (--skip-look)", create_cmd[create_cmd.index("--body") + 1])

    def test_cli_parses_status_verify_and_land_flags(self) -> None:
        parser = cli.build_parser()
        s_args = parser.parse_args(["status", "--verify", "--json"])
        self.assertTrue(s_args.verify)
        self.assertTrue(s_args.json)

        l_args = parser.parse_args(
            [
                "land",
                "--issue",
                "7",
                "--base",
                "main",
                "--reviewed-by",
                "Claude Opus 5.6",
                "--skip-look",
                "--no-rebase",
                "--no-merge",
                "--dry-run",
                "--json",
            ]
        )
        self.assertEqual(l_args.issue_id, 7)
        self.assertEqual(l_args.reviewed_by, "Claude Opus 5.6")
        self.assertTrue(l_args.skip_look)
        self.assertTrue(l_args.no_rebase)
        self.assertTrue(l_args.no_merge)
        self.assertTrue(l_args.dry_run)
        self.assertTrue(l_args.as_json)


class CiWorkflowSanityTests(unittest.TestCase):
    def test_verify_workflow_structure_pinned_tools_split_cache_and_panic_json(self) -> None:
        wf_path = REPO_ROOT / ".github" / "workflows" / "verify.yml"
        self.assertTrue(wf_path.is_file(), f"missing {wf_path}")
        text = wf_path.read_text(encoding="utf-8")

        # Triggers & concurrency
        self.assertIn("pull_request:", text)
        self.assertIn("merge_group:", text)
        self.assertIn("push:", text)
        self.assertIn("cancel-in-progress: ${{ github.event_name == 'pull_request' }}", text)
        self.assertIn("contents: read", text)

        # C5: Node 24 verified action majors + pinned Rust 1.100.1 + libarchive-tools + 45m timeout
        self.assertIn("actions/checkout@v7", text)
        self.assertIn("dtolnay/rust-toolchain@v1", text)
        self.assertIn('toolchain: "1.100.1"', text)
        self.assertNotIn("dtolnay/rust-toolchain@stable", text)
        self.assertIn("libarchive-tools", text)
        # Both tier0-tier1 and tier2-kvm jobs must install e2fsprogs and erofs-utils (M2: zero silent skips).
        tier2_pos = text.index("tier2-kvm:")
        tier01_section = text[:tier2_pos]
        tier2_section = text[tier2_pos:]
        self.assertIn("e2fsprogs", tier01_section)
        self.assertIn("erofs-utils", tier01_section)
        self.assertIn("e2fsprogs", tier2_section)
        self.assertIn("erofs-utils", tier2_section)
        self.assertIn("timeout-minutes: 45", text)
        self.assertIn("actions/cache/restore@v6", text)
        self.assertIn("actions/cache/save@v6", text)
        self.assertIn("actions/upload-artifact@v7", text)

        # Cache save MUST happen after `python3 kernel/build.py` and BEFORE tests!
        save_pos = text.index("actions/cache/save@v6")
        test_pos = text.index("./kest test --all --skip-prereqs")
        self.assertLess(save_pos, test_pos)

        # I10: Planted panic uses --json and asserts verified == True & resolved_frames >= 1
        self.assertIn("./kest test --plant-panic --json", text)
        self.assertIn('data.get("verified") is True', text)
        self.assertIn('resolved_frames', text)
        self.assertIn("test -s .cache/kest/crash.log", text)

        # Zero silent skips
        self.assertNotIn("continue-on-error: true", text)


if __name__ == "__main__":
    unittest.main()
