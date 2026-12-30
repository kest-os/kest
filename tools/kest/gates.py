"""Executable phase gate evaluator, evidence cache, and periodic audit cadence."""

from __future__ import annotations

import datetime
import json
import math
from pathlib import Path
import re
import sys
import time
import tomllib
from typing import Any, Mapping

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import checks  # noqa: E402
import common  # noqa: E402
import tier2  # noqa: E402

EVIDENCE_SCHEMA_VERSION = 1
ALLOWED_OPS = frozenset({"eq", "lt", "lte", "gt", "gte"})
_ORDERING_OPS = frozenset({"lt", "lte", "gt", "gte"})
_REQUIRED_GATE_KEYS = frozenset({"id", "description", "tier", "metric", "op", "target"})
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

OP_SYMBOLS: dict[str, str] = {
    "eq": "==",
    "lt": "<",
    "lte": "<=",
    "gt": ">",
    "gte": ">=",
}


def _is_finite_number(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        return math.isfinite(value)
    except OverflowError:
        return False


def _is_nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def gates_config_path(root: Path) -> Path:
    return root / "tools" / "kest" / "gates.toml"


def evidence_path(root: Path) -> Path:
    return root / ".cache" / "kest" / "gates-evidence.json"


def load_gates_config(root: Path) -> dict[str, Any]:
    """Load and strictly validate `tools/kest/gates.toml`."""
    path = gates_config_path(root)
    if not path.is_file():
        raise FileNotFoundError(f"missing gates config: {path}")
    try:
        raw = common.load_toml(path)
    except (tomllib.TOMLDecodeError, UnicodeDecodeError, OSError) as exc:
        raise ValueError(f"failed to parse {path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"{path}: root document must be a TOML table")

    phase = raw.get("phase")
    if not isinstance(phase, dict):
        raise ValueError(f"{path}: missing [phase] table")
    phase_num = phase.get("number")
    if isinstance(phase_num, bool) or not isinstance(phase_num, int) or phase_num < 0:
        raise ValueError(f"{path}: phase.number must be a non-negative integer")
    phase_title = phase.get("title")
    if not _is_nonempty_str(phase_title):
        raise ValueError(f"{path}: phase.title must be a non-empty string")

    audit = raw.get("audit")
    if not isinstance(audit, dict):
        raise ValueError(f"{path}: missing [audit] table")
    interval = audit.get("interval_landings")
    if isinstance(interval, bool) or not isinstance(interval, int) or interval < 1:
        raise ValueError(f"{path}: audit.interval_landings must be an integer >= 1")
    prefix = audit.get("audit_commit_prefix")
    if not _is_nonempty_str(prefix):
        raise ValueError(f"{path}: audit.audit_commit_prefix must be a non-empty string")

    raw_gates = raw.get("gates")
    if not isinstance(raw_gates, list) or not raw_gates:
        raise ValueError(f"{path}: must define at least one [[gates]] entry")

    seen_ids: set[str] = set()
    validated_gates: list[dict[str, Any]] = []
    for idx, gate in enumerate(raw_gates):
        if not isinstance(gate, dict):
            raise ValueError(f"{path}: gates[{idx}] must be a TOML table")
        keys = set(gate.keys())
        missing = sorted(_REQUIRED_GATE_KEYS - keys)
        if missing:
            raise ValueError(f"{path}: gates[{idx}] missing required keys: {', '.join(missing)}")
        unknown = sorted(keys - _REQUIRED_GATE_KEYS)
        if unknown:
            raise ValueError(f"{path}: gates[{idx}] has unknown keys: {', '.join(unknown)}")

        gid = gate["id"]
        desc = gate["description"]
        tier = gate["tier"]
        metric = gate["metric"]
        op = gate["op"]
        target = gate["target"]

        for field_name, field_val in (
            ("id", gid),
            ("description", desc),
            ("tier", tier),
            ("metric", metric),
        ):
            if not _is_nonempty_str(field_val):
                raise ValueError(f"{path}: gates[{idx}].{field_name} must be a non-empty string")
        if gid in seen_ids:
            raise ValueError(f"{path}: duplicate gate id {gid!r}")
        seen_ids.add(gid)

        if any(not seg for seg in metric.split(".")):
            raise ValueError(f"{path}: gate {gid!r} has malformed metric path {metric!r}")
        if not isinstance(op, str) or op not in ALLOWED_OPS:
            raise ValueError(
                f"{path}: gate {gid!r} has unknown operator {op!r} "
                f"(allowed: {', '.join(sorted(ALLOWED_OPS))})"
            )

        if op in _ORDERING_OPS:
            if not _is_finite_number(target):
                raise ValueError(
                    f"{path}: gate {gid!r} with op {op!r} requires a finite numeric target, got {target!r}"
                )
        else:
            if not (isinstance(target, bool) or _is_finite_number(target) or isinstance(target, str)):
                raise ValueError(
                    f"{path}: gate {gid!r} with op 'eq' requires a bool, finite number, or string target, got {target!r}"
                )

        validated_gates.append(
            {
                "id": gid.strip(),
                "description": desc.strip(),
                "tier": tier.strip(),
                "metric": metric.strip(),
                "op": op,
                "target": target,
            }
        )

    return {
        "phase": {"number": phase_num, "title": phase_title.strip()},
        "audit": {"interval_landings": interval, "audit_commit_prefix": prefix.strip()},
        "gates": validated_gates,
    }


def resolve_metric(metrics: Mapping[str, Any] | None, dotted_key: str) -> tuple[bool, Any]:
    """Resolve a dotted key (e.g. `bench.kest_boot_ms`) from nested dicts."""
    if not isinstance(metrics, Mapping):
        return False, None
    cur: Any = metrics
    for part in dotted_key.split("."):
        if not isinstance(cur, Mapping) or part not in cur:
            return False, None
        cur = cur[part]
    if cur is None:
        return False, None
    return True, cur


def _compare_metric(op: str, actual: Any, target: Any) -> tuple[bool, str | None]:
    try:
        if op == "eq":
            if isinstance(target, bool):
                if not isinstance(actual, bool):
                    return False, f"expected bool, got {type(actual).__name__}"
                return (actual is target), None
            if _is_finite_number(target):
                if not _is_finite_number(actual):
                    return False, f"expected finite number, got {actual!r}"
                return (actual == target), None
            return (actual == target), None

        if not _is_finite_number(actual):
            return False, f"expected finite number for {op}, got {actual!r}"
        if op == "lt":
            return (actual < target), None
        if op == "lte":
            return (actual <= target), None
        if op == "gt":
            return (actual > target), None
        if op == "gte":
            return (actual >= target), None
        return False, f"unsupported operator {op!r}"
    except (OverflowError, TypeError, ValueError) as exc:
        return False, f"invalid metric value for {op}: {exc}"


def format_gate_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, float):
        return f"{val:.2f}" if abs(val) >= 10 else f"{val:.3f}".rstrip("0").rstrip(".")
    return str(val)


def evaluate_gates(
    gates_cfg: dict[str, Any],
    metrics: dict[str, Any] | None,
    *,
    stale_reason: str | None = None,
    live_metrics: dict[str, Any] | None = None,
    working_tree_clean: bool = True,
) -> dict[str, Any]:
    """Deterministically evaluate every gate against metrics (missing/stale ALWAYS fail)."""
    phase_num = int(gates_cfg["phase"]["number"])
    phase_title = str(gates_cfg["phase"]["title"])
    evaluated: list[dict[str, Any]] = []

    for gate in gates_cfg["gates"]:
        metric_key = gate["metric"]
        op = gate["op"]
        target = gate["target"]

        found_live, live_val = resolve_metric(live_metrics, metric_key)
        if found_live:
            ok, err = _compare_metric(op, live_val, target)
            status_str = "PASS" if ok else "FAIL"
            detail = err or (
                ""
                if ok
                else f"{format_gate_value(live_val)} does not satisfy {OP_SYMBOLS[op]} {format_gate_value(target)}"
            )
            evaluated.append(
                {
                    **gate,
                    "passed": ok,
                    "status": status_str,
                    "actual": live_val,
                    "detail": detail,
                }
            )
            continue

        if stale_reason is not None:
            _, cached_val = resolve_metric(metrics, metric_key)
            evaluated.append(
                {
                    **gate,
                    "passed": False,
                    "status": "STALE",
                    "actual": cached_val,
                    "detail": stale_reason,
                }
            )
            continue

        found, val = resolve_metric(metrics, metric_key)
        if not found:
            evaluated.append(
                {
                    **gate,
                    "passed": False,
                    "status": "MISSING",
                    "actual": None,
                    "detail": "metric missing (run ./kest status --verify)",
                }
            )
            continue

        ok, err = _compare_metric(op, val, target)
        status_str = "PASS" if ok else "FAIL"
        detail = err or (
            ""
            if ok
            else f"{format_gate_value(val)} does not satisfy {OP_SYMBOLS[op]} {format_gate_value(target)}"
        )
        evaluated.append(
            {
                **gate,
                "passed": ok,
                "status": status_str,
                "actual": val,
                "detail": detail,
            }
        )

    passed_count = sum(1 for g in evaluated if g["passed"])
    total_count = len(evaluated)
    all_gates_passed = total_count > 0 and passed_count == total_count
    all_green = all_gates_passed and stale_reason is None and bool(working_tree_clean)

    not_ready_reason: str | None = None
    if stale_reason is not None:
        not_ready_reason = stale_reason
    elif not working_tree_clean:
        not_ready_reason = (
            "working tree has uncommitted changes; commit and re-run ./kest status --verify on clean HEAD"
        )
    elif not all_gates_passed:
        not_ready_reason = f"{total_count - passed_count} of {total_count} gate(s) not green"

    verdict = (
        f"Phase {phase_num}: ALL GATES GREEN"
        if all_green
        else f"Phase {phase_num}: NOT READY"
    )

    return {
        "phase_number": phase_num,
        "phase_title": phase_title,
        "all_green": all_green,
        "passed_count": passed_count,
        "total_count": total_count,
        "verdict": verdict,
        "working_tree_clean": bool(working_tree_clean),
        "stale_reason": stale_reason,
        "not_ready_reason": not_ready_reason,
        "gates": evaluated,
    }


def get_git_head(root: Path) -> str | None:
    proc = common.run(["git", "rev-parse", "HEAD"], cwd=root)
    if proc.returncode != 0:
        return None
    sha = proc.stdout.strip().lower()
    return sha if _GIT_SHA_RE.match(sha) else None


def is_working_tree_clean(root: Path) -> bool | None:
    proc = common.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root)
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() == ""


def check_ci_workflow_present(root: Path) -> bool:
    wf = root / ".github" / "workflows" / "verify.yml"
    try:
        return wf.is_file() and not wf.is_symlink() and wf.stat().st_size > 0
    except OSError:
        return False


def load_valid_evidence(root: Path) -> tuple[dict[str, Any] | None, str | None]:
    """Return cached metrics ONLY if schema, HEAD, and clean-tree invariants all hold."""
    path = evidence_path(root)
    if not path.is_file():
        return None, "no cached verification evidence (run ./kest status --verify)"

    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError, OverflowError) as exc:
        return None, f"unreadable gates-evidence.json ({exc}); run ./kest status --verify"

    if not isinstance(payload, dict):
        return None, "invalid gates-evidence.json format (run ./kest status --verify)"

    schema = payload.get("schema")
    if isinstance(schema, bool) or schema != EVIDENCE_SCHEMA_VERSION:
        return (
            None,
            f"evidence schema mismatch (got {schema!r}, expected {EVIDENCE_SCHEMA_VERSION}; run ./kest status --verify)",
        )

    current_head = get_git_head(root)
    if current_head is None:
        return None, "unable to determine git HEAD (run ./kest status --verify)"

    cached_head = payload.get("git_head")
    if not isinstance(cached_head, str) or cached_head.lower() != current_head:
        short_cached = str(cached_head)[:8] if cached_head else "none"
        return (
            None,
            f"evidence is stale (cached {short_cached} != HEAD {current_head[:8]}; run ./kest status --verify)",
        )

    if payload.get("working_tree_clean") is not True:
        return (
            None,
            "evidence was captured on a dirty working tree (commit changes and run ./kest status --verify)",
        )

    clean_now = is_working_tree_clean(root)
    if clean_now is not True:
        return (
            None,
            "working tree has uncommitted changes (commit changes and run ./kest status --verify)",
        )

    metrics = payload.get("metrics")
    if not isinstance(metrics, dict):
        return None, "missing metrics in gates-evidence.json (run ./kest status --verify)"

    return metrics, None


def _parse_json_object(text: str) -> dict[str, Any]:
    raw = text.strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, ValueError, OverflowError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _kest_cmd(root: Path, *args: str) -> list[str]:
    return [sys.executable, str(root / "kest"), *args]


def extract_phase1_test_metrics(test_data: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly extract Phase 1 KVM test booleans and cold boot time from `test_data['tests']`.

    Missing, duplicated, or non-passing tests ALWAYS evaluate to False (or None for timing),
    and `cold_boot_ms` must be strictly positive (`> 0`).
    """
    raw_tests = test_data.get("tests")
    by_name: dict[str, Mapping[str, Any]] = {}
    duplicate_names: set[str] = set()
    if isinstance(raw_tests, list):
        for entry in raw_tests:
            if isinstance(entry, Mapping) and isinstance(entry.get("name"), str):
                name = entry["name"]
                if name in by_name:
                    duplicate_names.add(name)
                else:
                    by_name[name] = entry

    def _test_passed(name: str) -> bool:
        if name in duplicate_names:
            return False
        entry = by_name.get(name)
        return isinstance(entry, Mapping) and entry.get("passed") is True

    shell_boot_ms: float | None = None
    if _test_passed("shell_boot_and_acpi_poweroff"):
        shell_entry = by_name["shell_boot_and_acpi_poweroff"]
        entry_metrics = shell_entry.get("metrics")
        if isinstance(entry_metrics, Mapping) and _is_finite_number(entry_metrics.get("cold_boot_ms")):
            ms_val = float(entry_metrics["cold_boot_ms"])
            if ms_val > 0.0:
                shell_boot_ms = ms_val

    return {
        "shell_boot_passed": _test_passed("shell_boot_and_acpi_poweroff"),
        "shell_boot_ms": shell_boot_ms,
        "sigkill_durability_passed": _test_passed("sigkill_powercut_durability"),
        "ab_rollback_passed": _test_passed("ab_erofs_rollback"),
        "sandbox_escape_passed": _test_passed("sandbox_escape_negative"),
    }


def extract_phase2_test_metrics(test_data: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly extract Phase 2 desktop KVM test booleans and desktop cold-boot latency.

    Missing, duplicated, or non-passing tests ALWAYS evaluate to False (or None for timing),
    and `desktop_boot_ms` must be strictly positive (`> 0`).
    """
    raw_tests = test_data.get("tests")
    by_name: dict[str, Mapping[str, Any]] = {}
    duplicate_names: set[str] = set()
    if isinstance(raw_tests, list):
        for entry in raw_tests:
            if isinstance(entry, Mapping) and isinstance(entry.get("name"), str):
                name = entry["name"]
                if name in by_name:
                    duplicate_names.add(name)
                else:
                    by_name[name] = entry

    def _test_passed(name: str) -> bool:
        if name in duplicate_names:
            return False
        entry = by_name.get(name)
        return isinstance(entry, Mapping) and entry.get("passed") is True

    desktop_boot_ms: float | None = None
    if _test_passed("desktop_cold_boot_under_1s"):
        desk_entry = by_name["desktop_cold_boot_under_1s"]
        entry_metrics = desk_entry.get("metrics")
        if isinstance(entry_metrics, Mapping) and _is_finite_number(
            entry_metrics.get("desktop_boot_ms")
        ):
            ms_val = float(entry_metrics["desktop_boot_ms"])
            if ms_val > 0.0:
                desktop_boot_ms = ms_val

    return {
        "desktop_boot_passed": _test_passed("desktop_cold_boot_under_1s"),
        "desktop_boot_ms": desktop_boot_ms,
        "desktop_theme_switch_passed": _test_passed("desktop_live_theme_switch_zero_restart"),
    }


def extract_phase3_test_metrics(test_data: Mapping[str, Any]) -> dict[str, Any]:
    """Strictly extract Phase 3 KVM integration test booleans from `test_data['tests']`."""
    raw_tests = test_data.get("tests")
    by_name: dict[str, Mapping[str, Any]] = {}
    duplicate_names: set[str] = set()
    if isinstance(raw_tests, list):
        for entry in raw_tests:
            if isinstance(entry, Mapping) and isinstance(entry.get("name"), str):
                name = entry["name"]
                if name in by_name:
                    duplicate_names.add(name)
                else:
                    by_name[name] = entry

    def _test_passed(name: str) -> bool:
        if name in duplicate_names:
            return False
        entry = by_name.get(name)
        return isinstance(entry, Mapping) and entry.get("passed") is True

    return {
        "apps_ab_preservation_passed": _test_passed("phase3_apps_audio_and_data_preservation"),
    }


def collect_and_save_evidence(
    root: Path,
    *,
    bench_runs: int = 1,
    profile_runs: int = 1,
) -> dict[str, Any]:
    """Run all verification tiers, atomically cache evidence, and evaluate all phase gates."""
    root = root.resolve()
    gates_cfg = load_gates_config(root)
    env = common.toolchain_env()

    head_before = get_git_head(root)
    clean_before = is_working_tree_clean(root)

    metrics: dict[str, Any] = {}

    # 1. Tier 0 static & architectural checks
    t0 = time.perf_counter()
    try:
        check_results = checks.run_all_checks(root)
        check_elapsed = round(time.perf_counter() - t0, 4)
        check_passed = bool(check_results) and all(r.passed for r in check_results)
        metrics["check"] = {
            "passed": check_passed,
            "elapsed_s": check_elapsed,
            "checks": len(check_results),
            "crates": len(list(common.iter_crate_dirs(root))),
            "failed_checks": [r.name for r in check_results if not r.passed],
        }
    except Exception as exc:
        metrics["check"] = {
            "passed": False,
            "elapsed_s": round(time.perf_counter() - t0, 4),
            "error": str(exc),
        }

    # 2. Tier 0 factory CLI self-tests
    t0 = time.perf_counter()
    st_proc = common.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tools/kest"],
        cwd=root,
        env=env,
    )
    metrics["self_tests"] = {
        "passed": st_proc.returncode == 0,
        "elapsed_s": round(time.perf_counter() - t0, 4),
        "returncode": st_proc.returncode,
    }

    # 3. Tier 1 deterministic host simulation (SEED=42)
    sim_env = dict(env, SEED="42")
    t0 = time.perf_counter()
    sim_proc = common.run(_kest_cmd(root, "sim", "--json"), cwd=root, env=sim_env)
    sim_wall = round(time.perf_counter() - t0, 4)
    sim_data = _parse_json_object(sim_proc.stdout)
    sim_elapsed = (
        float(sim_data["elapsed_s"])
        if _is_finite_number(sim_data.get("elapsed_s"))
        else sim_wall
    )
    def _nonbool_int(mapping: Mapping[str, Any], key: str) -> int:
        val = mapping.get(key)
        return val if isinstance(val, int) and not isinstance(val, bool) else 0

    metrics["sim"] = {
        "passed": sim_proc.returncode == 0 and sim_data.get("ok") is True,
        "elapsed_s": sim_elapsed,
        "passed_tests": _nonbool_int(sim_data, "passed"),
        "total_power_cuts": _nonbool_int(sim_data, "total_power_cuts"),
        "total_crashes": _nonbool_int(sim_data, "total_crashes"),
        "wcag_passed": sim_data.get("wcag_passed") is True,
    }

    # 4. Tier 2 direct-boot KVM tests
    test_proc = common.run(
        _kest_cmd(root, "test", "--all", "--skip-prereqs", "--json"),
        cwd=root,
        env=env,
    )
    test_data = _parse_json_object(test_proc.stdout)
    snap_data = test_data.get("snapshot") if isinstance(test_data.get("snapshot"), dict) else {}
    phase1_test_metrics = extract_phase1_test_metrics(test_data)
    phase2_test_metrics = extract_phase2_test_metrics(test_data)
    phase3_test_metrics = extract_phase3_test_metrics(test_data)
    metrics["test"] = {
        "passed": test_proc.returncode == 0 and test_data.get("passed") is True,
        "cold_boot_ms": (
            float(snap_data["cold_boot_ms"])
            if _is_finite_number(snap_data.get("cold_boot_ms"))
            else None
        ),
        "avg_restore_ms": (
            float(test_data["avg_restore_ms"])
            if _is_finite_number(test_data.get("avg_restore_ms"))
            else None
        ),
        "total_ms": (
            float(test_data["total_ms"])
            if _is_finite_number(test_data.get("total_ms"))
            else None
        ),
        **phase1_test_metrics,
        **phase2_test_metrics,
        **phase3_test_metrics,
    }

    # 5. Tier 2 visual & audio scene tests
    look_proc = common.run(_kest_cmd(root, "look", "--json"), cwd=root, env=env)
    look_data = _parse_json_object(look_proc.stdout)
    scenes_val = look_data.get("scenes")
    metrics["look"] = {
        "passed": look_proc.returncode == 0 and look_data.get("passed") is True,
        "scenes": len(scenes_val) if isinstance(scenes_val, list) else 0,
        "desktop_scenes_passed": _nonbool_int(look_data, "desktop_scenes_passed"),
        "total_ms": (
            float(look_data["total_ms"])
            if _is_finite_number(look_data.get("total_ms"))
            else None
        ),
    }

    # 6. Tier 3 boot stage profiler
    prof_proc = common.run(
        _kest_cmd(root, "profile", "boot", "--runs", str(profile_runs), "--json"),
        cwd=root,
        env=env,
    )
    prof_data = _parse_json_object(prof_proc.stdout)
    total_boot = prof_data.get("total_boot_ms")
    prof_median = (
        float(total_boot["median"])
        if isinstance(total_boot, dict) and _is_finite_number(total_boot.get("median"))
        else None
    )
    metrics["profile"] = {
        "passed": (
            prof_proc.returncode == 0
            and prof_data.get("passed") is not False
            and prof_median is not None
        ),
        "total_boot_ms": prof_median,
    }

    # 7. Tier 3 head-to-head benchmark vs pinned Ubuntu (fresh live cold-boot oracle)
    bench_proc = common.run(
        _kest_cmd(root, "bench", "--runs", str(bench_runs), "--json"),
        cwd=root,
        env=env,
    )
    bench_data = _parse_json_object(bench_proc.stdout)
    kest_boot = (
        (bench_data.get("kest") or {}).get("cold_boot_ms")
        if isinstance(bench_data.get("kest"), dict)
        else None
    )
    ubuntu_boot = (
        (bench_data.get("ubuntu") or {}).get("cold_boot_ms")
        if isinstance(bench_data.get("ubuntu"), dict)
        else None
    )
    ratios = bench_data.get("ratios") if isinstance(bench_data.get("ratios"), dict) else {}
    kest_boot_ms = (
        float(kest_boot["median"])
        if isinstance(kest_boot, dict) and _is_finite_number(kest_boot.get("median"))
        else None
    )
    ubuntu_boot_ms = (
        float(ubuntu_boot["median"])
        if isinstance(ubuntu_boot, dict) and _is_finite_number(ubuntu_boot.get("median"))
        else None
    )
    speedup_x = (
        float(ratios["boot_speedup_x"])
        if _is_finite_number(ratios.get("boot_speedup_x"))
        else None
    )
    metrics["bench"] = {
        "passed": (
            bench_proc.returncode == 0
            and bench_data.get("passed") is not False
            and kest_boot_ms is not None
            and ubuntu_boot_ms is not None
        ),
        "kest_boot_ms": kest_boot_ms,
        "ubuntu_boot_ms": ubuntu_boot_ms,
        "boot_speedup_x": speedup_x,
    }

    # 8. CI workflow presence
    metrics["ci"] = {
        "verify_workflow_present": check_ci_workflow_present(root),
    }

    head_after = get_git_head(root)
    clean_after = is_working_tree_clean(root)
    clean = bool(
        head_before is not None
        and head_after == head_before
        and clean_before is True
        and clean_after is True
    )
    timestamp_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    evidence_payload = {
        "schema": EVIDENCE_SCHEMA_VERSION,
        "git_head": head_after,
        "working_tree_clean": clean,
        "timestamp_utc": timestamp_utc,
        "metrics": metrics,
    }
    ev_path = evidence_path(root)
    tier2.atomic_write_text(ev_path, json.dumps(evidence_payload, indent=2) + "\n")

    report = evaluate_gates(gates_cfg, metrics, working_tree_clean=clean)
    report["evidence"] = {
        "git_head": head_after,
        "working_tree_clean": clean,
        "timestamp_utc": timestamp_utc,
        "path": str(ev_path),
    }
    report["metrics"] = metrics
    return report


def _resolve_audit_ref(root: Path) -> tuple[str | None, str | None]:
    """Prefer `origin/main` for periodic audit cadence; fall back to local `main` only if absent."""
    origin_chk = common.run(
        ["git", "rev-parse", "--verify", "--quiet", "refs/remotes/origin/main"],
        cwd=root,
    )
    if origin_chk.returncode == 0:
        return "origin/main", None

    local_chk = common.run(
        ["git", "rev-parse", "--verify", "--quiet", "refs/heads/main"],
        cwd=root,
    )
    if local_chk.returncode == 0:
        return "main", None

    err_detail = (local_chk.stderr or origin_chk.stderr or "").strip()
    msg = "neither origin/main nor main ref found in git repository"
    if err_detail:
        msg = f"{msg} ({err_detail})"
    return None, msg


def compute_audit_status(
    root: Path,
    *,
    interval: int = 10,
    prefix: str = "[audit]",
) -> dict[str, Any]:
    """Compute landings since the last `[audit]` commit on `origin/main` (first-parent)."""
    ref, ref_err = _resolve_audit_ref(root)
    if ref is None:
        return {
            "landings_since_audit": None,
            "interval": interval,
            "audit_due": None,
            "last_audit_commit": None,
            "ref": None,
            "error": ref_err or "unable to resolve main ref",
        }

    proc = common.run(
        ["git", "log", "--first-parent", "--format=%H%x1f%s", ref],
        cwd=root,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip() or f"exit {proc.returncode}"
        return {
            "landings_since_audit": None,
            "interval": interval,
            "audit_due": None,
            "last_audit_commit": None,
            "ref": ref,
            "error": f"git log --first-parent {ref} failed: {detail}",
        }

    commits: list[tuple[str, str]] = []
    for line in proc.stdout.splitlines():
        if "\x1f" not in line:
            continue
        sha, subject = line.split("\x1f", 1)
        sha = sha.strip()
        if sha:
            commits.append((sha, subject.strip()))

    if not commits:
        return {
            "landings_since_audit": None,
            "interval": interval,
            "audit_due": None,
            "last_audit_commit": None,
            "ref": ref,
            "error": f"git log --first-parent {ref} returned no commits",
        }

    for idx, (sha, subject) in enumerate(commits):
        if subject.startswith(prefix):
            return {
                "landings_since_audit": idx,
                "interval": interval,
                "audit_due": idx >= interval,
                "last_audit_commit": sha,
                "ref": ref,
            }

    # No audit commit yet: exclude the initial root commit from landing count.
    landings = max(0, len(commits) - 1)
    return {
        "landings_since_audit": landings,
        "interval": interval,
        "audit_due": landings >= interval,
        "last_audit_commit": None,
        "ref": ref,
    }
