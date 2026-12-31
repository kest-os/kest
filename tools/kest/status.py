"""Live scorecard (`./kest status [--verify] [--json]`)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

import common
import gates
import work

_SEMVER_PREFIX_RE = re.compile(r"^\s*v?(\d+)\.(\d+)(?:\.(\d+|[xX]))?\b")


def milestone_sort_key(number: int, title: str | None) -> tuple[int, int, int, int, int]:
    """Order release milestones by semantic version (v0.1.1 < v0.2.0 < v0.2.x < v0.3.0), then ID."""
    m = _SEMVER_PREFIX_RE.match(title or "")
    if m:
        major = int(m.group(1))
        minor = int(m.group(2))
        patch_raw = m.group(3)
        if patch_raw is None:
            patch = 0
        elif patch_raw.lower() == "x":
            patch = 999_999
        else:
            patch = int(patch_raw)
        return (0, major, minor, patch, number)
    return (1, 0, 0, 0, number)


def detect_phase_from_roadmap(root: Path) -> str:
    try:
        cfg = gates.load_gates_config(root)
        title = cfg.get("phase", {}).get("title")
        if isinstance(title, str) and title.strip():
            return title.strip()
    except (FileNotFoundError, ValueError, OSError, KeyError):
        pass
    return "Phase 0 — Build & Verification"


def collect_workspace_metrics(root: Path) -> dict[str, Any]:
    """Compute local workspace crate, LOC, contract, and dependency metrics without silent lies."""
    warnings: list[str] = []
    max_direct = 25
    max_transitive = 120
    try:
        budgets = common.load_budgets(root)
        dep_cfg = budgets.get("dependencies", {})
        max_direct = int(dep_cfg.get("max_direct_deps", 25))
        max_transitive = int(dep_cfg.get("max_transitive_deps", 120))
    except (FileNotFoundError, tomllib.TOMLDecodeError, OSError) as exc:
        warnings.append(f"budgets.toml error: {exc}")

    env = common.toolchain_env()
    meta_no_deps: dict[str, Any] | None = None
    root_toml = root / "Cargo.toml"
    if root_toml.is_file():
        proc = common.run(
            ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(root_toml)],
            cwd=root,
            env=env,
        )
        if proc.returncode != 0:
            warnings.append(f"cargo metadata failed: {(proc.stderr or proc.stdout).strip()}")
        else:
            try:
                meta_no_deps = json.loads(proc.stdout)
            except json.JSONDecodeError as exc:
                warnings.append(f"cargo metadata invalid JSON: {exc}")

    crate_dirs = common.collect_all_crate_dirs(root, meta_no_deps)
    total_loc = 0
    for d in crate_dirs:
        if d.is_symlink():
            warnings.append(f"symlinked crate directory skipped in LOC count: {d.name}")
            continue
        try:
            total_loc += common.count_rust_loc(d)
        except (UnicodeDecodeError, OSError) as exc:
            warnings.append(f"LOC count failed for {d.name}: {exc}")
    contracts = sum(1 for d in crate_dirs if (d / "CONTRACT.md").is_file() and not (d / "CONTRACT.md").is_symlink())

    dep_summary = common.collect_dependency_summary(root, meta_no_deps, env)
    warnings.extend(dep_summary.errors)

    trans_count: int | None = (
        len(dep_summary.transitive_third_party_ids)
        if dep_summary.transitive_third_party_ids is not None
        else None
    )
    if meta_no_deps is None and (crate_dirs or root_toml.is_file()):
        trans_count = None

    return {
        "crates": len(crate_dirs),
        "contracts": contracts,
        "rust_loc": total_loc,
        "direct_deps": len(dep_summary.direct_third_party),
        "max_direct_deps": max_direct,
        "transitive_deps": trans_count,
        "max_transitive_deps": max_transitive,
        "warnings": warnings,
    }


def build_status(
    root: Path,
    raw_issues: list[dict[str, Any]],
    *,
    open_milestones: list[dict[str, Any]] | None = None,
    extra_warnings: list[str] | None = None,
    verify: bool = False,
    gates_report: dict[str, Any] | None = None,
    audit_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Assemble structured status report from issues, milestones, gates, audit, and workspace metrics."""
    queue = work.classify_queue(raw_issues)

    phase_title: str | None = None
    phase_ms_num: int | None = None
    if open_milestones:
        ordered = sorted(
            open_milestones,
            key=lambda m: milestone_sort_key(int(m.get("number", 9999)), str(m.get("title", ""))),
        )
        phase_ms_num = int(ordered[0]["number"])
        phase_title = str(ordered[0]["title"])
    else:
        open_ms = [
            (i.milestone_number, i.milestone_title)
            for i in queue["open"]
            if i.milestone_number is not None and i.milestone_title
        ]
        if open_ms:
            phase_ms_num, phase_title = min(open_ms, key=lambda x: milestone_sort_key(x[0], x[1]))

    if phase_title is None:
        phase_title = detect_phase_from_roadmap(root)

    if phase_ms_num is not None:
        completed_in_phase = sum(
            1 for i in queue["closed"] if i.milestone_number == phase_ms_num
        )
        open_in_phase = sum(
            1 for i in queue["open"] if i.milestone_number == phase_ms_num
        )
    else:
        completed_in_phase = len(queue["closed"])
        open_in_phase = len(queue["open"])

    metrics = collect_workspace_metrics(root)
    warnings = list(extra_warnings or []) + list(metrics.pop("warnings", []))

    if gates_report is None:
        gates_path = gates.gates_config_path(root)
        if not gates_path.is_file():
            if verify:
                raise FileNotFoundError(f"missing gates config: {gates_path}")
            warnings.append("tools/kest/gates.toml missing; phase gates not evaluated")
        else:
            gates_cfg = gates.load_gates_config(root)
            if verify:
                gates_report = gates.collect_and_save_evidence(root)
            else:
                live_metrics = {
                    "ci": {"verify_workflow_present": gates.check_ci_workflow_present(root)}
                }
                cached_metrics, stale_reason = gates.load_valid_evidence(root)
                gates_report = gates.evaluate_gates(
                    gates_cfg,
                    cached_metrics,
                    stale_reason=stale_reason,
                    live_metrics=live_metrics,
                )
            if audit_status is None:
                audit_cfg = gates_cfg["audit"]
                audit_status = gates.compute_audit_status(
                    root,
                    interval=int(audit_cfg["interval_landings"]),
                    prefix=str(audit_cfg["audit_commit_prefix"]),
                )

    if isinstance(audit_status, dict) and audit_status.get("error"):
        warnings.append(f"audit cadence unavailable: {audit_status['error']}")

    report: dict[str, Any] = {
        "phase": {
            "title": phase_title,
            "milestone_number": phase_ms_num,
            "open_issues": open_in_phase,
            "completed_issues": completed_in_phase,
        },
        "queue": {
            "p0_broken": len(queue["p0_broken"]),
            "in_progress": len(queue["in_progress"]),
            "ready_unblocked": len(queue["ready"]),
            "blocked": len(queue["blocked"]),
            "needs_decision": len(queue["needs_decision"]),
            "stale_claims": len(queue["stale"]),
            "completed_in_phase": completed_in_phase,
            "active_items": [
                {
                    "number": i.number,
                    "title": i.title,
                    "branch": i.claim.branch if i.claim else "",
                    "areas": list(i.areas),
                }
                for i in queue["in_progress"]
            ],
        },
        "needs_decision": [
            {"number": i.number, "title": i.title, "url": i.url}
            for i in queue["needs_decision"]
        ],
        "workspace": metrics,
        "warnings": warnings,
    }
    if gates_report is not None:
        report["gates"] = gates_report
    if audit_status is not None:
        report["audit"] = audit_status
    return report


def format_status_text(report: dict[str, Any]) -> str:
    phase = report["phase"]
    q = report["queue"]
    ws = report["workspace"]
    total_phase = phase["open_issues"] + phase["completed_issues"]

    lines = [
        f"Kest Status — {phase['title']}",
        f"  Phase progress : {phase['completed_issues']}/{total_phase} issues closed",
    ]

    gates_rep = report.get("gates")
    if isinstance(gates_rep, dict):
        passed = gates_rep["passed_count"]
        total = gates_rep["total_count"]
        if gates_rep.get("all_green"):
            banner = f"{gates_rep['verdict']} ({passed}/{total})"
        else:
            banner = f"{gates_rep['verdict']} ({passed}/{total} green)"
        lines.append(f"  Phase gates    : {banner}")

    audit = report.get("audit")
    if isinstance(audit, dict):
        if audit.get("error") or audit.get("landings_since_audit") is None:
            lines.append(f"  Audit cadence : unavailable ({audit.get('error') or 'unknown error'})")
        else:
            due_note = " — AUDIT DUE" if audit.get("audit_due") else ""
            lines.append(
                f"  Audit cadence : {audit['landings_since_audit']}/{audit['interval']} landings since last audit{due_note}"
            )

    if isinstance(gates_rep, dict):
        lines.append("")
        passed = gates_rep["passed_count"]
        total = gates_rep["total_count"]
        if gates_rep.get("all_green"):
            lines.append(f"{gates_rep['verdict']} ({passed}/{total})")
        else:
            lines.append(f"{gates_rep['verdict']} ({passed}/{total} green)")
        note = gates_rep.get("not_ready_reason") or gates_rep.get("stale_reason")
        if note and not gates_rep.get("all_green"):
            lines.append(f"  Note: {note}")
        for gate in gates_rep.get("gates", []):
            tag = "[GREEN]" if gate["passed"] else "[RED  ]"
            op_sym = gates.OP_SYMBOLS.get(gate["op"], gate["op"])
            rule = f"{op_sym} {gates.format_gate_value(gate['target'])}"
            if gate["status"] in ("MISSING", "STALE"):
                actual_str = gate["status"]
            else:
                actual_str = gates.format_gate_value(gate["actual"])
            lines.append(f"  {tag} {gate['id']:<30} actual={actual_str:<8} rule=({rule})")

    lines.extend(
        [
            "",
            "Queue:",
            f"  p0-broken      : {q['p0_broken']}",
            f"  in-progress    : {q['in_progress']}",
            f"  ready/unblocked: {q['ready_unblocked']}",
            f"  blocked        : {q['blocked']}",
            f"  needs-decision : {q['needs_decision']}",
        ]
    )
    if q.get("stale_claims", 0) > 0:
        lines.append(f"  stale claims   : {q['stale_claims']}")
    lines.append(f"  completed      : {q['completed_in_phase']}")

    if q["active_items"]:
        lines.append("")
        lines.append("Active work:")
        for item in q["active_items"]:
            branch = f" (branch: {item['branch']})" if item["branch"] else ""
            lines.append(f"  #{item['number']} {item['title']}{branch}")

    lines.append("")
    lines.append(f"Needs decision ({len(report['needs_decision'])}):")
    if not report["needs_decision"]:
        lines.append("  (none)")
    else:
        for item in report["needs_decision"]:
            url = f" — {item['url']}" if item.get("url") else ""
            lines.append(f"  #{item['number']} {item['title']}{url}")

    trans_str = "unknown" if ws["transitive_deps"] is None else str(ws["transitive_deps"])
    lines.extend(
        [
            "",
            "Workspace:",
            f"  crates         : {ws['crates']} ({ws['contracts']}/{ws['crates']} CONTRACT.md)",
            f"  rust LOC       : {ws['rust_loc']}",
            f"  direct deps    : {ws['direct_deps']}/{ws['max_direct_deps']}",
            f"  transitive deps: {trans_str}/{ws['max_transitive_deps']}",
        ]
    )

    warnings = report.get("warnings") or []
    if warnings:
        lines.append("")
        lines.append(f"Warnings ({len(warnings)}):")
        for w in warnings:
            lines.append(f"  ! {w}")

    return "\n".join(lines)


def fetch_open_milestones(root: Path) -> tuple[list[dict[str, Any]], str | None]:
    proc = common.run(
        ["gh", "api", "repos/{owner}/{repo}/milestones?state=open"],
        cwd=root,
    )
    if proc.returncode != 0:
        return [], f"gh api milestones failed: {(proc.stderr or proc.stdout).strip()}"
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return [], f"gh api milestones invalid JSON: {exc}"
    if not isinstance(data, list):
        return [], "gh api milestones returned unexpected payload"
    return data, None


def _emit_error(msg: str, *, as_json: bool) -> int:
    print(f"error: {msg}", file=sys.stderr)
    if as_json:
        print(json.dumps({"ok": False, "error": msg}, indent=2))
    return 1


def cmd_status(root: Path, *, verify: bool = False, as_json: bool = False) -> int:
    try:
        raw_issues = work.fetch_github_issues(root)
    except RuntimeError as exc:
        return _emit_error(str(exc), as_json=as_json)

    milestones, ms_warn = fetch_open_milestones(root)
    extra_warnings = [ms_warn] if ms_warn else []
    try:
        report = build_status(
            root,
            raw_issues,
            open_milestones=milestones,
            extra_warnings=extra_warnings,
            verify=verify,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        return _emit_error(str(exc), as_json=as_json)

    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_status_text(report))

    if verify:
        gates_rep = report.get("gates")
        if not (isinstance(gates_rep, dict) and gates_rep.get("all_green") is True):
            return 1
    return 0
