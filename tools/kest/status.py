"""Live scorecard skeleton (`./kest status`)."""

from __future__ import annotations

import json
from pathlib import Path
import re
import sys
import tomllib
from typing import Any

import common
import work

_ROADMAP_PHASE_RE = re.compile(r"^##\s+(Phase\s+\d+\s+[—-]\s+.+)$", re.MULTILINE)


def detect_phase_from_roadmap(root: Path) -> str:
    roadmap = root / "ROADMAP.md"
    if roadmap.is_file():
        try:
            m = _ROADMAP_PHASE_RE.search(roadmap.read_text(encoding="utf-8"))
            if m:
                return m.group(1).strip()
        except (UnicodeDecodeError, OSError):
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
) -> dict[str, Any]:
    """Assemble structured status report from issues, milestones, and workspace metrics."""
    queue = work.classify_queue(raw_issues)

    phase_title: str | None = None
    phase_ms_num: int | None = None
    if open_milestones:
        ordered = sorted(open_milestones, key=lambda m: int(m.get("number", 9999)))
        phase_ms_num = int(ordered[0]["number"])
        phase_title = str(ordered[0]["title"])
    else:
        open_ms = [
            (i.milestone_number, i.milestone_title)
            for i in queue["open"]
            if i.milestone_number is not None and i.milestone_title
        ]
        if open_ms:
            phase_ms_num, phase_title = min(open_ms, key=lambda x: x[0])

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

    return {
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


def format_status_text(report: dict[str, Any]) -> str:
    phase = report["phase"]
    q = report["queue"]
    ws = report["workspace"]
    total_phase = phase["open_issues"] + phase["completed_issues"]

    lines = [
        f"Kest Status — {phase['title']}",
        f"  Phase progress : {phase['completed_issues']}/{total_phase} issues closed",
        "",
        "Queue:",
        f"  p0-broken      : {q['p0_broken']}",
        f"  in-progress    : {q['in_progress']}",
        f"  ready/unblocked: {q['ready_unblocked']}",
        f"  blocked        : {q['blocked']}",
        f"  needs-decision : {q['needs_decision']}",
    ]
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


def cmd_status(root: Path, *, as_json: bool = False) -> int:
    try:
        raw_issues = work.fetch_github_issues(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    milestones, ms_warn = fetch_open_milestones(root)
    extra_warnings = [ms_warn] if ms_warn else []
    report = build_status(root, raw_issues, open_milestones=milestones, extra_warnings=extra_warnings)
    if as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_status_text(report))
    return 0
