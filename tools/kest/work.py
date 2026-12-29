"""Rolling-wave GitHub issue queue (`./kest work`)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import sys
from typing import Any

import common

CLAIM_TTL_HOURS = 24
_AREA_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?\*{0,2}(?:crate\s*/\s*area|crate|area)\*{0,2}\s*:\s*\*{0,2}\s*(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_DEPENDS_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?\*{0,2}depends\s+on\*{0,2}\s*:\s*\*{0,2}\s*(.*)$",
    re.IGNORECASE | re.MULTILINE,
)
_CONT_DEP_LINE_RE = re.compile(r"^(?:\s+[-*+]\s+|\s*[-*+]\s+|\s{2,})(.*)$")
_CLAIM_MARKER_RE = re.compile(r"<!--\s*kest-claim:\s*(\{.*?\})\s*-->", re.DOTALL)
_UNCLAIM_MARKER_RE = re.compile(r"<!--\s*kest-unclaim:\s*(\{.*?\})\s*-->", re.DOTALL)
_ISSUE_REF_RE = re.compile(r"#(\d+)")


@dataclass(frozen=True)
class ClaimInfo:
    branch: str
    claimed_at: datetime | None
    agent: str
    stale: bool
    nonce: str = ""


@dataclass(frozen=True)
class ParsedIssue:
    number: int
    title: str
    state: str
    labels: frozenset[str]
    milestone_number: int | None
    milestone_title: str | None
    areas: tuple[str, ...]
    depends_on: tuple[int, ...]
    claim: ClaimInfo | None
    updated_at: datetime | None
    url: str


def normalize_area(raw: str) -> str:
    cleaned = raw.strip().strip("`*").strip()
    if cleaned.lower() in ("", "none", "n/a"):
        return ""
    while cleaned.startswith("./"):
        cleaned = cleaned.removeprefix("./")
    if cleaned != "/":
        cleaned = cleaned.rstrip("/")
    return cleaned


def parse_areas(body: str) -> tuple[str, ...]:
    m = _AREA_LINE_RE.search(body or "")
    if not m:
        return ()
    parts: list[str] = []
    for chunk in m.group(1).split(","):
        area = normalize_area(chunk)
        if area and area not in parts:
            parts.append(area)
    return tuple(parts)


_METADATA_LABEL_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?\*{0,2}[A-Za-z][A-Za-z /_-]*\*{0,2}\s*:"
)
_BULLET_LINE_RE = re.compile(r"^(\s*)[-*+]\s+")


def parse_depends_on(body: str) -> tuple[int, ...]:
    text = body or ""
    m = _DEPENDS_LINE_RE.search(text)
    if not m:
        return ()
    rhs = m.group(1).strip().strip("`*").strip()
    if rhs.lower() in ("none", "n/a"):
        return ()

    nums: set[int] = set()
    if rhs:
        nums.update(int(n) for n in _ISSUE_REF_RE.findall(rhs))

    dep_line = m.group(0)
    bullet_match = _BULLET_LINE_RE.match(dep_line)
    min_indent = len(bullet_match.group(1)) + 1 if bullet_match else 0

    # Support indented/bulleted continuation lines directly below `Depends on:`.
    tail = text[m.end() :]
    if tail.startswith("\r\n"):
        tail = tail[2:]
    elif tail.startswith("\n"):
        tail = tail[1:]
    for line in tail.splitlines():
        if not line.strip():
            break
        if _AREA_LINE_RE.match(line) or _METADATA_LABEL_RE.match(line):
            break
        line_indent = len(line) - len(line.lstrip(" \t"))
        if line_indent < min_indent:
            break
        cm = _CONT_DEP_LINE_RE.match(line)
        if not cm:
            break
        found = _ISSUE_REF_RE.findall(cm.group(1))
        if not found:
            break
        nums.update(int(n) for n in found)

    return tuple(sorted(nums))


def parse_iso_utc(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def parse_active_claim(
    comments: list[dict[str, Any]],
    *,
    now: datetime,
    ttl_hours: int = CLAIM_TTL_HOURS,
) -> ClaimInfo | None:
    """Return the first non-stale kest-claim after the latest unclaim (first-writer-wins)."""
    active_claim: ClaimInfo | None = None
    last_stale_claim: ClaimInfo | None = None

    for comment in comments or []:
        body = comment.get("body") or ""
        events: list[tuple[int, str, str]] = []
        for m in _CLAIM_MARKER_RE.finditer(body):
            events.append((m.start(), "claim", m.group(1)))
        for m in _UNCLAIM_MARKER_RE.finditer(body):
            events.append((m.start(), "unclaim", m.group(1)))
        events.sort(key=lambda e: e[0])

        for _, kind, raw_json in events:
            if kind == "unclaim":
                active_claim = None
                last_stale_claim = None
                continue
            try:
                payload = json.loads(raw_json)
            except json.JSONDecodeError:
                continue
            claimed_at = parse_iso_utc(payload.get("claimed_at"))
            stale = (
                claimed_at is not None
                and (now - claimed_at) >= timedelta(hours=ttl_hours)
            )
            info = ClaimInfo(
                branch=str(payload.get("branch", "")),
                claimed_at=claimed_at,
                agent=str(payload.get("agent", "")),
                stale=stale,
                nonce=str(payload.get("nonce", "")),
            )
            if not stale:
                if active_claim is None:
                    active_claim = info
            elif active_claim is None:
                last_stale_claim = info

    return active_claim if active_claim is not None else last_stale_claim


def areas_collide(a: str, b: str) -> bool:
    return a == b or a.startswith(b + "/") or b.startswith(a + "/")


def parse_issue(raw: dict[str, Any], *, now: datetime, ttl_hours: int = CLAIM_TTL_HOURS) -> ParsedIssue:
    labels = frozenset(
        lbl["name"] if isinstance(lbl, dict) else str(lbl)
        for lbl in (raw.get("labels") or [])
    )
    milestone = raw.get("milestone") or {}
    ms_num = milestone.get("number") if isinstance(milestone, dict) else None
    ms_title = milestone.get("title") if isinstance(milestone, dict) else None
    claim = parse_active_claim(raw.get("comments") or [], now=now, ttl_hours=ttl_hours)
    updated_at = parse_iso_utc(raw.get("updatedAt") or raw.get("updated_at"))
    return ParsedIssue(
        number=int(raw["number"]),
        title=str(raw.get("title", "")),
        state=str(raw.get("state", "OPEN")).upper(),
        labels=labels,
        milestone_number=ms_num,
        milestone_title=ms_title,
        areas=parse_areas(raw.get("body") or ""),
        depends_on=parse_depends_on(raw.get("body") or ""),
        claim=claim,
        updated_at=updated_at,
        url=str(raw.get("url") or raw.get("html_url") or ""),
    )


def _is_orphan_in_progress_stale(issue: ParsedIssue, *, now: datetime, ttl_hours: int) -> bool:
    """An `in-progress` label with no claim comment expires after ttl_hours since updatedAt."""
    return (
        issue.claim is None
        and issue.updated_at is not None
        and (now - issue.updated_at) >= timedelta(hours=ttl_hours)
    )


def classify_queue(
    raw_issues: list[dict[str, Any]],
    *,
    now: datetime | None = None,
    ttl_hours: int = CLAIM_TTL_HOURS,
) -> dict[str, Any]:
    """Classify all issues into active, next (p0 first), blocked, needs-decision, stale, closed."""
    now_dt = now or datetime.now(timezone.utc)
    parsed = [parse_issue(item, now=now_dt, ttl_hours=ttl_hours) for item in raw_issues]
    state_by_num = {item.number: item.state for item in parsed}

    open_issues = sorted((i for i in parsed if i.state == "OPEN"), key=lambda i: i.number)
    closed_issues = sorted((i for i in parsed if i.state != "OPEN"), key=lambda i: i.number)

    in_progress: list[ParsedIssue] = []
    stale: list[ParsedIssue] = []
    needs_decision: list[ParsedIssue] = []

    for issue in open_issues:
        if "needs-decision" in issue.labels:
            needs_decision.append(issue)
        if "in-progress" in issue.labels:
            if (issue.claim is not None and issue.claim.stale) or _is_orphan_in_progress_stale(
                issue, now=now_dt, ttl_hours=ttl_hours
            ):
                stale.append(issue)
            else:
                in_progress.append(issue)

    active_nums = {i.number for i in in_progress}
    decision_nums = {i.number for i in needs_decision}

    active_area_owners: list[tuple[str, int]] = [
        (area, issue.number) for issue in in_progress for area in issue.areas
    ]

    p0_next: list[ParsedIssue] = []
    ready_next: list[ParsedIssue] = []
    blocked: list[dict[str, Any]] = []

    for issue in open_issues:
        if issue.number in active_nums or issue.number in decision_nums:
            continue

        unmet_deps = [d for d in issue.depends_on if state_by_num.get(d) != "CLOSED"]
        collisions = sorted(
            {
                owner_id
                for area in issue.areas
                for active_area, owner_id in active_area_owners
                if areas_collide(area, active_area)
            }
        )

        if "p0-broken" in issue.labels:
            p0_next.append(issue)
            continue

        if unmet_deps or collisions:
            reasons: list[str] = []
            if unmet_deps:
                reasons.append("depends on " + ", ".join(f"#{d}" for d in unmet_deps))
            if collisions:
                reasons.append("area claimed by " + ", ".join(f"#{c}" for c in collisions))
            blocked.append(
                {
                    "issue": issue,
                    "unmet_deps": unmet_deps,
                    "area_collisions": collisions,
                    "reason": "; ".join(reasons),
                }
            )
        else:
            ready_next.append(issue)

    ready_next.sort(key=lambda i: (0 if "ready" in i.labels else 1, i.number))
    ordered_next = p0_next + ready_next

    return {
        "now": now_dt,
        "all_parsed": parsed,
        "state_by_num": state_by_num,
        "open": open_issues,
        "closed": closed_issues,
        "next": ordered_next,
        "p0_broken": p0_next,
        "ready": ready_next,
        "in_progress": in_progress,
        "stale": stale,
        "blocked": blocked,
        "needs_decision": needs_decision,
    }


def _decode_paginated_json_arrays(raw: str) -> list[dict[str, Any]]:
    """Decode one or more concatenated JSON arrays emitted by `gh api --paginate`."""
    decoder = json.JSONDecoder()
    idx = 0
    n = len(raw)
    items: list[dict[str, Any]] = []
    while idx < n:
        while idx < n and raw[idx].isspace():
            idx += 1
        if idx >= n:
            break
        chunk, idx = decoder.raw_decode(raw, idx)
        if isinstance(chunk, list):
            items.extend(chunk)
    return items


def fetch_github_issues(root: Path) -> list[dict[str, Any]]:
    """Fetch all open issues (with comments) plus all paginated closed issues (no 200-cap truncation)."""
    open_proc = common.run(
        [
            "gh",
            "issue",
            "list",
            "--state",
            "open",
            "--limit",
            "1000",
            "--json",
            "number,title,state,labels,milestone,body,comments,url,updatedAt",
        ],
        cwd=root,
    )
    if open_proc.returncode != 0:
        raise RuntimeError(f"gh issue list (open) failed: {(open_proc.stderr or open_proc.stdout).strip()}")
    try:
        open_issues: list[dict[str, Any]] = json.loads(open_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh issue list (open) returned invalid JSON: {exc}") from exc

    closed_proc = common.run(
        [
            "gh",
            "api",
            "--paginate",
            "repos/{owner}/{repo}/issues?state=closed&per_page=100",
        ],
        cwd=root,
    )
    if closed_proc.returncode != 0:
        raise RuntimeError(
            f"gh api (closed issues) failed: {(closed_proc.stderr or closed_proc.stdout).strip()}"
        )
    try:
        closed_raw = _decode_paginated_json_arrays(closed_proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"gh api (closed issues) returned invalid JSON: {exc}") from exc

    open_nums = {int(i["number"]) for i in open_issues}
    merged = list(open_issues)
    for item in closed_raw:
        if "pull_request" in item:
            continue
        num = int(item["number"])
        if num in open_nums:
            continue
        ms = item.get("milestone")
        merged.append(
            {
                "number": num,
                "title": item.get("title", ""),
                "state": "CLOSED",
                "labels": item.get("labels") or [],
                "milestone": (
                    {"number": ms.get("number"), "title": ms.get("title")}
                    if isinstance(ms, dict)
                    else None
                ),
                "body": item.get("body") or "",
                "comments": [],
                "url": item.get("html_url") or "",
                "updatedAt": item.get("updated_at"),
            }
        )
    return merged


def _issue_to_dict(issue: ParsedIssue) -> dict[str, Any]:
    claim_dict = None
    if issue.claim is not None:
        claim_dict = {
            "branch": issue.claim.branch,
            "claimed_at": (
                issue.claim.claimed_at.strftime("%Y-%m-%dT%H:%M:%SZ")
                if issue.claim.claimed_at
                else None
            ),
            "agent": issue.claim.agent,
            "stale": issue.claim.stale,
            "nonce": issue.claim.nonce,
        }
    return {
        "number": issue.number,
        "title": issue.title,
        "state": issue.state,
        "labels": sorted(issue.labels),
        "milestone": issue.milestone_title,
        "areas": list(issue.areas),
        "depends_on": list(issue.depends_on),
        "claim": claim_dict,
        "url": issue.url,
    }


def format_next_text(queue: dict[str, Any]) -> str:
    lines: list[str] = []
    next_items: list[ParsedIssue] = queue["next"]
    in_progress: list[ParsedIssue] = queue["in_progress"]
    blocked: list[dict[str, Any]] = queue["blocked"]
    needs_decision: list[ParsedIssue] = queue["needs_decision"]
    stale_nums = {i.number for i in queue["stale"]}

    lines.append(f"Next claimable ({len(next_items)}):")
    if not next_items:
        lines.append("  (none)")
    else:
        for issue in next_items:
            tags: list[str] = []
            if "p0-broken" in issue.labels:
                tags.append("P0-BROKEN")
            if "ready" in issue.labels:
                tags.append("ready")
            if issue.number in stale_nums:
                tags.append("stale-claim")
            tag_str = f" [{' '.join(tags)}]" if tags else ""
            area_str = f" (area: {', '.join(issue.areas)})" if issue.areas else ""
            lines.append(f"  #{issue.number}{tag_str} {issue.title}{area_str}")

    lines.append(f"\nIn progress ({len(in_progress)}):")
    if not in_progress:
        lines.append("  (none)")
    else:
        for issue in in_progress:
            branch = issue.claim.branch if issue.claim and issue.claim.branch else "unknown-branch"
            area_str = f" [{', '.join(issue.areas)}]" if issue.areas else ""
            lines.append(f"  #{issue.number} {issue.title}{area_str} (branch: {branch})")

    lines.append(f"\nBlocked ({len(blocked)}):")
    if not blocked:
        lines.append("  (none)")
    else:
        for entry in blocked:
            issue = entry["issue"]
            lines.append(f"  #{issue.number} {issue.title} — {entry['reason']}")

    if needs_decision:
        lines.append(f"\nNeeds decision ({len(needs_decision)}):")
        for issue in needs_decision:
            lines.append(f"  #{issue.number} {issue.title}")

    return "\n".join(lines)


def validate_claim(issue_id: int, queue: dict[str, Any]) -> tuple[ParsedIssue | None, str | None]:
    """Validate whether `issue_id` can be claimed given the classified queue."""
    by_num = {i.number: i for i in queue["all_parsed"]}
    issue = by_num.get(issue_id)
    if issue is None:
        return None, f"Issue #{issue_id} not found"
    if issue.state != "OPEN":
        return None, f"Issue #{issue_id} is {issue.state}, not OPEN"
    if "needs-decision" in issue.labels:
        return None, f"Issue #{issue_id} is labeled needs-decision and cannot be claimed"
    if any(i.number == issue_id for i in queue["in_progress"]):
        branch = issue.claim.branch if issue.claim else "unknown"
        return None, f"Issue #{issue_id} is already actively in-progress (branch: {branch})"

    for entry in queue["blocked"]:
        if entry["issue"].number == issue_id:
            return None, f"Issue #{issue_id} is blocked: {entry['reason']}"

    return issue, None


def _current_branch(root: Path, fallback: str) -> str:
    proc = common.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root)
    if proc.returncode == 0:
        name = proc.stdout.strip()
        if name and name != "HEAD":
            return name
    return fallback


def cmd_work_next(root: Path, *, as_json: bool = False) -> int:
    try:
        raw_issues = fetch_github_issues(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    queue = classify_queue(raw_issues)
    if as_json:
        payload = {
            "next": [_issue_to_dict(i) for i in queue["next"]],
            "in_progress": [_issue_to_dict(i) for i in queue["in_progress"]],
            "stale": [_issue_to_dict(i) for i in queue["stale"]],
            "blocked": [
                {
                    **_issue_to_dict(e["issue"]),
                    "unmet_deps": e["unmet_deps"],
                    "area_collisions": e["area_collisions"],
                    "reason": e["reason"],
                }
                for e in queue["blocked"]
            ],
            "needs_decision": [_issue_to_dict(i) for i in queue["needs_decision"]],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_next_text(queue))
    return 0


def cmd_work_claim(
    root: Path,
    issue_id: int,
    *,
    branch: str | None = None,
    agent: str | None = None,
    as_json: bool = False,
) -> int:
    try:
        raw_issues = fetch_github_issues(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    queue = classify_queue(raw_issues)
    issue, err = validate_claim(issue_id, queue)
    if err or issue is None:
        print(f"error: {err}", file=sys.stderr)
        return 1

    branch_name = branch or _current_branch(root, f"issue-{issue_id}")
    agent_name = agent or os.environ.get("KEST_AGENT", "kest-agent")
    now_dt = datetime.now(timezone.utc)
    now_iso = now_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    nonce = secrets.token_hex(8)

    # Post claim comment with unique nonce, label in-progress, then verify we won the race.
    meta = json.dumps(
        {"branch": branch_name, "claimed_at": now_iso, "agent": agent_name, "nonce": nonce}
    )
    body = f"<!-- kest-claim: {meta} -->\nClaimed on branch `{branch_name}` at `{now_iso}`."
    comment_proc = common.run(["gh", "issue", "comment", str(issue_id), "--body", body], cwd=root)
    if comment_proc.returncode != 0:
        print(
            f"error: gh issue comment failed: {(comment_proc.stderr or comment_proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1

    edit_cmd = ["gh", "issue", "edit", str(issue_id), "--add-label", "in-progress"]
    if "ready" in issue.labels:
        edit_cmd.extend(["--remove-label", "ready"])
    edit_proc = common.run(edit_cmd, cwd=root)
    if edit_proc.returncode != 0:
        print(
            f"error: gh issue edit failed: {(edit_proc.stderr or edit_proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1

    # Re-fetch comments to verify our nonce is the first active claim (TOCTOU guard).
    verify_proc = common.run(
        ["gh", "issue", "view", str(issue_id), "--json", "comments"],
        cwd=root,
    )
    if verify_proc.returncode != 0:
        print(
            f"error: gh issue view verification failed: {(verify_proc.stderr or verify_proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1
    try:
        verified = json.loads(verify_proc.stdout)
    except json.JSONDecodeError as exc:
        print(f"error: invalid JSON from gh issue view: {exc}", file=sys.stderr)
        return 1

    winner = parse_active_claim(verified.get("comments") or [], now=datetime.now(timezone.utc))
    if winner is None or winner.nonce != nonce:
        owner_desc = (
            f"branch `{winner.branch}` (agent `{winner.agent}`)" if winner else "another claim"
        )
        print(
            f"error: claim race lost on #{issue_id}; active claim belongs to {owner_desc}",
            file=sys.stderr,
        )
        return 1

    if as_json:
        print(
            json.dumps(
                {
                    "claimed": issue_id,
                    "branch": branch_name,
                    "claimed_at": now_iso,
                    "agent": agent_name,
                    "nonce": nonce,
                },
                indent=2,
            )
        )
    else:
        print(f"Claimed #{issue_id} ({issue.title}) on branch `{branch_name}` at {now_iso}")
    return 0


def cmd_work_unclaim(
    root: Path,
    issue_id: int,
    *,
    agent: str | None = None,
    as_json: bool = False,
) -> int:
    try:
        raw_issues = fetch_github_issues(root)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    queue = classify_queue(raw_issues)
    by_num = {i.number: i for i in queue["all_parsed"]}
    issue = by_num.get(issue_id)
    if issue is None:
        print(f"error: Issue #{issue_id} not found", file=sys.stderr)
        return 1
    if issue.state != "OPEN":
        print(f"error: Issue #{issue_id} is {issue.state}, not OPEN", file=sys.stderr)
        return 1
    if "in-progress" not in issue.labels:
        print(f"error: Issue #{issue_id} is not labeled in-progress", file=sys.stderr)
        return 1

    agent_name = agent or os.environ.get("KEST_AGENT", "kest-agent")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    state_by_num = queue["state_by_num"]
    deps_satisfied = all(state_by_num.get(d) == "CLOSED" for d in issue.depends_on)

    # Post the unclaim marker BEFORE editing labels so partial failure never leaves
    # an unclosed claim marker after `in-progress` is removed (retry remains idempotent).
    meta = json.dumps({"unclaimed_at": now_iso, "agent": agent_name})
    body = f"<!-- kest-unclaim: {meta} -->\nUnclaimed at `{now_iso}`."
    comment_proc = common.run(["gh", "issue", "comment", str(issue_id), "--body", body], cwd=root)
    if comment_proc.returncode != 0:
        print(
            f"error: gh issue comment failed: {(comment_proc.stderr or comment_proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1

    edit_cmd = ["gh", "issue", "edit", str(issue_id), "--remove-label", "in-progress"]
    if (
        deps_satisfied
        and "p0-broken" not in issue.labels
        and "needs-decision" not in issue.labels
    ):
        edit_cmd.extend(["--add-label", "ready"])

    edit_proc = common.run(edit_cmd, cwd=root)
    if edit_proc.returncode != 0:
        print(
            f"error: gh issue edit failed: {(edit_proc.stderr or edit_proc.stdout).strip()}",
            file=sys.stderr,
        )
        return 1

    if as_json:
        print(json.dumps({"unclaimed": issue_id, "unclaimed_at": now_iso, "agent": agent_name}, indent=2))
    else:
        print(f"Unclaimed #{issue_id} ({issue.title}) at {now_iso}")
    return 0
