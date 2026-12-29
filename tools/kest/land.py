"""Rebase, verify, open/update PR, and submit to the GitHub merge queue (`./kest land`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import sys
import time
from typing import Any, Sequence

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import common  # noqa: E402

SENSITIVE_PREFIXES: tuple[str, ...] = (
    "kernel/",
    "crates/kest-init/",
    "crates/kest-store/",
    "crates/kest-state/",
    "crates/kest-cap/",
    "crates/kest-pal/",
    "tools/kest/",
)

_BRANCH_ISSUE_RE = re.compile(
    r"(?:^|[/\-_])(?:issue|fix)[-/_](\d+)(?:$|[/\-_])",
    re.IGNORECASE,
)
_CLOSES_ANY_RE = re.compile(
    r"\b(?:closes|fixes|resolves)\s+#(\d+)\b",
    re.IGNORECASE,
)
_GIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def infer_issue_id(
    explicit_issue: int | None,
    branch: str,
    commit_messages: str,
) -> int | None:
    """Infer tracked issue ID strictly from `--issue`, `issue-<N>`/`fix-<N>` branch, or `Closes #<N>`."""
    if explicit_issue is not None:
        return explicit_issue if (not isinstance(explicit_issue, bool) and explicit_issue > 0) else None

    if m := _BRANCH_ISSUE_RE.search(branch or ""):
        val = int(m.group(1))
        if val > 0:
            return val

    if m := _CLOSES_ANY_RE.search(commit_messages or ""):
        val = int(m.group(1))
        if val > 0:
            return val

    return None


def detect_sensitive_paths(changed_files: Sequence[str]) -> list[str]:
    """Return sorted changed files under sensitive paths requiring fresh-context review."""
    matched: list[str] = []
    for raw_path in changed_files:
        norm = raw_path
        while norm.startswith("./"):
            norm = norm.removeprefix("./")
        if not norm:
            continue
        if any(norm.startswith(prefix) for prefix in SENSITIVE_PREFIXES):
            matched.append(norm)
    return sorted(set(matched))


def has_closes_issue(body: str, issue_id: int) -> bool:
    return (
        re.search(
            rf"\b(?:closes|fixes|resolves)\s+#{issue_id}\b",
            body or "",
            re.IGNORECASE,
        )
        is not None
    )


def ensure_closes_issue(body: str, issue_id: int) -> str:
    if has_closes_issue(body, issue_id):
        return body
    trimmed = (body or "").rstrip()
    if not trimmed:
        return f"Closes #{issue_id}\n"
    return f"{trimmed}\n\nCloses #{issue_id}\n"


def has_independent_review(body: str, reviewer: str) -> bool:
    escaped = re.escape(reviewer.strip())
    return re.search(rf"(?im)^Independent review:\s*{escaped}\s*$", body or "") is not None


def ensure_independent_review(body: str, reviewer: str) -> str:
    cleaned = reviewer.strip()
    if not cleaned or has_independent_review(body, cleaned):
        return body
    trimmed = (body or "").rstrip()
    line = f"Independent review: {cleaned}"
    if not trimmed:
        return line + "\n"
    return f"{trimmed}\n\n{line}\n"


def ensure_skip_look_note(body: str) -> str:
    note = "Tier 2 (./kest look): SKIPPED (--skip-look)"
    if note in (body or ""):
        return body
    trimmed = (body or "").rstrip()
    if not trimmed:
        return note + "\n"
    return f"{trimmed}\n\n{note}\n"


def build_pr_body(
    issue_id: int,
    verification_steps: Sequence[dict[str, Any]],
    sensitive_files: Sequence[str],
    *,
    reviewed_by: str | None = None,
    skip_look: bool = False,
) -> str:
    """Build a structured PR body with `Closes #<id>`, verification results, and review metadata."""
    lines = [f"Closes #{issue_id}", "", "## Local Verification"]
    if not verification_steps and not skip_look:
        lines.append("- (no local verification steps recorded)")
    else:
        for step in verification_steps:
            status = "PASS" if step.get("passed") else "FAIL"
            elapsed = step.get("elapsed_s")
            timing = f" ({elapsed:.2f}s)" if isinstance(elapsed, (int, float)) else ""
            lines.append(f"- [{status}] `{step['command']}`{timing}")
        if skip_look:
            lines.append("- [SKIPPED] Tier 2 (./kest look): SKIPPED (--skip-look)")

    if sensitive_files:
        lines.extend(
            [
                "",
                "## Fresh-Context Review Required (`CONTRIBUTING.md`)",
                "This branch touches sensitive paths requiring independent fresh-context review before landing:",
            ]
        )
        for path in sensitive_files[:25]:
            lines.append(f"- `{path}`")
        if len(sensitive_files) > 25:
            lines.append(f"- ... and {len(sensitive_files) - 25} more file(s)")
        if reviewed_by and reviewed_by.strip():
            lines.extend(["", f"Independent review: {reviewed_by.strip()}"])
    elif reviewed_by and reviewed_by.strip():
        lines.extend(["", f"Independent review: {reviewed_by.strip()}"])
    return "\n".join(lines) + "\n"


def _emit_error(msg: str, *, as_json: bool, details: dict[str, Any] | None = None) -> int:
    print(f"error: {msg}", file=sys.stderr)
    if as_json:
        payload: dict[str, Any] = {"ok": False, "error": msg}
        if details:
            payload.update(details)
        print(json.dumps(payload, indent=2))
    return 1


def _resolve_base_ref(root: Path, base: str) -> str:
    origin_ref = f"origin/{base}"
    check = common.run(["git", "rev-parse", "--verify", "--quiet", origin_ref], cwd=root)
    if check.returncode == 0:
        return origin_ref
    return base


def _remote_default_branch(root: Path) -> str | None:
    proc = common.run(["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], cwd=root)
    if proc.returncode != 0:
        return None
    val = proc.stdout.strip()
    if val.startswith("origin/"):
        val = val.removeprefix("origin/")
    return val or None


def _commits_ahead_count(root: Path, ref: str) -> tuple[int | None, str | None]:
    proc = common.run(["git", "rev-list", "--count", f"{ref}..HEAD"], cwd=root)
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout).strip() or f"git rev-list {ref}..HEAD failed"
    try:
        return int(proc.stdout.strip()), None
    except ValueError:
        return None, f"unexpected git rev-list output: {proc.stdout!r}"


def _changed_files_vs_base(root: Path, base: str) -> tuple[list[str], str | None]:
    ref = _resolve_base_ref(root, base)
    proc = common.run(["git", "diff", "--name-only", "--no-renames", "-z", f"{ref}...HEAD"], cwd=root)
    if proc.returncode != 0:
        return [], (proc.stderr or proc.stdout).strip() or f"git diff against {ref} failed"
    files = [entry for entry in proc.stdout.split("\0") if entry]
    return files, None


def _commit_messages_vs_base(root: Path, base: str) -> tuple[str, str | None]:
    ref = _resolve_base_ref(root, base)
    proc = common.run(["git", "log", "--format=%B", f"{ref}..HEAD"], cwd=root)
    if proc.returncode != 0:
        return "", (proc.stderr or proc.stdout).strip() or f"git log {ref}..HEAD failed"
    return proc.stdout, None


def _get_head_sha(root: Path) -> tuple[str | None, str | None]:
    proc = common.run(["git", "rev-parse", "HEAD"], cwd=root)
    if proc.returncode != 0:
        return None, (proc.stderr or proc.stdout).strip() or "git rev-parse HEAD failed"
    sha = proc.stdout.strip().lower()
    if not _GIT_SHA_RE.match(sha):
        return None, f"unexpected git HEAD SHA: {sha!r}"
    return sha, None


def _default_pr_title(root: Path, issue_id: int, branch: str) -> str:
    proc = common.run(["git", "log", "-1", "--format=%s", "HEAD"], cwd=root)
    if proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    return f"Issue #{issue_id}: {branch}"


def _verify_issue_is_open(root: Path, issue_id: int) -> str | None:
    """Confirm `#<issue_id>` is an OPEN non-PR GitHub issue."""
    proc = common.run(["gh", "api", f"repos/{{owner}}/{{repo}}/issues/{issue_id}"], cwd=root)
    if proc.returncode != 0:
        return f"failed to verify GitHub issue #{issue_id}: {(proc.stderr or proc.stdout).strip()}"
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return f"gh api issue #{issue_id} returned invalid JSON: {exc}"
    if not isinstance(data, dict):
        return f"gh api issue #{issue_id} returned unexpected payload"
    if "pull_request" in data:
        return f"#{issue_id} is a pull request, not a tracked issue"
    state = str(data.get("state", "")).lower()
    if state != "open":
        return f"issue #{issue_id} is not open (state={state or 'unknown'})"
    return None


def _check_base_merge_protection(root: Path, base: str) -> tuple[bool, str]:
    """Verify `base` enforces a merge queue or required status checks before auto-merge."""
    rules_proc = common.run(["gh", "api", f"repos/{{owner}}/{{repo}}/rules/branches/{base}"], cwd=root)
    if rules_proc.returncode == 0:
        try:
            rules = json.loads(rules_proc.stdout or "[]")
        except json.JSONDecodeError:
            rules = []
        if isinstance(rules, list):
            for rule in rules:
                if not isinstance(rule, dict):
                    continue
                rtype = rule.get("type")
                if rtype == "merge_queue":
                    return True, "merge_queue ruleset"
                if rtype == "required_status_checks":
                    params = rule.get("parameters") or {}
                    checks_list = params.get("required_status_checks") if isinstance(params, dict) else None
                    if not isinstance(checks_list, list) or len(checks_list) > 0:
                        return True, "required_status_checks ruleset"

    prot_proc = common.run(["gh", "api", f"repos/{{owner}}/{{repo}}/branches/{base}/protection"], cwd=root)
    if prot_proc.returncode == 0:
        try:
            prot = json.loads(prot_proc.stdout or "{}")
        except json.JSONDecodeError:
            prot = {}
        if isinstance(prot, dict):
            rsc = prot.get("required_status_checks")
            if isinstance(rsc, dict) and (rsc.get("contexts") or rsc.get("checks")):
                return True, "branch protection required_status_checks"

    return (
        False,
        f"base branch '{base}' has neither a merge queue nor required status checks configured; "
        "refusing unguarded auto-merge (configure a ruleset/branch protection or re-run with --no-merge)",
    )


_PR_NUMBER_RE = re.compile(r"/pull/(\d+)(?:[/?#]|$)")
_PR_MERGE_STATE_QUERY = (
    "query($owner:String!,$repo:String!,$number:Int!){"
    "repository(owner:$owner,name:$repo){"
    "pullRequest(number:$number){"
    "state mergeQueueEntry{position state} autoMergeRequest{enabledAt}"
    "}}}"
)


def _inspect_pr_merge_state(root: Path, pr_url: str) -> tuple[str, str | None]:
    m = _PR_NUMBER_RE.search(pr_url)
    if not m:
        return "unknown", f"could not parse PR number from URL: {pr_url!r}"
    pr_num = int(m.group(1))
    proc = common.run(
        [
            "gh",
            "api",
            "graphql",
            "-F",
            "owner={owner}",
            "-F",
            "repo={repo}",
            "-F",
            f"number={pr_num}",
            "-f",
            f"query={_PR_MERGE_STATE_QUERY}",
        ],
        cwd=root,
    )
    if proc.returncode != 0:
        return "unknown", f"gh api graphql failed: {(proc.stderr or proc.stdout).strip()}"
    try:
        payload = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError as exc:
        return "unknown", f"gh api graphql returned invalid JSON: {exc}"
    if not isinstance(payload, dict):
        return "unknown", "gh api graphql returned unexpected payload"
    if payload.get("errors"):
        return "unknown", f"gh api graphql errors: {payload['errors']}"
    pr = (
        (payload.get("data") or {}).get("repository") or {}
    ).get("pullRequest")
    if not isinstance(pr, dict):
        return "unknown", f"gh api graphql returned null pullRequest for #{pr_num}"
    if str(pr.get("state", "")).upper() == "MERGED":
        return "merged", None
    if pr.get("mergeQueueEntry"):
        return "queued", None
    if pr.get("autoMergeRequest"):
        return "auto-merge-enabled", None
    return "pending", None


def _build_verification_plan(root: Path, *, skip_look: bool) -> list[tuple[str, list[str], dict[str, str]]]:
    kest_bin = [sys.executable, str(root / "kest")]
    base_env = common.toolchain_env()
    sim_env = dict(base_env, SEED="42")
    steps: list[tuple[str, list[str], dict[str, str]]] = [
        ("tier0_fmt", ["cargo", "fmt", "--all", "--", "--check"], base_env),
        ("tier0_check", [*kest_bin, "check"], base_env),
        ("tier0_self_test", [*kest_bin, "check", "--self-test"], base_env),
        ("tier1_sim", [*kest_bin, "sim"], sim_env),
        ("tier2_test", [*kest_bin, "test", "--all", "--skip-prereqs"], base_env),
    ]
    if not skip_look:
        steps.append(("tier2_look", [*kest_bin, "look"], base_env))
    return steps


def _display_step_command(name: str) -> str:
    return {
        "tier0_fmt": "cargo fmt --all -- --check",
        "tier0_check": "./kest check",
        "tier0_self_test": "./kest check --self-test",
        "tier1_sim": "SEED=42 ./kest sim",
        "tier2_test": "./kest test --all --skip-prereqs",
        "tier2_look": "./kest look",
    }.get(name, name)


def _format_land_text(result: dict[str, Any]) -> str:
    mode = "Dry-Run Plan" if result.get("dry_run") else "Landed"
    lines = [
        f"kest land ({mode}): branch `{result['branch']}` -> `{result['base']}` (Closes #{result['issue_id']})",
        f"  PR title      : {result['title']}",
        f"  Rebase        : {'would rebase on origin/' + result['base'] if result.get('dry_run') and not result.get('no_rebase') else ('rebased' if result.get('rebased') else 'skipped')}",
    ]
    if result["fresh_review_required"]:
        reviewer = result.get("reviewed_by")
        rev_suffix = f" (reviewed by: {reviewer})" if reviewer else " (pending independent review)"
        lines.append(
            f"  Fresh review  : REQUIRED ({len(result['sensitive_files'])} sensitive file(s) touched){rev_suffix}"
        )
        for path in result["sensitive_files"][:10]:
            lines.append(f"    - {path}")
        if len(result["sensitive_files"]) > 10:
            lines.append(f"    - ... (+{len(result['sensitive_files']) - 10} more)")
    else:
        lines.append("  Fresh review  : not required (no sensitive paths touched)")

    if result.get("dry_run"):
        lines.append("  Verification  : " + ", ".join(result["planned_verification"]))
        if result.get("skip_look"):
            lines.append("  Look tier     : SKIPPED (--skip-look; implies --no-merge)")
        merge_note = (
            "skip (--skip-look implies --no-merge)"
            if (result.get("skip_look") and not result.get("no_merge"))
            else ("skip (--no-merge)" if result.get("effective_no_merge") else "submit to merge queue / auto-merge (--auto --squash)")
        )
        lines.append(f"  Merge action  : {merge_note}")
    else:
        lines.append("  Verification  :")
        for step in result.get("verification", []):
            tag = "PASS" if step["passed"] else "FAIL"
            lines.append(f"    [{tag}] {step['command']} ({step['elapsed_s']:.2f}s)")
        if result.get("skip_look"):
            lines.append("    [SKIP] Tier 2 (./kest look): SKIPPED (--skip-look)")
        pr = result.get("pr") or {}
        if pr.get("url"):
            lines.append(f"  PR ({pr.get('action', 'ready')}) : {pr['url']}")
        lines.append(f"  Merge state   : {result.get('merge_status', 'unknown')}")
    return "\n".join(lines)


def cmd_land(
    root: Path,
    *,
    issue_id: int | None = None,
    base: str = "main",
    title: str | None = None,
    reviewed_by: str | None = None,
    skip_look: bool = False,
    no_rebase: bool = False,
    no_merge: bool = False,
    dry_run: bool = False,
    as_json: bool = False,
) -> int:
    """Validate branch, rebase, run Tiers 0-2 locally, push, open/update PR, and enqueue merge."""
    root = root.resolve()
    reviewer = (reviewed_by or "").strip() or None
    effective_no_merge = bool(no_merge or skip_look)

    if issue_id is not None and (isinstance(issue_id, bool) or issue_id <= 0):
        return _emit_error(f"--issue must be a positive integer, got {issue_id!r}", as_json=as_json)

    # 1. Validate clean working tree (including all untracked files) and non-protected branch.
    st_proc = common.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root)
    if st_proc.returncode != 0:
        return _emit_error(
            f"git status failed: {(st_proc.stderr or st_proc.stdout).strip()}",
            as_json=as_json,
        )
    if st_proc.stdout.strip():
        return _emit_error(
            "working tree is dirty; commit or stash changes before running `./kest land`",
            as_json=as_json,
        )

    br_proc = common.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=root)
    if br_proc.returncode != 0:
        return _emit_error(
            f"git rev-parse HEAD failed: {(br_proc.stderr or br_proc.stdout).strip()}",
            as_json=as_json,
        )
    branch = br_proc.stdout.strip()
    if not branch or branch == "HEAD":
        return _emit_error(
            "HEAD is detached; checkout a named feature branch before landing",
            as_json=as_json,
        )

    default_branch = _remote_default_branch(root)
    protected = {base, "main"}
    if default_branch:
        protected.add(default_branch)
    if branch in protected:
        return _emit_error(
            f"refusing to land directly from protected/base branch '{branch}'; use a feature branch",
            as_json=as_json,
        )

    # 2. Verify non-zero commits ahead of base & infer + validate issue ID.
    base_ref = _resolve_base_ref(root, base)
    ahead_count, ahead_err = _commits_ahead_count(root, base_ref)
    if ahead_err or ahead_count is None:
        return _emit_error(f"failed to inspect commits ahead of {base_ref}: {ahead_err}", as_json=as_json)
    if ahead_count == 0:
        return _emit_error(
            f"no commits ahead of {base_ref}; nothing to land",
            as_json=as_json,
        )

    commit_msgs, log_err = _commit_messages_vs_base(root, base)
    if log_err:
        return _emit_error(f"failed to read commit messages vs {base_ref}: {log_err}", as_json=as_json)
    resolved_issue = infer_issue_id(issue_id, branch, commit_msgs)
    if resolved_issue is None:
        return _emit_error(
            "could not determine issue ID; pass --issue <id>, name branch `issue-<id>-...` / `fix-<id>-...`, "
            "or include `Closes #<id>` in a commit ahead of base",
            as_json=as_json,
        )

    issue_err = _verify_issue_is_open(root, resolved_issue)
    if issue_err:
        return _emit_error(issue_err, as_json=as_json)

    # 3. Detect sensitive paths touched vs base (using --no-renames -z).
    changed_files, diff_err = _changed_files_vs_base(root, base)
    if diff_err:
        return _emit_error(f"failed to inspect changed files vs {base}: {diff_err}", as_json=as_json)
    sensitive_files = detect_sensitive_paths(changed_files)
    fresh_review_required = bool(sensitive_files)

    pr_title = (title or "").strip() or _default_pr_title(root, resolved_issue, branch)
    verification_plan = _build_verification_plan(root, skip_look=skip_look)

    # 4. Dry-run returns validated plan without mutating git or GitHub.
    if dry_run:
        plan = {
            "ok": True,
            "dry_run": True,
            "branch": branch,
            "base": base,
            "issue_id": resolved_issue,
            "title": pr_title,
            "reviewed_by": reviewer,
            "changed_files": changed_files,
            "sensitive_files": sensitive_files,
            "fresh_review_required": fresh_review_required,
            "skip_look": skip_look,
            "no_rebase": no_rebase,
            "no_merge": no_merge,
            "effective_no_merge": effective_no_merge,
            "planned_verification": [_display_step_command(name) for name, _, _ in verification_plan],
        }
        if as_json:
            print(json.dumps(plan, indent=2))
        else:
            print(_format_land_text(plan))
        return 0

    # 5. Rebase onto origin/<base> (unless --no-rebase), with BaseException abort safety.
    rebased = False
    if not no_rebase:
        fetch_proc = common.run(["git", "fetch", "origin", base], cwd=root)
        if fetch_proc.returncode != 0:
            return _emit_error(
                f"git fetch origin {base} failed: {(fetch_proc.stderr or fetch_proc.stdout).strip()}",
                as_json=as_json,
            )
        try:
            rebase_proc = common.run(["git", "rebase", f"origin/{base}"], cwd=root)
        except BaseException:
            abort_proc = common.run(["git", "rebase", "--abort"], cwd=root)
            if abort_proc.returncode != 0:
                abort_detail = (abort_proc.stderr or abort_proc.stdout).strip()
                print(
                    f"error: rebase interrupted and `git rebase --abort` failed (manual cleanup required): {abort_detail}",
                    file=sys.stderr,
                )
            raise

        if rebase_proc.returncode != 0:
            abort_proc = common.run(["git", "rebase", "--abort"], cwd=root)
            detail = (rebase_proc.stderr or rebase_proc.stdout).strip()
            if abort_proc.returncode == 0:
                return _emit_error(
                    f"git rebase origin/{base} failed (aborted cleanly): {detail}",
                    as_json=as_json,
                )
            abort_detail = (abort_proc.stderr or abort_proc.stdout).strip()
            return _emit_error(
                f"git rebase origin/{base} failed AND `git rebase --abort` failed (manual cleanup required): "
                f"{detail} | abort error: {abort_detail}",
                as_json=as_json,
            )
        rebased = True

        post_count, post_err = _commits_ahead_count(root, f"origin/{base}")
        if post_err or post_count is None:
            return _emit_error(
                f"failed to inspect commits ahead of origin/{base} after rebase: {post_err}",
                as_json=as_json,
            )
        if post_count == 0:
            return _emit_error(
                f"no commits remain ahead of origin/{base} after rebase; nothing to land",
                as_json=as_json,
            )

        changed_files, diff_err = _changed_files_vs_base(root, base)
        if diff_err:
            return _emit_error(
                f"failed to inspect changed files vs {base} after rebase: {diff_err}",
                as_json=as_json,
            )
        sensitive_files = detect_sensitive_paths(changed_files)
        fresh_review_required = bool(sensitive_files)

    # 6. Pin verified HEAD SHA and run local verification Tiers 0-2 before pushing.
    verified_sha, sha_err = _get_head_sha(root)
    if sha_err or verified_sha is None:
        return _emit_error(f"failed to resolve HEAD SHA before verification: {sha_err}", as_json=as_json)

    verification_results: list[dict[str, Any]] = []
    for step_name, cmd, step_env in verification_plan:
        display_cmd = _display_step_command(step_name)
        t0 = time.perf_counter()
        proc = common.run(cmd, cwd=root, env=step_env)
        elapsed_s = round(time.perf_counter() - t0, 3)
        passed = proc.returncode == 0
        verification_results.append(
            {
                "name": step_name,
                "command": display_cmd,
                "passed": passed,
                "elapsed_s": elapsed_s,
                "returncode": proc.returncode,
            }
        )
        if not passed:
            output = (proc.stderr or proc.stdout).strip()
            return _emit_error(
                f"local verification failed at `{display_cmd}` (exit {proc.returncode}); aborting before push"
                + (f":\n{output}" if output else ""),
                as_json=as_json,
                details={"verification": verification_results, "verified_sha": verified_sha},
            )

    # Re-verify HEAD and clean tree immediately before pushing (anti-TOCTOU).
    post_sha, post_sha_err = _get_head_sha(root)
    if post_sha_err or post_sha != verified_sha:
        return _emit_error(
            f"HEAD changed during verification ({verified_sha[:12]} -> {str(post_sha)[:12]}); aborting push",
            as_json=as_json,
            details={"verification": verification_results},
        )
    post_st = common.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root)
    if post_st.returncode != 0 or post_st.stdout.strip():
        return _emit_error(
            "working tree became dirty during local verification; aborting push",
            as_json=as_json,
            details={"verification": verification_results},
        )

    # 7. Push exact verified SHA safely with --force-with-lease --force-if-includes.
    push_proc = common.run(
        [
            "git",
            "push",
            "--force-with-lease",
            "--force-if-includes",
            "-u",
            "origin",
            f"{verified_sha}:refs/heads/{branch}",
        ],
        cwd=root,
    )
    if push_proc.returncode != 0:
        return _emit_error(
            f"git push failed: {(push_proc.stderr or push_proc.stdout).strip()}",
            as_json=as_json,
            details={"verification": verification_results, "verified_sha": verified_sha},
        )

    # 8. Open or update same-repo PR strictly matching branch, base, and verified_sha.
    list_proc = common.run(
        [
            "gh",
            "pr",
            "list",
            "--head",
            branch,
            "--base",
            base,
            "--state",
            "open",
            "--json",
            "number,url,body,isCrossRepository,headRefOid,baseRefName,reviewDecision",
        ],
        cwd=root,
    )
    if list_proc.returncode != 0:
        return _emit_error(
            f"gh pr list failed: {(list_proc.stderr or list_proc.stdout).strip()}",
            as_json=as_json,
            details={"verification": verification_results, "verified_sha": verified_sha},
        )
    try:
        raw_prs = json.loads(list_proc.stdout or "[]")
    except json.JSONDecodeError as exc:
        return _emit_error(f"gh pr list returned invalid JSON: {exc}", as_json=as_json)
    if not isinstance(raw_prs, list):
        return _emit_error("gh pr list returned unexpected payload", as_json=as_json)

    same_repo_prs = [
        pr
        for pr in raw_prs
        if isinstance(pr, dict)
        and pr.get("isCrossRepository") is False
        and str(pr.get("baseRefName") or "") == base
    ]
    matching_prs = [
        pr
        for pr in same_repo_prs
        if str(pr.get("headRefOid") or "").lower() == verified_sha
    ]
    if len(matching_prs) > 1:
        nums = ", ".join(f"#{pr.get('number')}" for pr in matching_prs)
        return _emit_error(
            f"multiple open same-repo PRs match branch '{branch}' -> '{base}': {nums}",
            as_json=as_json,
        )
    if not matching_prs and same_repo_prs:
        stale_pr = same_repo_prs[0]
        return _emit_error(
            f"open PR #{stale_pr.get('number')} for '{branch}' -> '{base}' has head "
            f"{str(stale_pr.get('headRefOid') or '')[:12]} != verified {verified_sha[:12]}",
            as_json=as_json,
        )

    pr_url = ""
    pr_number: int | None = None
    pr_action = "existing"
    review_decision = ""

    if not matching_prs:
        pr_body = build_pr_body(
            resolved_issue,
            verification_results,
            sensitive_files,
            reviewed_by=reviewer,
            skip_look=skip_look,
        )
        create_proc = common.run(
            [
                "gh",
                "pr",
                "create",
                "--base",
                base,
                "--head",
                branch,
                "--title",
                pr_title,
                "--body",
                pr_body,
            ],
            cwd=root,
        )
        if create_proc.returncode != 0:
            return _emit_error(
                f"gh pr create failed: {(create_proc.stderr or create_proc.stdout).strip()}",
                as_json=as_json,
                details={"verification": verification_results, "verified_sha": verified_sha},
            )
        out_lines = [line.strip() for line in create_proc.stdout.splitlines() if line.strip()]
        pr_url = out_lines[-1] if out_lines else ""
        if not pr_url:
            return _emit_error("gh pr create succeeded but returned no PR URL", as_json=as_json)
        pr_action = "created"
    else:
        pr_info = matching_prs[0]
        pr_url = str(pr_info.get("url") or "").strip()
        pr_number = pr_info.get("number")
        existing_body = str(pr_info.get("body") or "")
        review_decision = str(pr_info.get("reviewDecision") or "").upper()
        if not pr_url:
            return _emit_error("existing PR entry missing URL", as_json=as_json)

        updated_body = ensure_closes_issue(existing_body, resolved_issue)
        if reviewer:
            updated_body = ensure_independent_review(updated_body, reviewer)
        if skip_look:
            updated_body = ensure_skip_look_note(updated_body)

        if updated_body != existing_body:
            edit_proc = common.run(
                ["gh", "pr", "edit", pr_url, "--body", updated_body],
                cwd=root,
            )
            if edit_proc.returncode != 0:
                return _emit_error(
                    f"gh pr edit failed: {(edit_proc.stderr or edit_proc.stdout).strip()}",
                    as_json=as_json,
                    details={"verification": verification_results, "verified_sha": verified_sha},
                )
            pr_action = "updated"

    pr_details = {"url": pr_url, "number": pr_number, "action": pr_action}

    # 9. Enforce review gate on sensitive paths, verify base protection, and enqueue merge.
    merge_submitted = False
    merge_status = "skipped (--no-merge)"

    if effective_no_merge:
        merge_status = (
            "skipped (--skip-look implies --no-merge)"
            if (skip_look and not no_merge)
            else "skipped (--no-merge)"
        )
    else:
        if fresh_review_required and not (reviewer or review_decision == "APPROVED"):
            return _emit_error(
                f"PR {pr_url} touches {len(sensitive_files)} sensitive file(s) requiring independent "
                "fresh-context review (`CONTRIBUTING.md`); PR was created/updated but NOT merged/enqueued. "
                "Re-run with `--reviewed-by <reviewer>` after independent review or obtain GitHub PR approval.",
                as_json=as_json,
                details={
                    "verified_sha": verified_sha,
                    "sensitive_files": sensitive_files,
                    "fresh_review_required": True,
                    "verification": verification_results,
                    "pr": pr_details,
                    "merge_submitted": False,
                    "merge_status": "awaiting-review",
                },
            )

        protected_ok, protection_msg = _check_base_merge_protection(root, base)
        if not protected_ok:
            return _emit_error(
                protection_msg,
                as_json=as_json,
                details={
                    "verified_sha": verified_sha,
                    "verification": verification_results,
                    "pr": pr_details,
                    "merge_submitted": False,
                    "merge_status": "blocked-unguarded-base",
                },
            )

        # NOTE: Do NOT pass `--delete-branch`: it fails when GitHub Merge Queue is enabled.
        merge_proc = common.run(
            [
                "gh",
                "pr",
                "merge",
                pr_url,
                "--auto",
                "--squash",
                "--match-head-commit",
                verified_sha,
            ],
            cwd=root,
        )
        if merge_proc.returncode != 0:
            return _emit_error(
                f"gh pr merge failed: {(merge_proc.stderr or merge_proc.stdout).strip()}",
                as_json=as_json,
                details={
                    "verified_sha": verified_sha,
                    "verification": verification_results,
                    "pr": pr_details,
                },
            )
        merge_submitted = True
        merge_status, view_err = _inspect_pr_merge_state(root, pr_url)
        if view_err:
            return _emit_error(
                f"PR merge requested but failed to verify PR state: {view_err}",
                as_json=as_json,
                details={
                    "verified_sha": verified_sha,
                    "verification": verification_results,
                    "pr": pr_details,
                    "merge_submitted": True,
                    "merge_status": merge_status,
                },
            )

    result = {
        "ok": True,
        "dry_run": False,
        "branch": branch,
        "base": base,
        "issue_id": resolved_issue,
        "title": pr_title,
        "verified_sha": verified_sha,
        "reviewed_by": reviewer,
        "sensitive_files": sensitive_files,
        "fresh_review_required": fresh_review_required,
        "rebased": rebased,
        "skip_look": skip_look,
        "no_rebase": no_rebase,
        "no_merge": no_merge,
        "effective_no_merge": effective_no_merge,
        "verification": verification_results,
        "pr": pr_details,
        "merge_submitted": merge_submitted,
        "merge_status": merge_status,
    }
    if as_json:
        print(json.dumps(result, indent=2))
    else:
        print(_format_land_text(result))
    return 0


def _configure_parser(parser: argparse.ArgumentParser) -> argparse.ArgumentParser:
    parser.add_argument(
        "--issue",
        type=int,
        default=None,
        dest="issue_id",
        help="Tracked GitHub issue ID (inferred from branch name or commits if omitted).",
    )
    parser.add_argument(
        "--base",
        default="main",
        help="Target base branch (default: main).",
    )
    parser.add_argument(
        "--title",
        default=None,
        help="Optional PR title (defaults to latest commit subject).",
    )
    parser.add_argument(
        "--reviewed-by",
        default=None,
        help="Independent reviewer identifier recorded on PRs touching sensitive paths.",
    )
    parser.add_argument(
        "--skip-look",
        action="store_true",
        help="Skip local `./kest look` step (records SKIPPED in PR body and implies --no-merge).",
    )
    parser.add_argument(
        "--no-rebase",
        action="store_true",
        help="Skip `git fetch` + `git rebase origin/<base>`.",
    )
    parser.add_argument(
        "--no-merge",
        action="store_true",
        help="Create/update PR without submitting to the merge queue / auto-merge.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate branch and print landing plan without mutating git or GitHub.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON.",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Repository root directory (defaults to repo root).",
    )
    return parser


def add_subparser(subparsers: Any) -> argparse.ArgumentParser:
    """Register the `land` subcommand on `./kest`."""
    p = subparsers.add_parser(
        "land",
        help="Rebase, run Tiers 0-2 locally, open/update PR, and submit to merge queue.",
    )
    return _configure_parser(p)


def main(argv: list[str] | None = None) -> int:
    parser = _configure_parser(
        argparse.ArgumentParser(
            prog="land.py",
            description="Kest PR landing pipeline (rebase, verify, PR, merge queue).",
        )
    )
    args = parser.parse_args(argv)
    return cmd_land(
        args.root.resolve(),
        issue_id=args.issue_id,
        base=args.base,
        title=args.title,
        reviewed_by=args.reviewed_by,
        skip_look=args.skip_look,
        no_rebase=args.no_rebase,
        no_merge=args.no_merge,
        dry_run=args.dry_run,
        as_json=args.as_json,
    )


if __name__ == "__main__":
    raise SystemExit(main())
