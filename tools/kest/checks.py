"""Tier 0 static and architectural checks (`./kest check`)."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import time
import tomllib
from typing import Any
import unittest

import common

PAL_FORBIDDEN_CRATES = frozenset({"libc", "rustix", "nix"})
_PAL_CODE_RE = re.compile(
    r"(?:\bextern\s+crate\s+(libc|rustix|nix)\b"
    r"|\buse\s+(?:::\s*)?(libc|rustix|nix)\b"
    r"|\buse\s+(?:::\s*)?\{[^}]*\b(libc|rustix|nix)\b"
    r"|(?:::)?\b(libc|rustix|nix)\s*::)"
)
_PROC_SYS_RE = re.compile(r"(?:^|[^A-Za-z0-9_])/(?:proc|sys)(?:/|$|[^A-Za-z0-9_])")
_UNSAFE_RE = re.compile(r"(?<!r#)\bunsafe\b")
_SAFETY_REASON_RE = re.compile(r"//\s*SAFETY:\s*\S")
_SAFETY_HEADER_RE = re.compile(r"//\s*SAFETY:\s*$")
_NONEMPTY_COMMENT_RE = re.compile(r"//\s*\S")
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_LOC_INLINE_RE = re.compile(r"loc\s+budget\s*:\s*~?\**\s*(-?[0-9][0-9,]*)", re.IGNORECASE)
_LOC_HEADING_RE = re.compile(r"^#+\s*(?:\d+\.\s*)?loc\s+budget\b", re.IGNORECASE)
_LOC_STANDALONE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:~|\*{0,2})\s*(-?[0-9][0-9,]*)\s*(?:\*{0,2})(?:\s*(?:lines|loc))?\s*$",
    re.IGNORECASE,
)
_SHELL_EXTS = frozenset({".sh", ".bash", ".zsh", ".fish", ".ksh", ".dash", ".ash"})
_SHELL_SHEBANG_RE = re.compile(
    rb"^#!\s*(?:"
    rb"(?:/usr)?/bin/env\s+(?:-[A-Za-z]+\s+)*(?:busybox\s+)?(?:sh|bash|zsh|fish|dash|ash|ksh)\b"
    rb"|(?:/usr)?/bin/(?:busybox\s+)?(?:sh|bash|zsh|fish|dash|ash|ksh)\b"
    rb")"
)


@dataclass
class CheckResult:
    name: str
    passed: bool
    detail: str
    errors: list[str]
    elapsed_ms: float


def _lint_is_deny(val: Any) -> bool:
    if val == "deny":
        return True
    if isinstance(val, dict) and val.get("level") == "deny":
        return True
    return False


def _validate_workspace_lints(root: Path, root_manifest: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    ws = root_manifest.get("workspace")
    if not isinstance(ws, dict):
        errors.append("Cargo.toml: missing [workspace] table")
        return errors

    lints = ws.get("lints", {})
    rust_lints = lints.get("rust", {}) if isinstance(lints, dict) else {}
    clippy_lints = lints.get("clippy", {}) if isinstance(lints, dict) else {}

    if not _lint_is_deny(rust_lints.get("warnings")):
        errors.append('Cargo.toml: [workspace.lints.rust] must deny "warnings"')
    if not _lint_is_deny(clippy_lints.get("all")):
        errors.append('Cargo.toml: [workspace.lints.clippy] must deny "all"')

    cargo_cfg = root / ".cargo" / "config.toml"
    if not cargo_cfg.is_file():
        errors.append(".cargo/config.toml: missing (must enforce -D warnings)")
    else:
        try:
            cfg = common.load_toml(cargo_cfg)
        except (tomllib.TOMLDecodeError, OSError) as exc:
            errors.append(f".cargo/config.toml: parse error: {exc}")
            return errors
        rustflags = cfg.get("build", {}).get("rustflags", [])
        has_deny = False
        if isinstance(rustflags, list):
            for idx, flag in enumerate(rustflags):
                if flag == "-Dwarnings":
                    has_deny = True
                elif flag == "-D" and idx + 1 < len(rustflags) and rustflags[idx + 1] == "warnings":
                    has_deny = True
        if not has_deny:
            errors.append('.cargo/config.toml: [build].rustflags must include "-D", "warnings"')

    return errors


def _enforced_cargo_env(env: dict[str, str]) -> dict[str, str]:
    """Ensure ambient RUSTFLAGS cannot silently strip `-D warnings`."""
    out = dict(env)
    if "RUSTFLAGS" in out:
        existing = out["RUSTFLAGS"].strip()
        if not existing:
            del out["RUSTFLAGS"]
        else:
            out["RUSTFLAGS"] = f"{existing} -D warnings"
    return out


def check_cargo(root: Path, env: dict[str, str]) -> tuple[CheckResult, dict[str, Any] | None]:
    """Validate Cargo manifest/lints, member placement, and run cargo check + clippy."""
    t0 = time.perf_counter()
    errors: list[str] = []
    manifest_path = root / "Cargo.toml"
    if not manifest_path.is_file():
        elapsed = (time.perf_counter() - t0) * 1000
        return CheckResult("cargo", False, "missing Cargo.toml", ["Cargo.toml not found"], elapsed), None

    try:
        root_manifest = common.load_toml(manifest_path)
    except (tomllib.TOMLDecodeError, OSError) as exc:
        elapsed = (time.perf_counter() - t0) * 1000
        return CheckResult("cargo", False, "invalid Cargo.toml", [f"Cargo.toml parse error: {exc}"], elapsed), None

    errors.extend(_validate_workspace_lints(root, root_manifest))

    cargo_env = _enforced_cargo_env(env)
    meta_proc = common.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(manifest_path)],
        cwd=root,
        env=cargo_env,
    )
    metadata: dict[str, Any] | None = None
    if meta_proc.returncode != 0:
        msg = (meta_proc.stderr or meta_proc.stdout).strip()
        errors.append(f"cargo metadata failed: {msg}")
    else:
        try:
            metadata = json.loads(meta_proc.stdout)
        except json.JSONDecodeError as exc:
            errors.append(f"cargo metadata returned invalid JSON: {exc}")

    members = metadata.get("workspace_members", []) if metadata else []
    crates_root_resolved = (root / "crates").resolve(strict=False)

    if metadata is not None:
        member_dirs: set[Path] = set()
        for pkg in metadata.get("packages", []):
            if pkg.get("id") not in members:
                continue
            m_path = Path(pkg["manifest_path"]).resolve(strict=False)
            m_dir = m_path.parent
            member_dirs.add(m_dir)

            # Every workspace member must live directly under crates/<name>/.
            if m_dir.parent != crates_root_resolved:
                try:
                    rel = m_dir.relative_to(root.resolve(strict=False)).as_posix()
                except ValueError:
                    rel = m_dir.as_posix()
                errors.append(
                    f"{rel}: workspace member must live directly under crates/<name>/"
                )

            # Every member crate must inherit workspace lints (`[lints] workspace = true`).
            try:
                m_toml = common.load_toml(m_path)
            except (tomllib.TOMLDecodeError, OSError) as exc:
                errors.append(f"{m_path}: parse error: {exc}")
            else:
                m_lints = m_toml.get("lints")
                if not (isinstance(m_lints, dict) and m_lints.get("workspace") is True):
                    errors.append(
                        f"{pkg['name']}: Cargo.toml must set `[lints] workspace = true`"
                    )

        # Ensure no crate under crates/ is silently omitted from workspace members.
        for crate_dir in common.iter_crate_dirs(root):
            if (crate_dir / "Cargo.toml").is_file() and crate_dir.resolve(strict=False) not in member_dirs:
                errors.append(
                    f"{crate_dir.relative_to(root).as_posix()}: has Cargo.toml but is not in [workspace].members"
                )

    if not members:
        detail = "0 workspace crates (Day 0); manifest & strict lints validated"
    else:
        chk = common.run(["cargo", "check", "--workspace", "--all-targets"], cwd=root, env=cargo_env)
        if chk.returncode != 0:
            errors.append(f"cargo check failed:\n{(chk.stderr or chk.stdout).strip()}")
        clippy = common.run(
            ["cargo", "clippy", "--workspace", "--all-targets", "--", "-D", "warnings"],
            cwd=root,
            env=cargo_env,
        )
        if clippy.returncode != 0:
            errors.append(f"cargo clippy failed:\n{(clippy.stderr or clippy.stdout).strip()}")
        detail = f"{len(members)} crate(s) checked + clippy (-D warnings)"

    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("cargo", not errors, detail, errors, elapsed), metadata


def check_dependencies(
    budgets: dict[str, Any],
    dep_summary: common.DependencySummary,
) -> CheckResult:
    """Enforce direct/transitive dependency caps (by package id) and banned crate list."""
    t0 = time.perf_counter()
    errors = list(dep_summary.errors)
    dep_cfg = budgets.get("dependencies", {})
    max_direct = int(dep_cfg.get("max_direct_deps", 25))
    max_transitive = int(dep_cfg.get("max_transitive_deps", 120))
    banned = set(dep_cfg.get("banned_crates", []))

    for dep in dep_summary.direct_third_party:
        if dep in banned:
            errors.append(f"banned direct dependency: '{dep}' (see tools/kest/budgets.toml)")
    if len(dep_summary.direct_third_party) > max_direct:
        errors.append(
            f"direct third-party deps ({len(dep_summary.direct_third_party)}) exceed cap ({max_direct}): "
            f"{', '.join(dep_summary.direct_third_party)}"
        )

    for dep in sorted(dep_summary.transitive_third_party_names):
        if dep in banned:
            errors.append(f"banned transitive dependency: '{dep}'")

    trans_count = (
        len(dep_summary.transitive_third_party_ids)
        if dep_summary.transitive_third_party_ids is not None
        else None
    )
    if trans_count is not None and trans_count > max_transitive:
        errors.append(
            f"transitive third-party crates ({trans_count}) exceed cap ({max_transitive})"
        )

    trans_str = str(trans_count) if trans_count is not None else "ERR"
    detail = f"direct {len(dep_summary.direct_third_party)}/{max_direct}, transitive {trans_str}/{max_transitive}"
    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("deps", not errors, detail, errors, elapsed)


def _rel_display(root: Path, path: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        try:
            return path.resolve(strict=False).relative_to(root.resolve(strict=False)).as_posix()
        except ValueError:
            return path.as_posix()


def check_pal_isolation(
    root: Path,
    metadata_no_deps: dict[str, Any] | None = None,
    dep_summary: common.DependencySummary | None = None,
) -> CheckResult:
    """Enforce the Starship Seam: only kest-pal may use libc/rustix/nix or /proc and /sys."""
    t0 = time.perf_counter()
    errors: list[str] = []
    scanned_crates = 0

    ws_dep_map: dict[str, str] = {}
    if dep_summary is not None:
        ws_dep_map = dep_summary.workspace_dep_map
    elif (root / "Cargo.toml").is_file():
        try:
            ws_dep_map = common.build_workspace_dep_map(common.load_toml(root / "Cargo.toml"), root)
        except (tomllib.TOMLDecodeError, OSError) as exc:
            errors.append(f"Cargo.toml parse error: {exc}")

    resolved_member_deps = dep_summary.resolved_member_deps if dep_summary else {}

    pal_crate_path = (root / "crates" / "kest-pal").resolve(strict=False)
    for crate_dir in common.collect_all_crate_dirs(root, metadata_no_deps):
        if crate_dir.resolve(strict=False) == pal_crate_path:
            continue
        scanned_crates += 1
        rel_crate = _rel_display(root, crate_dir)
        pkg_name = crate_dir.name

        crate_toml = crate_dir / "Cargo.toml"
        if crate_toml.is_file():
            try:
                manifest = common.load_toml(crate_toml)
            except (tomllib.TOMLDecodeError, OSError) as exc:
                errors.append(f"{rel_crate}/Cargo.toml: parse error: {exc}")
            else:
                pkg = manifest.get("package")
                if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                    pkg_name = pkg["name"]
                deps = common.extract_manifest_deps(
                    manifest,
                    workspace_dep_map=ws_dep_map,
                    include_workspace_section=False,
                    manifest_dir=crate_dir,
                )
                for forbidden in sorted(deps & PAL_FORBIDDEN_CRATES):
                    errors.append(
                        f"{rel_crate}/Cargo.toml: forbidden PAL dependency '{forbidden}' outside crates/kest-pal"
                    )

        # Cross-check Cargo's resolved dependency graph for this crate.
        for forbidden in sorted(resolved_member_deps.get(pkg_name, set()) & PAL_FORBIDDEN_CRATES):
            msg = f"{rel_crate}/Cargo.toml: forbidden PAL dependency '{forbidden}' outside crates/kest-pal"
            if msg not in errors:
                errors.append(msg)

        if not crate_dir.is_dir():
            continue
        for rs_file in sorted(crate_dir.rglob("*.rs")):
            if rs_file.is_symlink():
                continue
            rel_file = _rel_display(root, rs_file)
            try:
                text = rs_file.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError) as exc:
                errors.append(f"{rel_file}: read error: {exc}")
                continue
            lexed = common.lex_rust(text)
            joined_code = "\n".join(lexed.code_lines)
            for m in _PAL_CODE_RE.finditer(joined_code):
                line_no = joined_code.count("\n", 0, m.start()) + 1
                crate_name = next(g for g in m.groups() if g is not None)
                errors.append(
                    f"{rel_file}:{line_no}: forbidden '{crate_name}' reference outside crates/kest-pal"
                )
            for line_no, lit in lexed.string_literals:
                if _PROC_SYS_RE.search(lit):
                    errors.append(
                        f"{rel_file}:{line_no}: forbidden /proc or /sys access outside crates/kest-pal"
                    )

    detail = f"checked {scanned_crates} non-PAL crate(s)"
    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("pal-seam", not errors, detail, errors, elapsed)


def _skip_preceding_outer_attribute(code_lines: list[str], end_idx: int) -> int | None:
    """If code_lines[..=end_idx] ends an outer `#[...]` attribute, return index before it."""
    stripped_end = code_lines[end_idx].strip()
    if not stripped_end.endswith("]"):
        return None
    depth = 0
    i = end_idx
    while i >= 0:
        line = code_lines[i]
        for ch in reversed(line):
            if ch == "]":
                depth += 1
            elif ch == "[":
                depth -= 1
        if depth < 0:
            return None
        if depth == 0:
            # Must be a pure outer attribute (`#[...]`) with no preceding code on its start line.
            if line.strip().startswith("#["):
                return i - 1
            return None
        i -= 1
    return None


def _has_adjacent_safety_comment(lexed: common.LexedRust, line_idx: int) -> bool:
    """Return True if line_idx has a lexer-verified `// SAFETY:` comment on or directly above it."""
    same_comment = lexed.line_comments.get(line_idx, "")
    if _SAFETY_REASON_RE.search(same_comment):
        return True

    # Walk upward across immediately attached outer attributes and pure `//` comment lines.
    comment_block: list[str] = []
    i = line_idx - 1
    while i >= 0:
        code = lexed.code_lines[i].strip() if i < len(lexed.code_lines) else ""
        comment = lexed.line_comments.get(i)
        if not code:
            if comment is None:
                break  # Blank line breaks adjacency.
            comment_block.append(comment)
            i -= 1
            continue
        # Only skip attached outer attributes if we haven't entered the comment block yet
        # (or allow attributes interleaved with comments? Standard Rust puts comments above attrs).
        next_i = _skip_preceding_outer_attribute(lexed.code_lines, i)
        if next_i is not None:
            i = next_i
            continue
        break

    if not comment_block:
        return False

    # Inspect collected pure comments in top-down order.
    top_down = list(reversed(comment_block))
    for idx, line in enumerate(top_down):
        if _SAFETY_REASON_RE.search(line):
            return True
        if _SAFETY_HEADER_RE.search(line):
            # Allow multi-line `// SAFETY:\n// detailed explanation`.
            if any(_NONEMPTY_COMMENT_RE.search(nxt) for nxt in top_down[idx + 1 :]):
                return True
    return False


def check_unsafe(
    root: Path,
    budgets: dict[str, Any],
    metadata_no_deps: dict[str, Any] | None = None,
) -> CheckResult:
    """Reject unsafe outside allowlist or without an adjacent // SAFETY: comment."""
    t0 = time.perf_counter()
    errors: list[str] = []
    allowlist = list(budgets.get("unsafe", {}).get("allowlist", []))
    scanned_files = 0
    allowed_occurrences = 0

    for crate_dir in common.collect_all_crate_dirs(root, metadata_no_deps):
        if not crate_dir.is_dir():
            continue
        for rs_file in sorted(crate_dir.rglob("*.rs")):
            if rs_file.is_symlink():
                continue
            scanned_files += 1
            rel_file = _rel_display(root, rs_file)
            try:
                text = rs_file.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError) as exc:
                errors.append(f"{rel_file}: read error: {exc}")
                continue
            lexed = common.lex_rust(text)
            is_allowed = any(common.glob_match(rel_file, pat) for pat in allowlist)

            for idx, code_line in enumerate(lexed.code_lines):
                if not _UNSAFE_RE.search(code_line):
                    continue
                line_no = idx + 1
                if not is_allowed:
                    errors.append(
                        f"{rel_file}:{line_no}: `unsafe` is forbidden outside tools/kest/budgets.toml allowlist"
                    )
                elif not _has_adjacent_safety_comment(lexed, idx):
                    errors.append(
                        f"{rel_file}:{line_no}: `unsafe` requires an adjacent `// SAFETY: <reason>` comment"
                    )
                else:
                    allowed_occurrences += 1

    detail = f"scanned {scanned_files} file(s), {allowed_occurrences} audited unsafe occurrence(s)"
    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("unsafe", not errors, detail, errors, elapsed)


def parse_contract_loc_budget(text: str) -> int | None:
    """Parse declared positive LOC budget from a crate's CONTRACT.md (ignoring HTML comments)."""
    cleaned = _HTML_COMMENT_RE.sub("", text)
    m = _LOC_INLINE_RE.search(cleaned)
    if m:
        val = int(m.group(1).replace(",", ""))
        return val if val > 0 else None

    in_section = False
    for line in cleaned.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            in_section = bool(_LOC_HEADING_RE.match(stripped))
            continue
        if in_section and stripped:
            sm = _LOC_STANDALONE_RE.match(stripped)
            if sm:
                val = int(sm.group(1).replace(",", ""))
                return val if val > 0 else None
    return None


def check_contracts_and_loc(
    root: Path,
    budgets: dict[str, Any],
    metadata_no_deps: dict[str, Any] | None = None,
) -> CheckResult:
    """Ensure every crate has a bounded CONTRACT.md and stays within its LOC budget."""
    t0 = time.perf_counter()
    errors: list[str] = []
    max_contract_lines = int(budgets.get("contracts", {}).get("max_contract_lines", 80))
    crate_dirs = common.collect_all_crate_dirs(root, metadata_no_deps)
    total_loc = 0

    for crate_dir in crate_dirs:
        rel_crate = _rel_display(root, crate_dir)
        if crate_dir.is_symlink():
            errors.append(f"{rel_crate}: symlinked crate directory is forbidden")
            continue

        contract_path = crate_dir / "CONTRACT.md"
        if contract_path.is_symlink():
            errors.append(f"{rel_crate}/CONTRACT.md: symlinked CONTRACT.md is forbidden")
            continue
        if not contract_path.is_file():
            errors.append(f"{rel_crate}: missing CONTRACT.md")
            continue

        try:
            contract_text = contract_path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(f"{rel_crate}/CONTRACT.md: read error: {exc}")
            continue

        contract_lines = len(contract_text.splitlines())
        if contract_lines > max_contract_lines:
            errors.append(
                f"{rel_crate}/CONTRACT.md: {contract_lines} lines exceeds max {max_contract_lines}"
            )

        budget = parse_contract_loc_budget(contract_text)
        if budget is None:
            errors.append(
                f"{rel_crate}/CONTRACT.md: missing positive LOC budget (expected `LOC budget: <N>`)"
            )
            continue

        try:
            loc = common.count_rust_loc(crate_dir)
        except (UnicodeDecodeError, OSError) as exc:
            errors.append(f"{rel_crate}: error counting Rust LOC: {exc}")
            continue
        total_loc += loc
        if loc > budget:
            errors.append(
                f"{rel_crate}: {loc} non-blank Rust LOC exceeds CONTRACT.md budget ({budget})"
            )

    detail = f"{len(crate_dirs)} crate(s), {total_loc} non-test Rust LOC (non-blank)"
    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("contracts-loc", not errors, detail, errors, elapsed)


def check_no_shell_glue(root: Path) -> CheckResult:
    """Reject runtime shell scripts, shell shebangs, and symlinks inside crates/."""
    t0 = time.perf_counter()
    errors: list[str] = []
    crates_dir = root / "crates"
    scanned = 0

    if crates_dir.is_symlink():
        errors.append("crates: symlinked crates/ directory is forbidden")
    elif crates_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(crates_dir, followlinks=False):
            dp = Path(dirpath)
            kept_dirs: list[str] = []
            for dname in sorted(dirnames):
                dpath = dp / dname
                if dpath.is_symlink():
                    errors.append(f"{_rel_display(root, dpath)}: symlink is forbidden inside crates/")
                else:
                    kept_dirs.append(dname)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                path = dp / fname
                rel = _rel_display(root, path)
                if path.is_symlink():
                    errors.append(f"{rel}: symlink is forbidden inside crates/")
                    continue
                if not path.is_file():
                    continue
                scanned += 1
                if path.suffix.lower() in _SHELL_EXTS:
                    errors.append(
                        f"{rel}: runtime shell script extension '{path.suffix}' forbidden in crates/"
                    )
                    continue
                try:
                    with path.open("rb") as f:
                        head = f.read(128)
                except OSError as exc:
                    errors.append(f"{rel}: read error: {exc}")
                    continue
                first_line = head.splitlines()[0] if head else b""
                if _SHELL_SHEBANG_RE.match(first_line):
                    errors.append(f"{rel}: runtime shell shebang forbidden in crates/")

    detail = f"scanned {scanned} file(s) in crates/"
    elapsed = (time.perf_counter() - t0) * 1000
    return CheckResult("no-shell-glue", not errors, detail, errors, elapsed)


def run_all_checks(root: Path) -> list[CheckResult]:
    """Run all Tier 0 checks against `root` without unhandled tracebacks."""
    env = common.toolchain_env()
    try:
        budgets = common.load_budgets(root)
    except (FileNotFoundError, tomllib.TOMLDecodeError, OSError) as exc:
        return [CheckResult("budgets", False, "failed to load budgets.toml", [str(exc)], 0.0)]

    cargo_res, meta_no_deps = check_cargo(root, env)
    dep_summary = common.collect_dependency_summary(root, meta_no_deps, env)
    return [
        cargo_res,
        check_dependencies(budgets, dep_summary),
        check_pal_isolation(root, meta_no_deps, dep_summary),
        check_unsafe(root, budgets, meta_no_deps),
        check_contracts_and_loc(root, budgets, meta_no_deps),
        check_no_shell_glue(root),
    ]


def run_self_test() -> int:
    """Run the tools/kest unittest suite."""
    suite = unittest.defaultTestLoader.discover(
        start_dir=str(Path(__file__).resolve().parent),
        pattern="test_*.py",
    )
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


def cmd_check(root: Path, *, self_test: bool = False) -> int:
    if self_test:
        return run_self_test()

    t0 = time.perf_counter()
    results = run_all_checks(root)
    total_s = time.perf_counter() - t0

    total_errors = 0
    for res in results:
        tag = "PASS" if res.passed else "FAIL"
        print(f"[{tag}] {res.name:<14} {res.detail} ({res.elapsed_ms:.0f}ms)")
        for err in res.errors:
            total_errors += 1
            for line in err.splitlines():
                print(f"       {line}")

    if total_errors == 0:
        print(f"kest check: PASS ({len(results)} checks, {total_s:.2f}s)")
        return 0
    print(f"kest check: FAIL ({total_errors} error(s), {total_s:.2f}s)")
    return 1
