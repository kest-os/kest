"""Shared helpers for the Kest factory CLI (zero external dependencies)."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tomllib
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]


def toolchain_env(base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Return an environment with ~/.cargo/bin prepended when cargo/rustc are missing."""
    env = dict(os.environ if base_env is None else base_env)
    path = env.get("PATH", "")
    if shutil.which("cargo", path=path) and shutil.which("rustc", path=path):
        return env
    cargo_bin = Path.home() / ".cargo" / "bin"
    if cargo_bin.is_dir():
        cargo_bin_str = str(cargo_bin)
        parts = [p for p in path.split(os.pathsep) if p]
        if cargo_bin_str not in parts:
            env["PATH"] = cargo_bin_str + (os.pathsep + path if path else "")
    return env


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess capturing stdout/stderr as UTF-8 text without unhandled FileNotFoundError."""
    try:
        return subprocess.run(
            cmd,
            cwd=str(cwd) if cwd is not None else None,
            env=env,
            text=True,
            capture_output=True,
            check=False,
        )
    except FileNotFoundError:
        prog = cmd[0] if cmd else "<empty>"
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=127,
            stdout="",
            stderr=f"command not found: '{prog}' (install it or add it to PATH)",
        )


def load_toml(path: Path) -> dict[str, Any]:
    with path.open("rb") as f:
        return tomllib.load(f)


def load_budgets(root: Path) -> dict[str, Any]:
    budgets_path = root / "tools" / "kest" / "budgets.toml"
    if not budgets_path.is_file():
        raise FileNotFoundError(f"Missing budgets file: {budgets_path}")
    return load_toml(budgets_path)


def iter_crate_dirs(root: Path) -> list[Path]:
    """Return sorted direct subdirectories under crates/ (if crates/ exists)."""
    crates_dir = root / "crates"
    if not crates_dir.is_dir():
        return []
    return sorted(
        p
        for p in crates_dir.iterdir()
        if (p.is_dir() or p.is_symlink())
        and not p.name.startswith(".")
        and p.name != "__pycache__"
    )


def collect_all_crate_dirs(root: Path, metadata_no_deps: dict[str, Any] | None) -> list[Path]:
    """Return sorted union of crates/* directories and Cargo workspace member directories."""
    seen: dict[Path, Path] = {}
    for p in iter_crate_dirs(root):
        seen[p.resolve(strict=False)] = p
    if metadata_no_deps:
        member_ids = set(metadata_no_deps.get("workspace_members", []))
        for pkg in metadata_no_deps.get("packages", []):
            if pkg.get("id") in member_ids and pkg.get("manifest_path"):
                m_dir = Path(pkg["manifest_path"]).parent
                seen.setdefault(m_dir.resolve(strict=False), m_dir)
    return sorted(seen.values(), key=lambda p: p.as_posix())


def glob_match(rel_posix: str, pattern: str) -> bool:
    """Match a POSIX relative path against a glob supporting *, ?, and **."""
    while rel_posix.startswith("./"):
        rel_posix = rel_posix.removeprefix("./")
    while pattern.startswith("./"):
        pattern = pattern.removeprefix("./")
    out: list[str] = ["^"]
    i = 0
    n = len(pattern)
    while i < n:
        if pattern[i : i + 3] == "**/":
            out.append("(?:.*/)?")
            i += 3
        elif pattern[i : i + 3] == "/**":
            out.append("(?:/.*)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    out.append("$")
    return re.match("".join(out), rel_posix) is not None


@dataclass(frozen=True)
class LexedRust:
    """Rust source split into masked code lines, string literals, and line comments."""

    code_lines: list[str]
    string_literals: list[tuple[int, str]]
    line_comments: dict[int, str]


_CHAR_LIT_RE = re.compile(
    r"b?'(?:[^'\\\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.))'"
)
_RAW_STR_RE = re.compile(r"(?:[bc]?r)(#*)\"")
_NORM_STR_RE = re.compile(r"(?:[bc]?)\"")


def lex_rust(source: str) -> LexedRust:
    """Lex Rust source, stripping comments/strings while preserving line numbers."""
    out: list[str] = []
    strings: list[tuple[int, str]] = []
    line_comments: dict[int, str] = {}
    n = len(source)
    i = 0
    line = 1

    while i < n:
        ch = source[i]

        # Line comment: // ... \n
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            start = i
            out.append("  ")
            i += 2
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            line_comments[line - 1] = source[start:i]
            continue

        # Nested block comment: /* ... /* ... */ ... */
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            out.append("  ")
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    out.append("  ")
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    out.append("  ")
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                        line += 1
                    else:
                        out.append(" ")
                    i += 1
            continue

        prev_is_ident = i > 0 and (source[i - 1].isalnum() or source[i - 1] == "_")

        # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
        if not prev_is_ident and ch in ("r", "b", "c"):
            rm = _RAW_STR_RE.match(source, i)
            if rm:
                hashes = len(rm.group(1))
                start_line = line
                out.append(" " * (rm.end() - i))
                i = rm.end()
                closing = '"' + ("#" * hashes)
                buf: list[str] = []
                while i < n:
                    if source.startswith(closing, i):
                        out.append(" " * len(closing))
                        i += len(closing)
                        break
                    c = source[i]
                    buf.append(c)
                    if c == "\n":
                        out.append("\n")
                        line += 1
                    else:
                        out.append(" ")
                    i += 1
                strings.append((start_line, "".join(buf)))
                continue

        # Normal / byte / C string literal: "...", b"...", c"..."
        if ch == '"' or (not prev_is_ident and ch in ("b", "c") and i + 1 < n and source[i + 1] == '"'):
            nm = _NORM_STR_RE.match(source, i)
            if nm:
                start_line = line
                out.append(" " * (nm.end() - i))
                i = nm.end()
                buf = []
                while i < n:
                    c = source[i]
                    if c == "\\" and i + 1 < n:
                        nxt = source[i + 1]
                        # Rust string line-continuation: `\` + newline (+ optional leading spaces/tabs)
                        if nxt == "\n" or (nxt == "\r" and i + 2 < n and source[i + 2] == "\n"):
                            step = 3 if nxt == "\r" else 2
                            out.append(" " * (step - 1) + "\n")
                            line += 1
                            i += step
                            while i < n and source[i] in (" ", "\t"):
                                out.append(" ")
                                i += 1
                            continue
                        buf.append(c)
                        buf.append(nxt)
                        out.append("  ")
                        i += 2
                        continue
                    if c == '"':
                        out.append(" ")
                        i += 1
                        break
                    buf.append(c)
                    if c == "\n":
                        out.append("\n")
                        line += 1
                    else:
                        out.append(" ")
                    i += 1
                strings.append((start_line, "".join(buf)))
                continue

        # Char / byte literal (avoiding lifetimes like 'a)
        if ch == "'" or (not prev_is_ident and ch == "b" and i + 1 < n and source[i + 1] == "'"):
            cm = _CHAR_LIT_RE.match(source, i)
            if cm:
                out.append(" " * (cm.end() - i))
                i = cm.end()
                continue

        out.append(ch)
        if ch == "\n":
            line += 1
        i += 1

    return LexedRust(
        code_lines="".join(out).splitlines(),
        string_literals=strings,
        line_comments=line_comments,
    )


def _resolve_path_pkg_name(base_dir: Path | None, rel_path: Any) -> str | None:
    if base_dir is None or not isinstance(rel_path, str):
        return None
    target_toml = (base_dir / rel_path / "Cargo.toml").resolve(strict=False)
    if not target_toml.is_file():
        return None
    try:
        pkg = load_toml(target_toml).get("package")
    except (tomllib.TOMLDecodeError, OSError):
        return None
    return pkg["name"] if isinstance(pkg, dict) and isinstance(pkg.get("name"), str) else None


def build_workspace_dep_map(root_manifest: dict[str, Any], root: Path | None = None) -> dict[str, str]:
    """Map alias -> real crate name from root `[workspace.dependencies]` (resolving `package` and `path`)."""
    dep_map: dict[str, str] = {}
    ws = root_manifest.get("workspace")
    ws_deps = ws.get("dependencies") if isinstance(ws, dict) else None
    if isinstance(ws_deps, dict):
        for key, spec in ws_deps.items():
            if isinstance(spec, dict) and isinstance(spec.get("package"), str):
                dep_map[key] = spec["package"]
            elif isinstance(spec, dict) and isinstance(spec.get("path"), str):
                dep_map[key] = _resolve_path_pkg_name(root, spec["path"]) or key
            else:
                dep_map[key] = key
    return dep_map


def extract_manifest_deps(
    manifest: dict[str, Any],
    *,
    workspace_dep_map: dict[str, str] | None = None,
    include_workspace_section: bool = True,
    manifest_dir: Path | None = None,
) -> set[str]:
    """Return all resolved dependency crate names declared in a Cargo.toml manifest."""
    deps: set[str] = set()
    ws_map = workspace_dep_map or {}

    def collect(table: Any) -> None:
        if not isinstance(table, dict):
            return
        for key, spec in table.items():
            if isinstance(spec, dict) and spec.get("workspace") is True:
                deps.add(ws_map.get(key, key))
            elif isinstance(spec, dict) and isinstance(spec.get("package"), str):
                deps.add(spec["package"])
            elif isinstance(spec, dict) and isinstance(spec.get("path"), str):
                deps.add(_resolve_path_pkg_name(manifest_dir, spec["path"]) or key)
            else:
                deps.add(key)

    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        collect(manifest.get(section))

    if include_workspace_section:
        workspace = manifest.get("workspace")
        if isinstance(workspace, dict):
            collect(workspace.get("dependencies"))

    targets = manifest.get("target")
    if isinstance(targets, dict):
        for cfg_table in targets.values():
            if isinstance(cfg_table, dict):
                for section in ("dependencies", "dev-dependencies", "build-dependencies"):
                    collect(cfg_table.get(section))

    return deps


@dataclass
class DependencySummary:
    direct_third_party: list[str]
    transitive_third_party_ids: list[str] | None
    transitive_third_party_names: set[str]
    workspace_dep_map: dict[str, str]
    resolved_member_deps: dict[str, set[str]] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def collect_dependency_summary(
    root: Path,
    metadata_no_deps: dict[str, Any] | None,
    env: dict[str, str],
) -> DependencySummary:
    """Shared dependency collector used by both `./kest check` and `./kest status`."""
    errors: list[str] = []
    workspace_pkg_names: set[str] = set()
    if metadata_no_deps:
        for pkg in metadata_no_deps.get("packages", []):
            if isinstance(pkg.get("name"), str):
                workspace_pkg_names.add(pkg["name"])

    root_toml = root / "Cargo.toml"
    ws_dep_map: dict[str, str] = {}
    direct_deps: set[str] = set()
    if root_toml.is_file():
        try:
            root_manifest = load_toml(root_toml)
            ws_dep_map = build_workspace_dep_map(root_manifest, root)
            direct_deps |= extract_manifest_deps(
                root_manifest, workspace_dep_map=ws_dep_map, manifest_dir=root
            )
        except (tomllib.TOMLDecodeError, OSError) as exc:
            errors.append(f"Cargo.toml parse error: {exc}")

    for crate_dir in collect_all_crate_dirs(root, metadata_no_deps):
        crate_toml = crate_dir / "Cargo.toml"
        if crate_toml.is_file():
            try:
                manifest = load_toml(crate_toml)
            except (tomllib.TOMLDecodeError, OSError) as exc:
                errors.append(f"{crate_toml}: parse error: {exc}")
                continue
            pkg = manifest.get("package")
            if isinstance(pkg, dict) and isinstance(pkg.get("name"), str):
                workspace_pkg_names.add(pkg["name"])
            direct_deps |= extract_manifest_deps(
                manifest,
                workspace_dep_map=ws_dep_map,
                include_workspace_section=False,
                manifest_dir=crate_dir,
            )

    direct_third_party = sorted(direct_deps - workspace_pkg_names)
    transitive_ids: list[str] | None = []
    transitive_names: set[str] = set()
    resolved_member_deps: dict[str, set[str]] = {}

    members = metadata_no_deps.get("workspace_members", []) if metadata_no_deps else []
    if members and root_toml.is_file():
        meta_cmd = ["cargo", "metadata", "--format-version", "1", "--manifest-path", str(root_toml)]
        if (root / "Cargo.lock").is_file():
            meta_cmd.append("--locked")
        full_proc = run(meta_cmd, cwd=root, env=env)
        if full_proc.returncode != 0:
            transitive_ids = None
            errors.append(
                f"cargo metadata (resolved) failed: {(full_proc.stderr or full_proc.stdout).strip()}"
            )
        else:
            try:
                full_meta = json.loads(full_proc.stdout)
            except json.JSONDecodeError as exc:
                transitive_ids = None
                errors.append(f"cargo metadata (resolved) invalid JSON: {exc}")
            else:
                member_ids = set(full_meta.get("workspace_members", []))
                pkg_by_id = {pkg["id"]: pkg for pkg in full_meta.get("packages", [])}
                ext_ids: list[str] = []
                for pkg_id, pkg in pkg_by_id.items():
                    if pkg_id not in member_ids:
                        ext_ids.append(pkg_id)
                        transitive_names.add(pkg["name"])
                transitive_ids = sorted(ext_ids)

                resolve = full_meta.get("resolve") or {}
                for node in resolve.get("nodes") or []:
                    nid = node.get("id")
                    if nid in member_ids and nid in pkg_by_id:
                        m_name = pkg_by_id[nid]["name"]
                        dep_names: set[str] = set()
                        for dep in node.get("deps") or []:
                            dep_pkg = pkg_by_id.get(dep.get("pkg"))
                            if dep_pkg:
                                dep_names.add(dep_pkg["name"])
                        for dep_id in node.get("dependencies") or []:
                            dep_pkg = pkg_by_id.get(dep_id)
                            if dep_pkg:
                                dep_names.add(dep_pkg["name"])
                        resolved_member_deps[m_name] = dep_names

    return DependencySummary(
        direct_third_party=direct_third_party,
        transitive_third_party_ids=transitive_ids,
        transitive_third_party_names=transitive_names,
        workspace_dep_map=ws_dep_map,
        resolved_member_deps=resolved_member_deps,
        errors=errors,
    )


_EXCLUDED_LOC_DIRS = frozenset({"tests", "benches", "examples", "target"})


def count_rust_loc(crate_dir: Path) -> int:
    """Count non-blank lines across all non-test .rs source files in a crate (src/, build.rs, etc.)."""
    if not crate_dir.is_dir():
        return 0
    total = 0
    for dirpath, dirnames, filenames in os.walk(crate_dir, followlinks=False):
        rel_parts = Path(dirpath).relative_to(crate_dir).parts
        if rel_parts and rel_parts[0] in _EXCLUDED_LOC_DIRS:
            dirnames[:] = []
            continue
        dirnames[:] = [
            d for d in sorted(dirnames)
            if not d.startswith(".") and (rel_parts or d not in _EXCLUDED_LOC_DIRS)
        ]
        for fname in sorted(filenames):
            if not fname.endswith(".rs"):
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            text = fpath.read_text(encoding="utf-8")
            total += sum(1 for line in text.splitlines() if line.strip())
    return total
