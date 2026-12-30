"""Automated self-tests for `./kest check`, `./kest work`, and `./kest status`."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import checks  # noqa: E402
import cli  # noqa: E402
import common  # noqa: E402
import status  # noqa: E402
import work  # noqa: E402


DEFAULT_BUDGETS = """\
[dependencies]
max_direct_deps = 25
max_transitive_deps = 120
banned_crates = ["tokio", "gtk", "gtk4", "qt", "dbus", "zbus"]

[contracts]
max_contract_lines = 80

[unsafe]
allowlist = [
  "crates/kest-pal/src/**",
]
"""

VALID_CONTRACT = """\
# Crate Contract

## 1. Responsibility
Minimal test crate.

## 2. Public Interface & Invariants
- Public API: `ping`

## 3. Allowed Dependencies & PAL Traits Used
- None

## 4. Explicit Non-Goals
- Bloat

## 5. LOC Budget
LOC budget: 50
"""


def write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(textwrap.dedent(content), encoding="utf-8")


def create_temp_workspace(
    root: Path,
    *,
    members: list[str] | None = None,
    budgets: str = DEFAULT_BUDGETS,
    workspace_deps: str = "",
) -> None:
    members_toml = ", ".join(f'"{m}"' for m in (members if members is not None else ["crates/*"]))
    ws_deps_block = f"\n[workspace.dependencies]\n{textwrap.dedent(workspace_deps)}\n" if workspace_deps else ""
    write_text(
        root / "Cargo.toml",
        f"""\
        [workspace]
        resolver = "2"
        members = [{members_toml}]

        [workspace.package]
        version = "0.1.0"
        edition = "2024"

        [workspace.lints.rust]
        warnings = {{ level = "deny", priority = -1 }}

        [workspace.lints.clippy]
        all = {{ level = "deny", priority = -1 }}
        {ws_deps_block}
        """,
    )
    write_text(
        root / ".cargo" / "config.toml",
        """\
        [build]
        rustflags = ["-D", "warnings"]
        """,
    )
    write_text(root / "tools" / "kest" / "budgets.toml", budgets)


def add_crate(
    root: Path,
    name: str,
    *,
    lib_rs: str = "pub fn ping() -> u32 { 42 }\n",
    extra_deps: str = "",
    contract: str | None = VALID_CONTRACT,
    inherit_lints: bool = True,
    subdir: str = "crates",
) -> Path:
    crate_dir = root / subdir / name
    lints_block = "[lints]\nworkspace = true\n" if inherit_lints else ""
    write_text(
        crate_dir / "Cargo.toml",
        f"""\
        [package]
        name = "{name}"
        version.workspace = true
        edition.workspace = true

        {lints_block}
        [dependencies]
        {extra_deps}
        """,
    )
    write_text(crate_dir / "src" / "lib.rs", lib_rs)
    if contract is not None:
        write_text(crate_dir / "CONTRACT.md", contract)
    return crate_dir


class Tier0CheckTests(unittest.TestCase):
    def test_valid_workspace_passes_all_tier0_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(
                root,
                workspace_deps='pal = { package = "kest-pal", path = "crates/kest-pal" }\n',
            )
            add_crate(
                root,
                "kest-pal",
                lib_rs="""\
                pub const PROC_PATH: &str = "/proc/uptime";

                pub fn raw_id(val: u32) -> u32 {
                    // SAFETY: Pointer is non-null and derived from a live stack reference.
                    unsafe { *(&val as *const u32) }
                }
                """,
            )
            add_crate(
                root,
                "kest-demo",
                extra_deps="pal = { workspace = true }",
                lib_rs="""\
                // Comment mentioning /proc, /sys, libc, rustix, nix, and unsafe must not trigger.
                pub const BASE_DIR: &str = "/system/bin";
                pub const NOTE: &str = "unsafe word inside string literal is fine";

                pub fn check_pal() -> u32 {
                    let _ = (BASE_DIR, NOTE);
                    pal::raw_id(7)
                }
                """,
            )
            # kernel/ files (including .sh) must be ignored by Tier 0 crate checks.
            write_text(root / "kernel" / "build.sh", "#!/bin/sh\necho ok\n")

            results = checks.run_all_checks(root)
            failures = [f"{r.name}: {r.errors}" for r in results if not r.passed]
            self.assertEqual(failures, [], f"Expected all checks to pass, got: {failures}")
            # Workspace-aliased internal path dep `pal` must NOT be counted as third-party.
            dep_res = next(r for r in results if r.name == "deps")
            self.assertIn("direct 0/25", dep_res.detail)

    def test_pal_isolation_guard_and_workspace_aliases_and_multiline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as ext_tmp:
            root = Path(tmp)
            ext_libc = Path(ext_tmp) / "libc"
            write_text(
                ext_libc / "Cargo.toml",
                '[package]\nname = "libc"\nversion = "0.1.0"\nedition = "2024"\n[workspace]\n',
            )
            write_text(ext_libc / "src" / "lib.rs", "pub type c_int = i32;\n")

            create_temp_workspace(
                root,
                workspace_deps=(
                    'sys_alias = { package = "rustix", version = "0.38" }\n'
                    f'c_alias = {{ path = "{ext_libc.as_posix()}" }}\n'
                ),
            )
            add_crate(
                root,
                "kest-pal",
                lib_rs='pub const P: &str = "/proc/cpuinfo";\npub const S: &str = "/sys/class/net";\n',
            )
            add_crate(
                root,
                "kest-bad",
                extra_deps=(
                    "sys_alias = { workspace = true }\n"
                    "c_alias = { workspace = true }\n"
                    'nix = "0.29"\n'
                ),
                lib_rs="""\
                // Allowed comment mentioning /proc and libc
                extern crate
                    nix;
                use ::{rustix as r};
                use {libc, std::fmt};
                pub fn f() -> (&'static str, &'static str, &'static str, &'static str) {
                    let _ = libc
                        ::c_int;
                    (
                        "/proc/self/stat",
                        r#"/sys/class/backlight"#,
                        "/pr\\
                          oc/meminfo",
                        "/system/ok",
                    )
                }
                """,
            )

            res = checks.check_pal_isolation(root)
            self.assertFalse(res.passed)
            joined = "\n".join(res.errors)
            self.assertIn("forbidden PAL dependency 'rustix'", joined)
            self.assertIn("forbidden PAL dependency 'libc'", joined)
            self.assertIn("forbidden PAL dependency 'nix'", joined)
            self.assertIn("forbidden 'nix' reference", joined)
            self.assertIn("forbidden 'rustix' reference", joined)
            self.assertIn("forbidden 'libc' reference", joined)
            self.assertEqual(joined.count("forbidden /proc or /sys access"), 3)
            self.assertFalse(any(e.startswith("crates/kest-pal") for e in res.errors))

            # Verify no double-counting of workspace-aliased `sys_alias` as both alias and `rustix`.
            dep_summary = common.collect_dependency_summary(root, None, common.toolchain_env())
            self.assertEqual(dep_summary.direct_third_party, ["libc", "nix", "rustix"])

    def test_unsafe_guard_and_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            budgets = common.load_budgets(root)

            # 1) Valid: multiline // SAFETY:, multiline #[allow(...)], inline, unsafe fn/trait/impl/extern.
            add_crate(
                root,
                "kest-pal",
                lib_rs="""\
                // SAFETY:
                // Caller guarantees pointer validity and alignment.
                #[allow(
                    clippy::needless_borrow,
                    dead_code
                )]
                pub unsafe fn ok_fn(x: *const u32) -> u32 {
                    unsafe { *x } // SAFETY: upheld by ok_fn contract.
                }
                // SAFETY: Marker trait contract documented on impls.
                pub unsafe trait Marker {}
                // SAFETY: Unit type satisfies Marker invariants.
                unsafe impl Marker for () {}
                // SAFETY: External symbol matches C ABI.
                unsafe extern "C" {}
                """,
            )
            res_ok = checks.check_unsafe(root, budgets)
            self.assertTrue(res_ok.passed, f"Unexpected unsafe errors: {res_ok.errors}")

            # 2) Bypass attempts that MUST all FAIL:
            #    - trailing // SAFETY: on preceding code line
            #    - preceding string literal containing "// SAFETY:"
            #    - same-line string literal containing "// SAFETY:"
            #    - empty `// SAFETY:` with no continuation reason
            write_text(
                root / "crates" / "kest-pal" / "src" / "lib.rs",
                """\
                pub fn bypasses(x: &u32) -> u32 {
                    let _ = unsafe { *(x as *const u32) }; // SAFETY: valid for first only
                    let a = unsafe { *(x as *const u32) };
                    let _ = "// SAFETY: fake in preceding string";
                    let b = unsafe { *(x as *const u32) };
                    let _ = unsafe { let _s = "// SAFETY: fake in same-line string"; *(x as *const u32) };
                    // SAFETY:
                    let c = unsafe { *(x as *const u32) };
                    a + b + c
                }
                """,
            )
            res_bypasses = checks.check_unsafe(root, budgets)
            self.assertFalse(res_bypasses.passed)
            self.assertEqual(len(res_bypasses.errors), 4, f"Got errors: {res_bypasses.errors}")

            # 3) Non-allowlisted crate WITH // SAFETY: still fails.
            write_text(root / "crates" / "kest-pal" / "src" / "lib.rs", "pub fn clean() {}\n")
            add_crate(
                root,
                "kest-app",
                lib_rs="""\
                pub fn forbidden(x: &u32) -> u32 {
                    // SAFETY: even documented unsafe is forbidden outside allowlist.
                    unsafe { *(x as *const u32) }
                }
                """,
            )
            res_outside = checks.check_unsafe(root, budgets)
            self.assertFalse(res_outside.passed)
            self.assertIn("allowlist", "\n".join(res_outside.errors))

    def test_contracts_loc_and_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            budgets = common.load_budgets(root)

            # Missing CONTRACT.md
            add_crate(root, "kest-c", contract=None)
            self.assertFalse(checks.check_contracts_and_loc(root, budgets).passed)

            # HTML-commented budget must be ignored (fails as missing)
            write_text(
                root / "crates" / "kest-c" / "CONTRACT.md",
                "# Contract\n<!-- LOC budget: 9999 -->\n",
            )
            self.assertFalse(checks.check_contracts_and_loc(root, budgets).passed)

            # Negative LOC budget must be rejected
            write_text(
                root / "crates" / "kest-c" / "CONTRACT.md",
                "# Contract\nLOC budget: -50\n",
            )
            self.assertFalse(checks.check_contracts_and_loc(root, budgets).passed)

            # Random prose number under ## LOC Budget must NOT be misparsed as a budget
            write_text(
                root / "crates" / "kest-c" / "CONTRACT.md",
                "# Contract\n## 5. LOC Budget\nWe aim to keep phase 2 small.\n",
            )
            self.assertFalse(checks.check_contracts_and_loc(root, budgets).passed)

            # build.rs + custom root .rs files MUST count toward LOC cap, while tests/*.rs do not
            write_text(
                root / "crates" / "kest-c" / "CONTRACT.md",
                "# Contract\n## 5. LOC Budget\n- 3 lines\n",
            )
            write_text(root / "crates" / "kest-c" / "src" / "lib.rs", "pub fn a() {}\n")
            write_text(root / "crates" / "kest-c" / "tests" / "sim.rs", "fn t1() {}\nfn t2() {}\nfn t3() {}\nfn t4() {}\n")
            self.assertTrue(checks.check_contracts_and_loc(root, budgets).passed)

            # Adding 3 non-blank lines in build.rs pushes total to 4 > 3 -> FAIL
            write_text(
                root / "crates" / "kest-c" / "build.rs",
                "fn main() {\n    let _ = 1;\n}\n",
            )
            res_over = checks.check_contracts_and_loc(root, budgets)
            self.assertFalse(res_over.passed)
            self.assertIn("4 non-blank Rust LOC exceeds CONTRACT.md budget (3)", "\n".join(res_over.errors))

    def test_no_shell_glue_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            add_crate(root, "kest-init")
            write_text(root / "crates" / "kest-init" / "a.sh", "echo nope\n")
            write_text(root / "crates" / "kest-init" / "b.ksh", "echo nope\n")
            write_text(root / "crates" / "kest-init" / "hook1", "#!/usr/bin/env -i sh\necho nope\n")
            write_text(root / "crates" / "kest-init" / "hook2", "#!/bin/busybox ash\necho nope\n")
            target_file = root / "outside.rs"
            write_text(target_file, "pub fn sneaky() {}\n")
            os.symlink(target_file, root / "crates" / "kest-init" / "src" / "link.rs")

            res = checks.check_no_shell_glue(root)
            self.assertFalse(res.passed)
            joined = "\n".join(res.errors)
            self.assertIn("a.sh", joined)
            self.assertIn("b.ksh", joined)
            self.assertIn("hook1", joined)
            self.assertIn("hook2", joined)
            self.assertIn("symlink is forbidden", joined)

    def test_dependency_caps_duplicate_versions_and_banned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as ext_tmp:
            root = Path(tmp)
            ext_root = Path(ext_tmp)
            # Create two distinct versions of `ext-dup` (0.1.0 and 0.2.0) + wrapper `ext-a` -> 3 pkg IDs.
            dup_v1 = ext_root / "dup1"
            write_text(dup_v1 / "Cargo.toml", '[package]\nname = "ext-dup"\nversion = "0.1.0"\nedition = "2024"\n[workspace]\n')
            write_text(dup_v1 / "src" / "lib.rs", "pub fn v() -> u32 { 1 }\n")

            dup_v2 = ext_root / "dup2"
            write_text(dup_v2 / "Cargo.toml", '[package]\nname = "ext-dup"\nversion = "0.2.0"\nedition = "2024"\n[workspace]\n')
            write_text(dup_v2 / "src" / "lib.rs", "pub fn v() -> u32 { 2 }\n")

            ext_a = ext_root / "ext-a"
            write_text(
                ext_a / "Cargo.toml",
                f'[package]\nname = "ext-a"\nversion = "0.1.0"\nedition = "2024"\n[workspace]\n'
                f'[dependencies]\next-dup = {{ path = "{dup_v2.as_posix()}" }}\n',
            )
            write_text(ext_a / "src" / "lib.rs", "pub fn a() -> u32 { ext_dup::v() }\n")

            tight_budgets = """\
[dependencies]
max_direct_deps = 2
max_transitive_deps = 2
banned_crates = ["tokio"]

[contracts]
max_contract_lines = 80

[unsafe]
allowlist = []
"""
            create_temp_workspace(root, budgets=tight_budgets)
            add_crate(
                root,
                "kest-demo",
                extra_deps=(
                    f'ext-a = {{ path = "{ext_a.as_posix()}" }}\n'
                    f'ext-dup = {{ path = "{dup_v1.as_posix()}" }}\n'
                ),
                lib_rs="pub fn go() -> u32 { ext_a::a() + ext_dup::v() }\n",
            )

            env = common.toolchain_env()
            _, meta = checks.check_cargo(root, env)
            dep_summary = common.collect_dependency_summary(root, meta, env)
            res_trans = checks.check_dependencies(common.load_budgets(root), dep_summary)
            self.assertFalse(res_trans.passed)
            # Duplicate versions of `ext-dup` must count as 3 package IDs, exceeding cap 2!
            self.assertIn("transitive third-party crates (3) exceed cap (2)", "\n".join(res_trans.errors))

            # Banned crate + direct cap exceeded
            add_crate(root, "kest-banned", extra_deps='tokio = "1"\n')
            dep_summary2 = common.collect_dependency_summary(root, None, env)
            res_banned = checks.check_dependencies(common.load_budgets(root), dep_summary2)
            self.assertFalse(res_banned.passed)
            joined = "\n".join(res_banned.errors)
            self.assertIn("banned direct dependency: 'tokio'", joined)
            self.assertIn("direct third-party deps (3) exceed cap (2)", joined)

    def test_cargo_lint_member_placement_and_rustflags_hardening(self) -> None:
        env = common.toolchain_env()

        # 1) Ambient RUSTFLAGS="" or "-A warnings" MUST still fail on Rust warning.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            add_crate(root, "kest-warn", lib_rs="pub fn f() { let unused_var = 123; }\n")
            for ambient in ("", "-A warnings"):
                env_override = dict(env, RUSTFLAGS=ambient)
                res, _ = checks.check_cargo(root, env_override)
                self.assertFalse(res.passed, f"Warning bypassed with RUSTFLAGS={ambient!r}")
                self.assertIn("cargo check failed", "\n".join(res.errors))

        # 2) Missing `[lints] workspace = true` fails check_cargo.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            add_crate(root, "kest-nolints", inherit_lints=False)
            res, _ = checks.check_cargo(root, env)
            self.assertFalse(res.passed)
            self.assertIn("[lints] workspace = true", "\n".join(res.errors))

        # 3) Clippy lint fails under clippy -D warnings.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root)
            add_crate(
                root,
                "kest-clippy",
                lib_rs="pub fn f(b: bool) -> bool { if b == true { true } else { false } }\n",
            )
            res, _ = checks.check_cargo(root, env)
            self.assertFalse(res.passed)
            self.assertIn("cargo clippy failed", "\n".join(res.errors))

        # 4) Workspace member outside crates/* fails check_cargo AND is scanned by guards.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root, members=["extra/rogue"])
            add_crate(
                root,
                "rogue",
                subdir="extra",
                contract=None,
                lib_rs='pub const P: &str = "/proc/self/maps";\n',
            )
            results = checks.run_all_checks(root)
            by_name = {r.name: r for r in results}
            self.assertFalse(by_name["cargo"].passed)
            self.assertIn("must live directly under crates/<name>/", "\n".join(by_name["cargo"].errors))
            self.assertFalse(by_name["pal-seam"].passed)
            self.assertFalse(by_name["contracts-loc"].passed)

    def test_error_resilience_glob_and_toolchain_env(self) -> None:
        # Missing binary returns exit 127 without FileNotFoundError traceback.
        proc = common.run(["kest-nonexistent-binary-99999"])
        self.assertEqual(proc.returncode, 127)
        self.assertIn("command not found", proc.stderr)

        # glob_match preserves leading dot in hidden paths (removeprefix("./"), not lstrip("./")).
        self.assertTrue(common.glob_match(".hidden/foo.rs", ".hidden/**"))
        self.assertTrue(common.glob_match("./crates/kest-pal/src/lib.rs", "crates/kest-pal/src/**"))

        # Corrupt budgets.toml produces clean FAIL result, never traceback.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_text(root / "tools" / "kest" / "budgets.toml", "[broken\n")
            results = checks.run_all_checks(root)
            self.assertEqual(len(results), 1)
            self.assertFalse(results[0].passed)

        # Toolchain env prepends ~/.cargo/bin when missing from PATH.
        env = common.toolchain_env({"PATH": "/usr/bin:/bin"})
        cargo_bin = Path.home() / ".cargo" / "bin"
        if cargo_bin.is_dir():
            self.assertTrue(env["PATH"].startswith(str(cargo_bin)))


class WorkStatusAndCliTests(unittest.TestCase):
    def _fixture_issues(self, now: datetime | None = None) -> list[dict]:
        ref = now or datetime.now(timezone.utc)
        fresh1 = (ref - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        fresh2 = (ref - timedelta(hours=2) + timedelta(seconds=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        stale = (ref - timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        return [
            {
                "number": 1,
                "title": "[Phase 0] Workspace",
                "state": "OPEN",
                "labels": [{"name": "in-progress"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "- **Area:** `./tools/kest/`, `Cargo.toml`\n- **Depends on:** none\n",
                "comments": [
                    {
                        "body": (
                            '<!-- kest-claim: {"branch": "issue-1-first", '
                            f'"claimed_at": "{fresh1}", "agent": "a1", "nonce": "aaa"}} -->'
                        )
                    },
                    {
                        # Concurrent second claim must NOT overwrite the first non-stale owner!
                        "body": (
                            '<!-- kest-claim: {"branch": "issue-1-second", '
                            f'"claimed_at": "{fresh2}", "agent": "a2", "nonce": "bbb"}} -->'
                        )
                    },
                ],
                "updatedAt": fresh2,
                "url": "https://github.com/kest-os/kest/issues/1",
            },
            {
                "number": 2,
                "title": "[Phase 0] Stale orphan in-progress (no comment)",
                "state": "OPEN",
                "labels": [{"name": "in-progress"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "* Crate: `kernel/`\n* Depends on:\n  - #99\n",
                "comments": [],
                "updatedAt": stale,
                "url": "https://github.com/kest-os/kest/issues/2",
            },
            {
                "number": 3,
                "title": "[Phase 0] Blocked by multiline dep #1",
                "state": "OPEN",
                "labels": [],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `crates/kest-pal`\n**Depends on:**\n- #1\n- #99\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/3",
            },
            {
                "number": 4,
                "title": "[Phase 0] Collides with tools/kest",
                "state": "OPEN",
                "labels": [{"name": "ready"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `tools/kest/sub`\n**Depends on:** #99\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/4",
            },
            {
                "number": 5,
                "title": "[Phase 0] Unblocked ready crate",
                "state": "OPEN",
                "labels": [{"name": "ready"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `crates/kest-proto`\n**Depends on:** #99\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/5",
            },
            {
                "number": 6,
                "title": "[P0] Fix broken main build",
                "state": "OPEN",
                "labels": [{"name": "p0-broken"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `tools/kest`\n**Depends on:** none\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/6",
            },
            {
                "number": 7,
                "title": "Decide color token default",
                "state": "OPEN",
                "labels": [{"name": "needs-decision"}],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `crates/kest-shell`\n**Depends on:** none\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/7",
            },
            {
                "number": 99,
                "title": "Closed prerequisite",
                "state": "CLOSED",
                "labels": [],
                "milestone": {"number": 1, "title": "Phase 0 — Build & Verification"},
                "body": "**Area:** `docs`\n**Depends on:** none\n",
                "comments": [],
                "url": "https://github.com/kest-os/kest/issues/99",
            },
        ]

    def test_work_queue_first_writer_wins_orphan_ttl_and_multiline_parsing(self) -> None:
        now = datetime(2026, 12, 29, 18, 0, 0, tzinfo=timezone.utc)
        q = work.classify_queue(self._fixture_issues(now=now), now=now)

        # First non-stale claim wins on #1 (`issue-1-first`, nonce `aaa`).
        active_1 = q["in_progress"][0]
        self.assertEqual(active_1.number, 1)
        assert active_1.claim is not None
        self.assertEqual(active_1.claim.branch, "issue-1-first")
        self.assertEqual(active_1.claim.nonce, "aaa")
        self.assertEqual(active_1.areas, ("tools/kest", "Cargo.toml"))

        # Orphan `in-progress` #2 expired via updatedAt -> classified as stale & reclaimable.
        self.assertEqual([i.number for i in q["stale"]], [2])
        self.assertEqual([i.number for i in q["next"]], [6, 5, 2])
        self.assertEqual([i.number for i in q["needs_decision"]], [7])

        blocked_map = {e["issue"].number: e for e in q["blocked"]}
        self.assertEqual(set(blocked_map.keys()), {3, 4})
        self.assertEqual(blocked_map[3]["unmet_deps"], [1])
        self.assertEqual(blocked_map[4]["area_collisions"], [1])

        self.assertIsNone(work.validate_claim(5, q)[1])
        self.assertIsNone(work.validate_claim(2, q)[1])
        self.assertIsNotNone(work.validate_claim(1, q)[1])
        self.assertIsNotNone(work.validate_claim(3, q)[1])
        self.assertIsNotNone(work.validate_claim(4, q)[1])
        self.assertIsNotNone(work.validate_claim(7, q)[1])

        # Sibling metadata bullets must NOT be swallowed as dependencies.
        self.assertEqual(
            work.parse_depends_on("- **Area:** `crates/kest-pal`\n- **Depends on:** none\n- **Blocks:** #4, #5\n"),
            (),
        )
        self.assertEqual(
            work.parse_depends_on("- **Depends on:** #1\n- **Related:** #9\n"),
            (1,),
        )
        self.assertEqual(
            work.parse_depends_on("- **Depends on:**\n  - #1\n  - #2\n- **Blocks:** #8\n"),
            (1, 2),
        )

    def test_mocked_claim_toctou_and_unclaim(self) -> None:
        fixture = self._fixture_issues()
        posted_comments: list[str] = []
        edit_cmds: list[list[str]] = []

        # 1) Winning claim: our nonce is the first active claim.
        def fake_run_win(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "issue", "comment"]:
                posted_comments.append(cmd[cmd.index("--body") + 1])
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["gh", "issue", "edit"]:
                edit_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["gh", "issue", "view"]:
                return subprocess.CompletedProcess(
                    cmd, 0, json.dumps({"comments": [{"body": c} for c in posted_comments]}), ""
                )
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(work, "fetch_github_issues", return_value=fixture),
            mock.patch.object(common, "run", side_effect=fake_run_win),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            rc = work.cmd_work_claim(Path("."), 5, branch="feat-5", agent="agent-a")
        self.assertEqual(rc, 0)
        self.assertIn("--remove-label", edit_cmds[0])
        self.assertIn("nonce", posted_comments[0])

        # 2) Losing TOCTOU race: another agent's claim appears BEFORE ours -> returns 1 to stderr.
        race_winner = (
            '<!-- kest-claim: {"branch": "rival", "claimed_at": "'
            + datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            + '", "agent": "rival-bot", "nonce": "winner00"} -->'
        )
        posted_comments.clear()
        edit_cmds.clear()

        def fake_run_lose(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if cmd[:3] == ["gh", "issue", "comment"]:
                posted_comments.append(cmd[cmd.index("--body") + 1])
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["gh", "issue", "edit"]:
                edit_cmds.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, "", "")
            if cmd[:3] == ["gh", "issue", "view"]:
                comments = [{"body": race_winner}] + [{"body": c} for c in posted_comments]
                return subprocess.CompletedProcess(cmd, 0, json.dumps({"comments": comments}), "")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        stderr_buf = io.StringIO()
        with (
            mock.patch.object(work, "fetch_github_issues", return_value=fixture),
            mock.patch.object(common, "run", side_effect=fake_run_lose),
            mock.patch("sys.stderr", stderr_buf),
        ):
            rc_lose = work.cmd_work_claim(Path("."), 5, branch="feat-5", agent="agent-b")
        self.assertEqual(rc_lose, 1)
        self.assertIn("claim race lost", stderr_buf.getvalue())
        self.assertFalse(
            any(("--remove-label", "in-progress") in list(zip(c, c[1:])) for c in edit_cmds)
        )

        # 3) Unclaim rejects non-in-progress issue (#5), succeeds on in-progress (#1) and restores ready.
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(work, "fetch_github_issues", return_value=fixture),
            mock.patch("sys.stderr", stderr_buf),
        ):
            self.assertEqual(work.cmd_work_unclaim(Path("."), 5), 1)
            self.assertIn("not labeled in-progress", stderr_buf.getvalue())

        unclaim_calls: list[list[str]] = []

        def fake_unclaim_run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            unclaim_calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with (
            mock.patch.object(work, "fetch_github_issues", return_value=fixture),
            mock.patch.object(common, "run", side_effect=fake_unclaim_run),
            mock.patch("sys.stdout", new_callable=io.StringIO),
        ):
            self.assertEqual(work.cmd_work_unclaim(Path("."), 1), 0)
        # Comment MUST be posted BEFORE editing labels.
        self.assertEqual(len(unclaim_calls), 2)
        self.assertEqual(unclaim_calls[0][:3], ["gh", "issue", "comment"])
        self.assertEqual(unclaim_calls[1][:3], ["gh", "issue", "edit"])
        self.assertIn("--remove-label", unclaim_calls[1])
        self.assertIn("--add-label", unclaim_calls[1])

    def test_paginated_closed_issue_fetch(self) -> None:
        open_json = json.dumps([{"number": 10, "title": "Open", "state": "OPEN", "labels": [], "body": "", "comments": []}])
        closed_pages = (
            json.dumps([{"number": 1, "title": "C1", "state": "closed", "labels": []}])
            + "\n"
            + json.dumps([
                {"number": 2, "title": "PR2", "state": "closed", "pull_request": {"url": "..."}},
                {"number": 3, "title": "C3", "state": "closed", "labels": []},
            ])
        )

        def fake_gh(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            if "list" in cmd:
                return subprocess.CompletedProcess(cmd, 0, open_json, "")
            return subprocess.CompletedProcess(cmd, 0, closed_pages, "")

        with mock.patch.object(common, "run", side_effect=fake_gh):
            merged = work.fetch_github_issues(Path("."))
        self.assertEqual([i["number"] for i in merged], [10, 1, 3])

    def test_status_report_stale_claims_warnings_and_cli_args(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            create_temp_workspace(root, members=[])
            write_text(
                root / "tools" / "kest" / "gates.toml",
                """\
                [phase]
                number = 0
                title = "Phase 0 — Build & Verification"
                [audit]
                interval_landings = 10
                audit_commit_prefix = "[audit]"
                [[gates]]
                id = "ci_workflow_present"
                description = "CI workflow present"
                tier = "ci"
                metric = "ci.verify_workflow_present"
                op = "eq"
                target = true
                """,
            )
            report = status.build_status(
                root,
                self._fixture_issues(),
                open_milestones=[{"number": 1, "title": "Phase 0 — Build & Verification"}],
                extra_warnings=["milestone check degraded"],
                audit_status={
                    "landings_since_audit": 0,
                    "interval": 10,
                    "audit_due": False,
                    "last_audit_commit": None,
                },
            )
            self.assertEqual(report["phase"]["title"], "Phase 0 — Build & Verification")
            self.assertEqual(report["phase"]["completed_issues"], 1)
            self.assertEqual(report["queue"]["stale_claims"], 1)
            rendered = status.format_status_text(report)
            self.assertIn("stale claims   : 1", rendered)
            self.assertIn("#7 Decide color token default", rendered)
            self.assertIn("Warnings (1):", rendered)

        # CLI accepts --root and --json in both parent and subcommand positions.
        parser = cli.build_parser()
        a1 = parser.parse_args(["work", "--root", "/tmp", "--json", "next"])
        self.assertEqual(a1.root, Path("/tmp"))
        self.assertTrue(a1.json)
        a2 = parser.parse_args(["work", "next", "--root", "/tmp", "--json"])
        self.assertEqual(a2.root, Path("/tmp"))
        self.assertTrue(a2.json)
        a3 = parser.parse_args(["work", "claim", "5", "--root", "/tmp", "--json", "--branch", "b"])
        self.assertEqual(a3.root, Path("/tmp"))
        self.assertTrue(a3.json)
        self.assertEqual(a3.issue_id, 5)


if __name__ == "__main__":
    unittest.main()
