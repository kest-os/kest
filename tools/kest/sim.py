"""Tier 1 deterministic simulation runner (`./kest sim`)."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import sys
import time
from typing import Any, Mapping

if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import common

DEFAULT_SEED = 42
DEFAULT_ITERATIONS = 64
MAX_ITERATIONS = 100_000
MAX_U64 = (1 << 64) - 1

_TEST_RESULT_RE = re.compile(
    r"test result:\s+(ok|FAILED)\.\s+"
    r"(\d+)\s+passed;\s+"
    r"(\d+)\s+failed;\s+"
    r"(\d+)\s+ignored;\s+"
    r"(\d+)\s+measured;\s+"
    r"(\d+)\s+filtered out"
)
_SIM_METRIC_RE = re.compile(
    r"\bKEST_SIM_METRIC\s+crate=([A-Za-z0-9_-]+)\s+power_cuts=(\d+)\s+crashes=(\d+)\b"
)
_SIM_WCAG_RE = re.compile(r"\bKEST_SIM_WCAG\s+passed=(\d+)\b")


@dataclass(frozen=True)
class SimTestSummary:
    """Aggregated counts parsed from Cargo test runner output."""

    suites: int
    passed: int
    failed: int
    ignored: int
    measured: int
    filtered_out: int
    any_suite_failed: bool


def resolve_seed(
    cli_seed: str | int | None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Resolve simulation seed from CLI > SEED env var > DEFAULT_SEED (validating u64)."""
    source = "default"
    raw: str | int | None = cli_seed
    if raw is not None:
        source = "--seed"
    else:
        env_map = os.environ if env is None else env
        if "SEED" in env_map:
            raw = env_map["SEED"]
            source = "SEED"
        else:
            return DEFAULT_SEED

    if isinstance(raw, bool):
        raise ValueError(f"invalid {source} value {raw!r}: expected unsigned 64-bit integer")
    if isinstance(raw, int):
        val = raw
    else:
        text = raw.strip()
        if not text:
            raise ValueError(f"invalid {source} value {raw!r}: expected unsigned 64-bit integer")
        try:
            val = int(text, 10)
        except ValueError as exc:
            raise ValueError(
                f"invalid {source} value {raw!r}: expected unsigned 64-bit integer"
            ) from exc

    if val < 0 or val > MAX_U64:
        raise ValueError(
            f"invalid {source} value {raw!r}: must be between 0 and {MAX_U64}"
        )
    return val


def resolve_iterations(
    cli_iterations: str | int | None,
    env: Mapping[str, str] | None = None,
) -> int:
    """Resolve simulation iterations from CLI > KEST_SIM_ITERS env var > DEFAULT_ITERATIONS."""
    source = "default"
    raw: str | int | None = cli_iterations
    if raw is not None:
        source = "--iterations"
    else:
        env_map = os.environ if env is None else env
        if "KEST_SIM_ITERS" in env_map:
            raw = env_map["KEST_SIM_ITERS"]
            source = "KEST_SIM_ITERS"
        else:
            return DEFAULT_ITERATIONS

    if isinstance(raw, bool):
        raise ValueError(
            f"invalid {source} value {raw!r}: expected integer in 1..={MAX_ITERATIONS}"
        )
    if isinstance(raw, int):
        val = raw
    else:
        text = raw.strip()
        if not text:
            raise ValueError(
                f"invalid {source} value {raw!r}: expected integer in 1..={MAX_ITERATIONS}"
            )
        try:
            val = int(text, 10)
        except ValueError as exc:
            raise ValueError(
                f"invalid {source} value {raw!r}: expected integer in 1..={MAX_ITERATIONS}"
            ) from exc

    if val < 1 or val > MAX_ITERATIONS:
        raise ValueError(
            f"invalid {source} value {raw!r}: must be between 1 and {MAX_ITERATIONS}"
        )
    return val


def parse_cargo_test_output(output: str) -> SimTestSummary:
    """Parse all `test result:` summary lines emitted by `cargo test`."""
    suites = 0
    passed = 0
    failed = 0
    ignored = 0
    measured = 0
    filtered_out = 0
    any_suite_failed = False

    for match in _TEST_RESULT_RE.finditer(output):
        status, p, f, ign, meas, filt = match.groups()
        suites += 1
        passed += int(p)
        failed += int(f)
        ignored += int(ign)
        measured += int(meas)
        filtered_out += int(filt)
        if status != "ok":
            any_suite_failed = True

    return SimTestSummary(
        suites=suites,
        passed=passed,
        failed=failed,
        ignored=ignored,
        measured=measured,
        filtered_out=filtered_out,
        any_suite_failed=any_suite_failed,
    )


def parse_sim_metrics(output: str) -> tuple[int, int, dict[str, dict[str, int]]]:
    """Parse `KEST_SIM_METRIC crate=<c> power_cuts=<p> crashes=<k>` lines from test stdout."""
    total_power_cuts = 0
    total_crashes = 0
    per_crate: dict[str, dict[str, int]] = {}
    for match in _SIM_METRIC_RE.finditer(output):
        crate, cuts_s, crashes_s = match.groups()
        cuts = int(cuts_s)
        crashes = int(crashes_s)
        total_power_cuts += cuts
        total_crashes += crashes
        entry = per_crate.setdefault(crate, {"power_cuts": 0, "crashes": 0})
        entry["power_cuts"] += cuts
        entry["crashes"] += crashes
    return total_power_cuts, total_crashes, per_crate


def parse_sim_wcag(output: str) -> bool:
    """Parse `KEST_SIM_WCAG passed=<n>` markers from test stdout; require >=1 positive and 0 failed."""
    seen_pass = False
    for match in _SIM_WCAG_RE.finditer(output):
        if int(match.group(1)) <= 0:
            return False
        seen_pass = True
    return seen_pass


def format_reproduce_cmd(
    seed: int,
    *,
    iterations: int = DEFAULT_ITERATIONS,
    filter_pat: str | None = None,
) -> str:
    """Format the exact command to reproduce a simulation run."""
    parts = [f"SEED={seed}", "./kest", "sim"]
    if iterations != DEFAULT_ITERATIONS:
        parts.extend(["--iterations", str(iterations)])
    if filter_pat:
        parts.extend(["--filter", shlex.quote(filter_pat)])
    return " ".join(parts)


def build_cargo_sim_cmd(
    *,
    filter_pat: str | None = None,
    locked: bool = True,
) -> list[str]:
    """Build the `cargo test` command covering all workspace host unit & sim suites."""
    cmd = ["cargo", "test", "--workspace"]
    if locked:
        cmd.append("--locked")
    cmd.append("--no-fail-fast")
    if filter_pat:
        cmd.extend(["--", filter_pat, "--nocapture"])
    else:
        cmd.extend(["--", "--nocapture"])
    return cmd


def add_subparser(sub: argparse._SubParsersAction[Any]) -> argparse.ArgumentParser:
    """Register the `sim` subcommand on `./kest`."""
    p_sim = sub.add_parser("sim", help="Tier 1 deterministic host simulation tests (<5s).")
    p_sim.add_argument(
        "--seed",
        default=None,
        help=f"Deterministic 64-bit RNG seed (defaults to SEED env var or {DEFAULT_SEED}).",
    )
    p_sim.add_argument(
        "--iterations",
        default=None,
        help=(
            f"Seeded fuzz iteration count in 1..={MAX_ITERATIONS} "
            f"(defaults to KEST_SIM_ITERS or {DEFAULT_ITERATIONS})."
        ),
    )
    p_sim.add_argument(
        "--filter",
        default=None,
        help="Optional Cargo test name filter substring.",
    )
    p_sim.add_argument(
        "--unit",
        action="store_true",
        default=True,
        help="Include workspace library/unit tests (enabled by default).",
    )
    p_sim.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p_sim.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Workspace root directory (defaults to repo root).",
    )
    return p_sim


def cmd_sim(
    root: Path,
    *,
    seed: str | int | None = None,
    iterations: str | int | None = None,
    filter_pat: str | None = None,
    include_unit: bool = True,
    as_json: bool = False,
) -> int:
    """Execute Tier 1 host simulation & protocol tests and enforce zero silent skips."""
    _ = include_unit  # All workspace unit, protocol, and simulation tests run by default.
    try:
        seed_val = resolve_seed(seed)
        iters_val = resolve_iterations(iterations)
    except ValueError as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
            print(f"kest sim: ERROR: {exc}", file=sys.stderr)
        else:
            print(f"kest sim: ERROR: {exc}", file=sys.stderr)
        return 2

    reproduce = format_reproduce_cmd(
        seed_val,
        iterations=iters_val,
        filter_pat=filter_pat,
    )

    env = common.toolchain_env()
    env["SEED"] = str(seed_val)
    env["KEST_SIM_ITERS"] = str(iters_val)

    has_lockfile = (root / "Cargo.lock").is_file()
    cmd = build_cargo_sim_cmd(filter_pat=filter_pat, locked=has_lockfile)
    t0 = time.perf_counter()
    proc = common.run(cmd, cwd=root, env=env)
    elapsed_s = time.perf_counter() - t0

    combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
    summary = parse_cargo_test_output(combined)
    total_power_cuts, total_crashes, sim_metrics = parse_sim_metrics(combined)
    wcag_passed = parse_sim_wcag(combined)

    error_msg: str | None = None
    if proc.returncode != 0:
        error_msg = f"cargo test exited with status {proc.returncode}"
    elif summary.any_suite_failed or summary.failed > 0:
        error_msg = f"{summary.failed} simulation test(s) failed"
    elif summary.ignored > 0:
        error_msg = f"{summary.ignored} ignored test(s) (zero silent skips)"
    elif summary.passed == 0:
        error_msg = "zero simulation tests executed (zero silent skips)"

    ok = error_msg is None

    if as_json:
        payload: dict[str, Any] = {
            "ok": ok,
            "seed": seed_val,
            "iterations": iters_val,
            "filter": filter_pat,
            "suites": summary.suites,
            "passed": summary.passed,
            "failed": summary.failed,
            "ignored": summary.ignored,
            "filtered_out": summary.filtered_out,
            "total_power_cuts": total_power_cuts,
            "total_crashes": total_crashes,
            "wcag_passed": wcag_passed,
            "sim_metrics": sim_metrics,
            "elapsed_s": round(elapsed_s, 4),
            "reproduce": reproduce,
            "error": error_msg,
        }
        if not ok:
            payload["output"] = combined
            if combined.strip():
                print(combined.rstrip(), file=sys.stderr)
        print(json.dumps(payload, indent=2))
        return 0 if ok else 1

    if not ok and combined.strip():
        print(combined.rstrip(), file=sys.stderr)

    status_tag = "PASS" if ok else "FAIL"
    print(
        f"kest sim: {status_tag} "
        f"({summary.passed} passed, {summary.failed} failed, {summary.ignored} ignored, "
        f"power_cuts={total_power_cuts}, crashes={total_crashes}, "
        f"seed={seed_val}, iters={iters_val}, {elapsed_s:.2f}s)"
    )
    if error_msg is not None:
        print(f"Reason: {error_msg}", file=sys.stderr)
    print(f"Reproduce with: {reproduce}")
    return 0 if ok else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sim.py",
        description="Tier 1 deterministic simulation runner for Kest.",
    )
    parser.add_argument("--seed", default=None)
    parser.add_argument("--iterations", default=None)
    parser.add_argument("--filter", default=None)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--root", type=Path, default=common.REPO_ROOT)
    args = parser.parse_args(argv)
    return cmd_sim(
        args.root.resolve(),
        seed=args.seed,
        iterations=args.iterations,
        filter_pat=args.filter,
        as_json=args.json,
    )


if __name__ == "__main__":
    sys.exit(main())
