"""Top-level argument parser for `./kest`."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys

import bench
import checks
import common
import image
import land
import look
import run_desktop
import sim
import status
import tier2
import work


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="./kest",
        description="Kest OS build, verification, and queue CLI.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # ./kest check
    p_check = sub.add_parser("check", help="Tier 0 static & architectural checks (<2s).")
    p_check.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Workspace root directory (defaults to repo root).",
    )
    p_check.add_argument(
        "--self-test",
        action="store_true",
        help="Run automated self-tests proving every Tier 0 guard catches violations.",
    )

    # ./kest work [next|claim|unclaim]
    p_work = sub.add_parser("work", help="Inspect or claim rolling-wave GitHub issues.")
    p_work.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")
    p_work.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Repository root directory.",
    )
    work_sub = p_work.add_subparsers(dest="work_cmd")

    p_next = work_sub.add_parser("next", help="List unblocked issues ready to claim.")
    p_next.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON."
    )
    p_next.add_argument(
        "--root", type=Path, default=argparse.SUPPRESS, help="Repository root directory."
    )

    p_claim = work_sub.add_parser("claim", help="Claim an unblocked issue.")
    p_claim.add_argument("issue_id", type=int, help="GitHub issue number.")
    p_claim.add_argument("--branch", default=None, help="Branch name recorded in claim comment.")
    p_claim.add_argument("--agent", default=None, help="Agent identifier recorded in claim comment.")
    p_claim.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON."
    )
    p_claim.add_argument(
        "--root", type=Path, default=argparse.SUPPRESS, help="Repository root directory."
    )

    p_unclaim = work_sub.add_parser("unclaim", help="Release an in-progress issue claim.")
    p_unclaim.add_argument("issue_id", type=int, help="GitHub issue number.")
    p_unclaim.add_argument("--agent", default=None, help="Agent identifier recorded in unclaim comment.")
    p_unclaim.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit machine-readable JSON."
    )
    p_unclaim.add_argument(
        "--root", type=Path, default=argparse.SUPPRESS, help="Repository root directory."
    )

    # ./kest sim
    sim.add_subparser(sub)

    # ./kest test
    tier2.add_subparser(sub)

    # ./kest look
    look.add_subparser(sub)

    # ./kest run
    run_desktop.add_subparser(sub)

    # ./kest image
    image.add_subparser(sub)

    # ./kest bench & ./kest profile
    bench.add_bench_subparser(sub)
    bench.add_profile_subparser(sub)

    # ./kest status
    p_status = sub.add_parser("status", help="Live phase, queue, and workspace scorecard.")
    p_status.add_argument(
        "--root",
        type=Path,
        default=common.REPO_ROOT,
        help="Repository root directory.",
    )
    p_status.add_argument(
        "--verify",
        action="store_true",
        help="Run all Phase 0 verification tiers live and refresh cached gate evidence.",
    )
    p_status.add_argument("--json", action="store_true", help="Emit machine-readable JSON.")

    # ./kest land
    land.add_subparser(sub)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "check":
        return checks.cmd_check(args.root.resolve(), self_test=args.self_test)

    if args.command == "work":
        root = args.root.resolve()
        subcmd = args.work_cmd or "next"
        if subcmd == "next":
            return work.cmd_work_next(root, as_json=args.json)
        if subcmd == "claim":
            return work.cmd_work_claim(
                root,
                args.issue_id,
                branch=args.branch,
                agent=args.agent,
                as_json=args.json,
            )
        if subcmd == "unclaim":
            return work.cmd_work_unclaim(
                root,
                args.issue_id,
                agent=args.agent,
                as_json=args.json,
            )

    if args.command == "sim":
        return sim.cmd_sim(
            args.root.resolve(),
            seed=args.seed,
            iterations=args.iterations,
            filter_pat=args.filter,
            include_unit=args.unit,
            as_json=args.json,
        )

    if args.command == "test":
        return tier2.cmd_test(
            args.root.resolve(),
            filter_pat=args.filter,
            run_all=args.run_all,
            jobs=args.jobs,
            plant_panic=args.plant_panic,
            as_json=args.as_json,
            skip_prereqs=args.skip_prereqs,
        )

    if args.command == "look":
        return look.cmd_look(
            args.root.resolve(),
            scene=args.scene,
            update=args.update,
            as_json=args.as_json,
            plant_pixel_bug=args.plant_pixel_bug,
            plant_audio_bug=args.plant_audio_bug,
        )

    if args.command == "run":
        return run_desktop.cmd_run(
            args.root.resolve(),
            display=args.display,
            width=args.width,
            height=args.height,
            memory_mb=args.memory_mb,
            data_disk=args.data_disk,
            ephemeral=args.ephemeral,
            smoke_test=args.smoke_test,
            dry_run=args.dry_run,
            as_json=args.as_json,
        )

    if args.command == "image":
        return image.cmd_image(
            args.root.resolve(),
            profile=args.profile,
            out_path=args.out,
            verify_uefi=args.verify_uefi,
            verify_install=args.verify_install,
            dry_run=args.dry_run,
            as_json=args.json,
        )

    if args.command == "bench":
        return bench.cmd_bench(
            args.root.resolve(),
            suite=args.suite,
            runs=args.runs,
            as_json=args.as_json,
            out_path=args.out,
        )

    if args.command == "profile":
        return bench.cmd_profile(
            args.root.resolve(),
            target=args.target,
            runs=args.runs,
            as_json=args.as_json,
            out_path=args.out,
        )

    if args.command == "status":
        return status.cmd_status(args.root.resolve(), verify=args.verify, as_json=args.json)

    if args.command == "land":
        return land.cmd_land(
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

    parser.print_help(sys.stderr)
    return 2
