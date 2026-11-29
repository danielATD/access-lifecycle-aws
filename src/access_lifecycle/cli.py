"""Command line entry point: plan, apply, purge and review."""

from __future__ import annotations

import argparse
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import boto3

from . import __version__
from .actions import apply_plan, find_purge_candidates, purge_user
from .evidence import EvidenceLog
from .planner import build_plan, format_plan
from .review import (
    SEVERITIES,
    Thresholds,
    collect,
    evaluate,
    findings_csv,
    markdown_report,
    should_fail,
    users_csv,
    worst_severity,
)
from .roster import RosterError, load_roster

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_INVALID = 2

DEFAULT_EVIDENCE = "evidence/evidence.jsonl"


def _clients() -> tuple[Any, Any]:
    return boto3.client("iam"), boto3.client("sts")


def _now() -> datetime:
    return datetime.now(UTC)


def _parse_days(text: str) -> int:
    match = re.fullmatch(r"(\d+)d?", text.strip())
    if not match:
        raise argparse.ArgumentTypeError(f"expected a number of days like 30d, got {text!r}")
    return int(match.group(1))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="access-lifecycle",
        description="Keep IAM users in line with a staff roster and produce access review evidence.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_plan = sub.add_parser("plan", help="show what apply would change (read-only)")
    p_plan.add_argument("--roster", required=True)

    p_apply = sub.add_parser("apply", help="make the changes in the plan (needs --yes)")
    p_apply.add_argument("--roster", required=True)
    p_apply.add_argument("--yes", action="store_true", help="really make the changes")
    p_apply.add_argument("--evidence-log", default=DEFAULT_EVIDENCE)

    p_purge = sub.add_parser("purge", help="delete users offboarded before the grace period")
    p_purge.add_argument("--older-than", required=True, type=_parse_days, metavar="DAYS",
                         help="grace period, for example 30d")
    p_purge.add_argument("--yes", action="store_true", help="really delete the users")
    p_purge.add_argument("--evidence-log", default=DEFAULT_EVIDENCE)

    p_review = sub.add_parser("review", help="write the access review report (read-only)")
    p_review.add_argument("--roster", help="also report users who are not in the roster")
    p_review.add_argument("--out-dir", default="reports")
    p_review.add_argument("--key-max-age-days", type=int, default=90)
    p_review.add_argument("--unused-days", type=int, default=90)
    p_review.add_argument("--fail-on", choices=[*SEVERITIES, "none"], default="high",
                          help="exit with code 1 if a finding at or above this severity exists")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "plan":
            return cmd_plan(args, apply=False)
        if args.command == "apply":
            return cmd_plan(args, apply=args.yes)
        if args.command == "purge":
            return cmd_purge(args)
        return cmd_review(args)
    except RosterError as exc:
        print(str(exc), file=sys.stderr)
        return EXIT_INVALID


def cmd_plan(args: argparse.Namespace, apply: bool) -> int:
    roster = load_roster(args.roster)
    iam, sts = _clients()
    today = _now().date()
    plan = build_plan(iam, roster, today)
    print(format_plan(plan))
    if plan.errors:
        return EXIT_INVALID
    if args.command == "apply" and not apply:
        print("\nDry run: nothing was changed. Run again with --yes to apply.")
        return EXIT_OK
    if not apply or plan.is_empty:
        return EXIT_OK
    log = EvidenceLog(args.evidence_log, actor=sts.get_caller_identity()["Arn"])
    result = apply_plan(iam, plan, log)
    print("\nApplied:")
    for line in result.lines:
        print(f"  {line}")
    print(f"{result.changes} change(s) written to {args.evidence_log}")
    return EXIT_OK


def cmd_purge(args: argparse.Namespace) -> int:
    iam, sts = _clients()
    today = _now().date()
    candidates = find_purge_candidates(iam, args.older_than, today)
    ready = [c for c in candidates if not c.blocked_by]
    blocked = [c for c in candidates if c.blocked_by]
    print(f"Users offboarded more than {args.older_than} days ago: {len(candidates)}")
    for c in ready:
        print(f"  {c.username}: offboarded on {c.offboarded_on} ({c.age_days} days ago)")
    for c in blocked:
        print(f"  {c.username}: skipped, still has {', '.join(c.blocked_by)}. "
              "Run apply to finish the offboarding first.")
    if not ready:
        print("Nothing to purge.")
        return EXIT_OK
    if not args.yes:
        print("\nDry run: nothing was deleted. Run again with --yes to delete.")
        return EXIT_OK
    log = EvidenceLog(args.evidence_log, actor=sts.get_caller_identity()["Arn"])
    before = log.written
    for c in ready:
        purge_user(iam, c.username, log)
        print(f"  deleted {c.username}")
    print(f"{log.written - before} record(s) written to {args.evidence_log}")
    return EXIT_OK


def cmd_review(args: argparse.Namespace) -> int:
    roster = load_roster(args.roster) if args.roster else None
    iam, sts = _clients()
    now = _now()
    thresholds = Thresholds(key_max_age_days=args.key_max_age_days, unused_days=args.unused_days)
    data = collect(iam, sts)
    findings = evaluate(data, roster, thresholds, now)

    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"access-review-{now.date().isoformat()}"
    (out / f"{stem}.md").write_text(markdown_report(data, findings, roster, thresholds, now),
                                    encoding="utf-8")
    (out / f"{stem}-users.csv").write_text(users_csv(data, roster, now), encoding="utf-8")
    (out / f"{stem}-findings.csv").write_text(findings_csv(findings), encoding="utf-8")

    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
    print(f"Reviewed {len(data.users)} IAM users in account {data.account_id}.")
    print("Findings: " + ", ".join(f"{n} {s}" for s, n in counts.items()))
    for f in findings:
        print(f"  [{f.severity}] {f.check} {f.target}: {f.detail}")
    print(f"Report written to {out / stem}.md, -users.csv and -findings.csv")
    if should_fail(findings, args.fail_on):
        print(f"Exit code {EXIT_FINDINGS}: worst finding is {worst_severity(findings)}, "
              f"--fail-on is {args.fail_on}.")
        return EXIT_FINDINGS
    return EXIT_OK


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
