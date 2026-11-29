"""The access review: collect the facts per user, turn them into findings, render them.

Collecting only reads from IAM. Evaluating is a pure function of the collected
facts, the roster, the thresholds and the current time, which keeps every
finding easy to test on its own.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from . import iam as iamx
from .roster import Roster

SEVERITIES = ("low", "medium", "high", "critical")

CHECKS: dict[str, tuple[str, str]] = {
    # check id: (severity, what it means)
    "ROOT_NO_MFA": ("critical", "The root user has no MFA device."),
    "ROOT_ACCESS_KEYS": ("critical", "The root user has access keys."),
    "CONSOLE_WITHOUT_MFA": ("high", "The user can sign in to the console without MFA."),
    "OFFBOARDED_STILL_ACTIVE": ("high", "The user was offboarded or has left, but still has access."),
    "USER_ADMIN_POLICY": ("high", "A policy that allows every action is attached to the user."),
    "USER_WILDCARD_POLICY": ("medium", "A policy with wildcard actions is attached to the user."),
    "ACCESS_KEY_TOO_OLD": ("medium", "An active access key is older than the maximum age."),
    "CREDENTIAL_UNUSED": ("medium", "A password or active access key has not been used recently."),
    "NOT_IN_ROSTER": ("medium", "The user does not match anyone in the roster."),
    "INLINE_POLICY": ("low", "The user has an inline policy (permissions should come from groups)."),
}


def severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity)


@dataclass(frozen=True)
class Thresholds:
    key_max_age_days: int = 90
    unused_days: int = 90


@dataclass(frozen=True)
class Finding:
    check: str
    target: str
    detail: str

    @property
    def severity(self) -> str:
        return CHECKS[self.check][0]


@dataclass
class KeyFacts:
    access_key_id: str
    status: str
    created: datetime
    last_used: datetime | None


@dataclass
class UserFacts:
    state: iamx.UserState
    password_last_used: datetime | None
    keys: list[KeyFacts] = field(default_factory=list)
    # policy name -> "admin", "wildcard" or None, for attached and inline policies
    attached_breadth: dict[str, str | None] = field(default_factory=dict)
    inline_breadth: dict[str, str | None] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return self.state.name

    @property
    def console(self) -> bool:
        return self.state.login_profile

    @property
    def mfa(self) -> bool:
        return bool(self.state.mfa)


@dataclass
class ReviewData:
    account_id: str
    actor: str
    summary: dict[str, int]
    users: list[UserFacts]


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def policy_breadth(document: dict[str, Any]) -> str | None:
    """'admin' if a statement allows every action on every resource, 'wildcard' if a
    statement allows a whole service (service:*) or uses NotAction with Allow, else None."""
    result = None
    for statement in _as_list(document.get("Statement")):
        if statement.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(statement.get("Action"))]
        resources = [str(r) for r in _as_list(statement.get("Resource"))]
        if "*" in actions and "*" in resources:
            return "admin"
        if "*" in actions or any(a.endswith(":*") for a in actions) or "NotAction" in statement:
            result = "wildcard"
    return result


def collect(iam: Any, sts: Any) -> ReviewData:
    identity = sts.get_caller_identity()
    users = []
    policy_cache: dict[str, str | None] = {}
    for user in iamx.list_users(iam):
        state = iamx.read_user_state(iam, user)
        facts = UserFacts(
            state=state,
            password_last_used=(
                iamx.password_last_used(iam, state.name) if state.login_profile else None
            ),
        )
        for key in state.keys:
            facts.keys.append(
                KeyFacts(
                    access_key_id=key["AccessKeyId"],
                    status=key["Status"],
                    created=key["CreateDate"],
                    last_used=iamx.access_key_last_used(iam, key["AccessKeyId"]),
                )
            )
        for policy in state.attached:
            arn = policy["PolicyArn"]
            if arn not in policy_cache:
                policy_cache[arn] = policy_breadth(iamx.managed_policy_document(iam, arn))
            facts.attached_breadth[policy["PolicyName"]] = policy_cache[arn]
        for name in state.inline:
            facts.inline_breadth[name] = policy_breadth(
                iamx.inline_policy_document(iam, state.name, name)
            )
        users.append(facts)
    return ReviewData(
        account_id=identity["Account"],
        actor=identity["Arn"],
        summary=iamx.account_summary(iam),
        users=users,
    )


def _days(now: datetime, then: datetime) -> int:
    return (now - then).days


def evaluate(
    data: ReviewData, roster: Roster | None, thresholds: Thresholds, now: datetime
) -> list[Finding]:
    findings: list[Finding] = []
    summary = data.summary

    if "AccountMFAEnabled" not in summary:
        findings.append(Finding("ROOT_NO_MFA", "root",
                                "AccountMFAEnabled is missing from the account summary, check by hand"))
    elif summary["AccountMFAEnabled"] != 1:
        findings.append(Finding("ROOT_NO_MFA", "root", "AccountMFAEnabled is 0"))
    if "AccountAccessKeysPresent" not in summary:
        findings.append(Finding("ROOT_ACCESS_KEYS", "root",
                                "AccountAccessKeysPresent is missing from the account summary, "
                                "check by hand"))
    elif summary["AccountAccessKeysPresent"] != 0:
        findings.append(Finding("ROOT_ACCESS_KEYS", "root", "AccountAccessKeysPresent is 1"))

    for user in data.users:
        state = user.state
        person = roster.find(user.name) if roster else None
        ended = person is not None and person.has_ended(now.date())

        if state.offboarded_on or ended:
            remaining = state.remaining_access()
            if remaining:
                why = (f"offboarded on {state.offboarded_on}" if state.offboarded_on
                       else f"end date {person.end_date} in the roster")
                findings.append(Finding("OFFBOARDED_STILL_ACTIVE", user.name,
                                        f"{why}, still has: {', '.join(remaining)}"))
            # The other checks are about people who should have access. For a user who
            # should not, the only question is whether anything is left.
            continue

        if roster is not None and person is None:
            managed = "managed by this tool" if state.managed else "not managed by this tool"
            findings.append(Finding("NOT_IN_ROSTER", user.name, f"no roster entry ({managed})"))

        if user.console and not user.mfa:
            findings.append(Finding("CONSOLE_WITHOUT_MFA", user.name,
                                    "has a console password and no MFA device"))

        if user.console:
            reference = user.password_last_used or state.created
            age = _days(now, reference)
            if age > thresholds.unused_days:
                if user.password_last_used:
                    detail = f"console password last used {age} days ago"
                else:
                    detail = (f"console password never used, user created {age} days ago")
                findings.append(Finding("CREDENTIAL_UNUSED", user.name, detail))

        for key in user.keys:
            if key.status != "Active":
                continue
            age = _days(now, key.created)
            if age > thresholds.key_max_age_days:
                findings.append(Finding("ACCESS_KEY_TOO_OLD", user.name,
                                        f"access key {key.access_key_id} is {age} days old"))
            reference = key.last_used or key.created
            idle = _days(now, reference)
            if idle > thresholds.unused_days:
                detail = (f"access key {key.access_key_id} last used {idle} days ago"
                          if key.last_used else
                          f"access key {key.access_key_id} never used, created {idle} days ago")
                findings.append(Finding("CREDENTIAL_UNUSED", user.name, detail))

        for kind, breadths in (("managed", user.attached_breadth), ("inline", user.inline_breadth)):
            for policy_name, breadth in sorted(breadths.items()):
                if breadth == "admin":
                    findings.append(Finding("USER_ADMIN_POLICY", user.name,
                                            f"{kind} policy {policy_name} allows * on *"))
                elif breadth == "wildcard":
                    findings.append(Finding("USER_WILDCARD_POLICY", user.name,
                                            f"{kind} policy {policy_name} has wildcard actions"))
        for policy_name in sorted(user.inline_breadth):
            findings.append(Finding("INLINE_POLICY", user.name, f"inline policy {policy_name}"))

    findings.sort(key=lambda f: (-severity_rank(f.severity), f.check, f.target.lower(), f.detail))
    return findings


def worst_severity(findings: list[Finding]) -> str | None:
    if not findings:
        return None
    return max((f.severity for f in findings), key=severity_rank)


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    return any(severity_rank(f.severity) >= severity_rank(fail_on) for f in findings)


# --- Rendering ---


USER_COLUMNS = (
    "user", "owner", "managed", "in_roster", "offboarded_on", "console", "mfa",
    "password_last_used", "access_keys", "groups", "attached_policies", "inline_policies",
)


def _fmt_date(value: datetime | None, never: str = "never") -> str:
    return value.date().isoformat() if value else never


def _user_row(user: UserFacts, roster: Roster | None, now: datetime) -> dict[str, str]:
    state = user.state
    keys = "; ".join(
        f"{k.access_key_id} {k.status} {_days(now, k.created)}d old, last used "
        f"{_fmt_date(k.last_used)}"
        for k in user.keys
    )
    person = roster.find(user.name) if roster else None
    in_roster = "not checked" if roster is None else ("yes" if person else "no")
    return {
        "user": user.name,
        "owner": state.tags.get(iamx.TAG_OWNER, ""),
        "managed": "yes" if state.managed else "no",
        "in_roster": in_roster,
        "offboarded_on": state.offboarded_on or "",
        "console": "yes" if user.console else "no",
        "mfa": "yes" if user.mfa else "no",
        "password_last_used": _fmt_date(user.password_last_used) if user.console else "",
        "access_keys": keys,
        "groups": "; ".join(state.groups),
        "attached_policies": "; ".join(p["PolicyName"] for p in state.attached),
        "inline_policies": "; ".join(state.inline),
    }


def users_csv(data: ReviewData, roster: Roster | None, now: datetime) -> str:
    rows = [_user_row(u, roster, now) for u in data.users]
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=USER_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue()


def findings_csv(findings: list[Finding]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(["severity", "check", "target", "detail"])
    for f in findings:
        writer.writerow([f.severity, f.check, f.target, f.detail])
    return out.getvalue()


def _md_cell(text: str) -> str:
    return text.replace("|", "\\|") if text else " "


def markdown_report(
    data: ReviewData,
    findings: list[Finding],
    roster: Roster | None,
    thresholds: Thresholds,
    now: datetime,
) -> str:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in reversed(SEVERITIES)}
    roster_line = "yes" if roster is not None else "no (users not in the roster are not reported)"
    lines = [
        f"# Access review, account {data.account_id}, {now.date().isoformat()}",
        "",
        f"- Generated at: {now.isoformat(timespec='seconds')}",
        f"- Generated by: `{data.actor}`",
        f"- IAM users: {len(data.users)}",
        f"- Roster checked: {roster_line}",
        f"- Thresholds: access keys older than {thresholds.key_max_age_days} days, "
        f"credentials unused for more than {thresholds.unused_days} days",
        "- Findings: " + ", ".join(f"{counts[s]} {s}" for s in counts),
        "",
        "## Findings",
        "",
    ]
    if findings:
        lines += ["| Severity | Check | Target | Detail |", "|---|---|---|---|"]
        lines += [f"| {f.severity} | {f.check} | {_md_cell(f.target)} | {_md_cell(f.detail)} |"
                  for f in findings]
    else:
        lines.append("No findings.")
    lines += [
        "",
        "## Users",
        "",
        "| User | Owner | Managed | In roster | Offboarded | Console | MFA | Password last used "
        "| Access keys | Groups | Attached policies | Inline policies |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for user in data.users:
        row = _user_row(user, roster, now)
        lines.append("| " + " | ".join(_md_cell(v) for v in row.values()) + " |")
    lines += [
        "",
        "## Checks",
        "",
        "| Check | Severity | Meaning |",
        "|---|---|---|",
    ]
    lines += [f"| {check} | {sev} | {meaning} |" for check, (sev, meaning) in CHECKS.items()]
    lines += [
        "",
        "## Sign-off",
        "",
        "For each finding, the reviewer records a decision (fix, accept with a reason and an "
        "end date, or false positive) and the ticket that tracks it.",
        "",
        "| Finding | Decision | Ticket |",
        "|---|---|---|",
        "| | | |",
        "",
        "- Reviewed by:",
        "- Date:",
        "- Approved by:",
        "",
    ]
    return "\n".join(lines)
