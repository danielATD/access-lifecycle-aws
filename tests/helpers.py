"""Small helpers shared by the tests."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Iterator
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

import yaml

from access_lifecycle import iam as iamx
from access_lifecycle.roster import Roster, parse_roster

TODAY = datetime.now(UTC).date()
GROUPS = ("staff", "engineering", "security-audit", "billing-readonly")
ROLES = {
    "engineer": ["staff", "engineering"],
    "security": ["staff", "security-audit"],
    "finance": ["staff", "billing-readonly"],
}


def days_ago(n: int) -> date:
    return TODAY - timedelta(days=n)


@contextlib.contextmanager
def moto_clock(when: datetime | date) -> Iterator[None]:
    """Make moto stamp new IAM objects (users, keys, key use) with an earlier time.

    moto takes its timestamps from `moto.iam.models.utcnow`, a naive UTC datetime.
    This is a test seam only: it lets a test create a key that is 120 days old
    without waiting 120 days. The code under test never sees this patch.
    """
    if isinstance(when, date) and not isinstance(when, datetime):
        # Same time of day as now, so "N days ago" really is N whole days before
        # the review runs, whatever the hour.
        when = datetime.combine(when, datetime.now(UTC).timetz())
    naive = when.astimezone(UTC).replace(tzinfo=None)
    with mock.patch("moto.iam.models.utcnow", return_value=naive):
        yield


def person(username: str, role: str = "engineer", start: date | None = None,
           end: date | None = None, ticket: str | None = None, **extra: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "username": username,
        "name": username.replace(".", " ").title(),
        "email": f"{username}@example.com",
        "role": role,
        "start_date": (start or days_ago(30)).isoformat(),
        "ticket": ticket or "IT-1000",
    }
    if end is not None:
        entry["end_date"] = end.isoformat()
    entry.update(extra)
    return entry


def roster_of(*people: dict[str, Any]) -> Roster:
    return parse_roster({"roles": ROLES, "people": list(people)})


def write_roster(tmp_path: Path, *people: dict[str, Any]) -> Path:
    path = tmp_path / "roster.yaml"
    path.write_text(yaml.safe_dump({"roles": ROLES, "people": list(people)}), encoding="utf-8")
    return path


def create_groups(iam: Any, names: tuple[str, ...] = GROUPS) -> None:
    for name in names:
        iam.create_group(GroupName=name)


def create_managed_user(iam: Any, username: str, role: str = "engineer",
                        groups: tuple[str, ...] | None = None, **tags: str) -> None:
    all_tags = {iamx.TAG_MANAGED_BY: iamx.TOOL_NAME, iamx.TAG_ROLE: role,
                iamx.TAG_OWNER: f"{username}@example.com"}
    all_tags.update(tags)
    iam.create_user(UserName=username,
                    Tags=[{"Key": k, "Value": v} for k, v in all_tags.items()])
    for group in groups if groups is not None else tuple(ROLES[role]):
        iam.add_user_to_group(GroupName=group, UserName=username)


def admin_policy(iam: Any, name: str = "FullAdmin") -> str:
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
    return iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))["Policy"]["Arn"]


def readonly_policy(iam: Any, name: str = "ReadBilling") -> str:
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": ["ce:GetCostAndUsage"], "Resource": "*"}]}
    return iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(doc))["Policy"]["Arn"]


class CallRecorder:
    """Record every IAM operation a boto3 client sends, in order."""

    def __init__(self, client: Any):
        self.calls: list[str] = []
        client.meta.events.register("before-call.iam.*", self._record)

    def _record(self, model: Any, **_: Any) -> None:
        self.calls.append(model.name)

    @property
    def writes(self) -> list[str]:
        read_prefixes = ("Get", "List")
        return [c for c in self.calls if not c.startswith(read_prefixes)]
