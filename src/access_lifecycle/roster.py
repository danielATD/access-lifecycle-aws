"""Load and validate the staff roster.

The roster is the source of truth for who should have an IAM user and which groups
that user belongs to. Validation collects every problem it finds, so a person fixing
the file sees all of them at once instead of one per run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

# IAM user and group names: letters, digits and _+=,.@- (IAM API reference).
# User names can be up to 64 characters, group names up to 128.
_IAM_NAME = re.compile(r"^[\w+=,.@-]+$")
# Characters IAM accepts in a tag value. The roster values end up in tags.
_TAG_VALUE = re.compile(r"^[\w\s.:/=+\-@]*$")

PERSON_REQUIRED = ("username", "name", "email", "role", "start_date", "ticket")
PERSON_OPTIONAL = ("end_date", "offboard_ticket")


class RosterError(Exception):
    """The roster file is not valid. `problems` lists every issue found."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("invalid roster:\n" + "\n".join(f"  - {p}" for p in problems))


@dataclass(frozen=True)
class Person:
    username: str
    name: str
    email: str
    role: str
    start_date: date
    ticket: str
    end_date: date | None = None
    offboard_ticket: str | None = None

    def has_started(self, today: date) -> bool:
        return self.start_date <= today

    def has_ended(self, today: date) -> bool:
        """The end date is the day access stops, so access is removed on that day."""
        return self.end_date is not None and self.end_date <= today

    def is_active(self, today: date) -> bool:
        return self.has_started(today) and not self.has_ended(today)


@dataclass(frozen=True)
class Roster:
    roles: dict[str, tuple[str, ...]]
    people: tuple[Person, ...]

    def find(self, username: str) -> Person | None:
        # IAM user names are not case sensitive, so the lookup is not either.
        for person in self.people:
            if person.username.lower() == username.lower():
                return person
        return None

    def groups_for(self, role: str) -> tuple[str, ...]:
        return self.roles[role]

    def all_groups(self) -> set[str]:
        return {g for groups in self.roles.values() for g in groups}


def load_roster(path: str | Path) -> Roster:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RosterError([f"cannot read {path}: {exc.strerror}"]) from exc
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RosterError([f"{path} is not valid YAML: {exc}"]) from exc
    return parse_roster(data)


def _as_date(value: Any) -> date | None:
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value)
        except ValueError:
            return None
    return None


def parse_roster(data: Any) -> Roster:
    problems: list[str] = []
    if not isinstance(data, dict):
        raise RosterError(["the roster must be a mapping with 'roles' and 'people'"])

    unknown_top = set(data) - {"roles", "people"}
    if unknown_top:
        problems.append(f"unknown top-level keys: {', '.join(sorted(map(str, unknown_top)))}")

    roles: dict[str, tuple[str, ...]] = {}
    raw_roles = data.get("roles")
    if not isinstance(raw_roles, dict) or not raw_roles:
        problems.append("'roles' must be a non-empty mapping of role name to a list of groups")
        raw_roles = {}
    for role, groups in raw_roles.items():
        if not isinstance(groups, list) or not groups:
            problems.append(f"role '{role}' must list at least one IAM group")
            continue
        clean: list[str] = []
        for group in groups:
            if not isinstance(group, str) or not _IAM_NAME.match(group) or len(group) > 128:
                problems.append(f"role '{role}' has an invalid group name: {group!r}")
            elif group in clean:
                problems.append(f"role '{role}' lists group '{group}' twice")
            else:
                clean.append(group)
        roles[str(role)] = tuple(clean)

    people: list[Person] = []
    raw_people = data.get("people")
    if not isinstance(raw_people, list):
        problems.append("'people' must be a list")
        raw_people = []

    seen_usernames: dict[str, int] = {}
    seen_emails: dict[str, int] = {}
    for index, entry in enumerate(raw_people, start=1):
        where = f"people[{index}]"
        if not isinstance(entry, dict):
            problems.append(f"{where} must be a mapping")
            continue
        label = entry.get("username") or where
        where = f"{where} ({label})"

        missing = [k for k in PERSON_REQUIRED if entry.get(k) in (None, "")]
        if missing:
            problems.append(f"{where} is missing: {', '.join(missing)}")
        unknown = set(entry) - set(PERSON_REQUIRED) - set(PERSON_OPTIONAL)
        if unknown:
            problems.append(f"{where} has unknown keys: {', '.join(sorted(map(str, unknown)))}")
        if missing:
            continue

        username = str(entry["username"])
        email = str(entry["email"])
        ticket = str(entry["ticket"])
        role = str(entry["role"])
        offboard_ticket = entry.get("offboard_ticket")
        ok = True

        if not _IAM_NAME.match(username) or len(username) > 64:
            problems.append(f"{where} has an invalid IAM user name: {username!r}")
            ok = False
        key = username.lower()
        if key in seen_usernames:
            problems.append(
                f"{where} duplicates the username of people[{seen_usernames[key]}] "
                "(IAM user names are not case sensitive)"
            )
            ok = False
        else:
            seen_usernames[key] = index
        if email.lower() in seen_emails:
            problems.append(
                f"{where} duplicates the email of people[{seen_emails[email.lower()]}]"
            )
            ok = False
        else:
            seen_emails[email.lower()] = index

        if role not in {str(r) for r in raw_roles}:
            problems.append(f"{where} has unknown role '{role}'")
            ok = False

        for field, value in (("email", email), ("ticket", ticket), ("offboard_ticket", offboard_ticket)):
            if value is None:
                continue
            if not _TAG_VALUE.match(str(value)) or len(str(value)) > 256:
                problems.append(f"{where} {field} has characters IAM does not accept in a tag value")
                ok = False

        start = _as_date(entry["start_date"])
        if start is None:
            problems.append(f"{where} start_date is not a date (use YYYY-MM-DD)")
            ok = False
        end = None
        if entry.get("end_date") not in (None, ""):
            end = _as_date(entry["end_date"])
            if end is None:
                problems.append(f"{where} end_date is not a date (use YYYY-MM-DD)")
                ok = False
        if start is not None and end is not None and end < start:
            problems.append(f"{where} end_date {end} is before start_date {start}")
            ok = False

        if ok and start is not None:
            people.append(
                Person(
                    username=username,
                    name=str(entry["name"]),
                    email=email,
                    role=role,
                    start_date=start,
                    ticket=ticket,
                    end_date=end,
                    offboard_ticket=str(offboard_ticket) if offboard_ticket else None,
                )
            )

    if problems:
        raise RosterError(problems)
    return Roster(roles=roles, people=tuple(people))
