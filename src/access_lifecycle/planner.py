"""Compare the roster with IAM and work out what should change.

Building a plan only reads from IAM. Rules:

- A person who has started, has not ended and has no IAM user is onboarded.
- A user managed by this tool is offboarded when the person's end date is today
  or earlier, or when the person is no longer in the roster. A user that was
  offboarded before but still has some access left gets the offboarding again,
  so a half-finished run gets completed.
- A managed, active user whose groups differ from the role's groups has drift.
- A user without this tool's managed-by tag is never changed, only reported.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from typing import Any

from . import iam as iamx
from .roster import Person, Roster


@dataclass(frozen=True)
class Action:
    kind: str  # "onboard", "offboard" or "fix-groups"
    username: str
    reason: str
    ticket: str | None
    person: Person | None = None
    groups_add: tuple[str, ...] = ()
    groups_remove: tuple[str, ...] = ()
    role_tag: str | None = None


@dataclass
class Plan:
    today: date
    actions: list[Action] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def by_kind(self, kind: str) -> list[Action]:
        return [a for a in self.actions if a.kind == kind]

    @property
    def is_empty(self) -> bool:
        return not self.actions


def build_plan(iam: Any, roster: Roster, today: date) -> Plan:
    plan = Plan(today=today)

    existing_groups = iamx.list_group_names(iam)
    for group in sorted(roster.all_groups() - existing_groups):
        plan.errors.append(
            f"group '{group}' is used in the roster but does not exist in IAM "
            "(this tool does not create groups)"
        )

    users = {u["UserName"].lower(): u for u in iamx.list_users(iam)}
    states: dict[str, iamx.UserState] = {}
    tags: dict[str, dict[str, str]] = {}
    for key, user in users.items():
        tags[key] = iamx.user_tags(iam, user["UserName"])
        if iamx.is_managed(tags[key]):
            states[key] = iamx.read_user_state(iam, user)

    for person in sorted(roster.people, key=lambda p: p.username.lower()):
        key = person.username.lower()
        user = users.get(key)
        if user is None:
            if person.is_active(today):
                plan.actions.append(
                    Action(
                        kind="onboard",
                        username=person.username,
                        reason=f"in the roster as {person.role} since {person.start_date}",
                        ticket=person.ticket,
                        person=person,
                        groups_add=roster.groups_for(person.role),
                    )
                )
            elif not person.has_started(today):
                plan.notes.append(
                    f"{person.username}: starts on {person.start_date}, not created yet"
                )
            continue

        if key not in states:
            plan.notes.append(
                f"{user['UserName']}: in the roster but the IAM user is not managed by "
                "this tool, left alone"
            )
            continue

        state = states[key]
        if person.has_ended(today):
            _offboard_if_needed(
                plan,
                state,
                reason=f"end date {person.end_date} reached",
                ticket=person.offboard_ticket or person.ticket,
            )
        elif state.offboarded_on:
            plan.notes.append(
                f"{state.name}: active in the roster but offboarded on {state.offboarded_on}; "
                "reactivating a user is a manual decision, left alone"
            )
        else:
            if not person.has_started(today):
                plan.notes.append(
                    f"{state.name}: start date {person.start_date} is in the future but the "
                    "user already exists"
                )
            expected = set(roster.groups_for(person.role))
            actual = set(state.groups)
            add = tuple(sorted(expected - actual))
            remove = tuple(sorted(actual - expected))
            role_tag = person.role if state.tags.get(iamx.TAG_ROLE) != person.role else None
            if add or remove or role_tag:
                details = []
                if add:
                    details.append("missing " + ", ".join(add))
                if remove:
                    details.append("extra " + ", ".join(remove))
                if role_tag:
                    details.append(f"role tag {state.tags.get(iamx.TAG_ROLE)!r} -> {person.role!r}")
                plan.actions.append(
                    Action(
                        kind="fix-groups",
                        username=state.name,
                        reason="; ".join(details),
                        ticket=person.ticket,
                        person=person,
                        groups_add=add,
                        groups_remove=remove,
                        role_tag=role_tag,
                    )
                )

    for key, user in users.items():
        if roster.find(user["UserName"]) is not None:
            continue
        if key in states:
            _offboard_if_needed(plan, states[key], reason="not in the roster", ticket=None)
        else:
            plan.notes.append(
                f"{user['UserName']}: not in the roster and not managed by this tool, "
                "left alone (the review reports it)"
            )

    plan.actions.sort(key=lambda a: ({"onboard": 0, "fix-groups": 1, "offboard": 2}[a.kind],
                                     a.username.lower()))
    return plan


def _offboard_if_needed(plan: Plan, state: iamx.UserState, reason: str, ticket: str | None) -> None:
    remaining = state.remaining_access()
    if state.offboarded_on and not remaining:
        return
    if state.offboarded_on:
        reason = f"offboarded on {state.offboarded_on} but still has: {', '.join(remaining)}"
    plan.actions.append(Action(kind="offboard", username=state.name, reason=reason, ticket=ticket))


def format_plan(plan: Plan) -> str:
    lines = [f"Plan for {plan.today}"]
    sections = (
        ("onboard", "Onboard"),
        ("fix-groups", "Fix group drift"),
        ("offboard", "Offboard"),
    )
    for kind, title in sections:
        actions = plan.by_kind(kind)
        lines.append("")
        lines.append(f"{title} ({len(actions)})")
        for action in actions:
            ticket = action.ticket or "no ticket"
            lines.append(f"  {action.username}: {action.reason} [{ticket}]")
            if kind == "onboard":
                lines.append(f"    groups: {', '.join(action.groups_add)}")
            if kind == "fix-groups":
                if action.groups_add:
                    lines.append(f"    add to: {', '.join(action.groups_add)}")
                if action.groups_remove:
                    lines.append(f"    remove from: {', '.join(action.groups_remove)}")
    if plan.notes:
        lines.append("")
        lines.append(f"Not changed ({len(plan.notes)})")
        lines.extend(f"  {note}" for note in plan.notes)
    if plan.errors:
        lines.append("")
        lines.append(f"Errors ({len(plan.errors)}), nothing will be applied until they are fixed")
        lines.extend(f"  {error}" for error in plan.errors)
    lines.append("")
    if plan.is_empty:
        lines.append("Nothing to change.")
    else:
        lines.append(f"{len(plan.actions)} change(s) planned.")
    return "\n".join(lines)
