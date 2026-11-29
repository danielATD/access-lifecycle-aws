from access_lifecycle import iam as iamx
from access_lifecycle.actions import PlanHasErrors, apply_plan
from access_lifecycle.evidence import EvidenceLog, read_log
from access_lifecycle.planner import build_plan, format_plan

from .helpers import (
    TODAY,
    CallRecorder,
    create_groups,
    create_managed_user,
    days_ago,
    person,
    roster_of,
)


def test_onboarding_creates_exactly_what_the_roster_says(iam, tmp_path):
    create_groups(iam)
    roster = roster_of(person("ana.rivera", role="engineer", ticket="IT-1001", start=days_ago(3)))
    plan = build_plan(iam, roster, TODAY)
    assert [(a.kind, a.username) for a in plan.actions] == [("onboard", "ana.rivera")]

    log = EvidenceLog(tmp_path / "evidence.jsonl", actor="arn:aws:sts::123456789012:user/tester")
    apply_plan(iam, plan, log)

    users = [u["UserName"] for u in iam.list_users()["Users"]]
    assert users == ["ana.rivera"]
    assert iamx.user_tags(iam, "ana.rivera") == {
        "managed-by": "access-lifecycle",
        "owner": "ana.rivera@example.com",
        "role": "engineer",
        "start-date": days_ago(3).isoformat(),
        "ticket": "IT-1001",
    }
    assert iamx.groups_for_user(iam, "ana.rivera") == ["engineering", "staff"]
    # The tool never issues credentials.
    assert iam.list_access_keys(UserName="ana.rivera")["AccessKeyMetadata"] == []
    assert not iamx.has_login_profile(iam, "ana.rivera")
    assert iamx.attached_policies(iam, "ana.rivera") == []
    assert iamx.inline_policy_names(iam, "ana.rivera") == []

    actions = [r["action"] for r in read_log(log.path)]
    assert actions == ["create-user", "add-to-group", "add-to-group"]


def test_apply_twice_changes_nothing_the_second_time(iam, tmp_path):
    create_groups(iam)
    roster = roster_of(person("ana.rivera"), person("ben.cho", role="finance"))
    log = EvidenceLog(tmp_path / "evidence.jsonl", actor="tester")
    apply_plan(iam, build_plan(iam, roster, TODAY), log)
    written = log.written

    recorder = CallRecorder(iam)
    second = build_plan(iam, roster, TODAY)
    assert second.is_empty
    apply_plan(iam, second, log)
    assert log.written == written
    assert recorder.writes == []


def test_plan_is_read_only(iam):
    create_groups(iam)
    create_managed_user(iam, "gone.user")  # will be offboarded
    create_managed_user(iam, "drift.user", role="engineer", groups=("staff",))
    roster = roster_of(person("new.user"), person("drift.user"))
    recorder = CallRecorder(iam)
    plan = build_plan(iam, roster, TODAY)
    assert {a.kind for a in plan.actions} == {"onboard", "offboard", "fix-groups"}
    assert recorder.calls, "the recorder should have seen the read calls"
    assert recorder.writes == []


def test_future_starter_is_not_created_yet(iam):
    create_groups(iam)
    roster = roster_of(person("later.user", start=days_ago(-14)))
    plan = build_plan(iam, roster, TODAY)
    assert plan.is_empty
    assert plan.notes == [f"later.user: starts on {days_ago(-14)}, not created yet"]


def test_group_drift_is_fixed_and_role_tag_updated(iam, tmp_path):
    create_groups(iam)
    # Was an engineer, the roster now says security.
    create_managed_user(iam, "tomas.ward", role="engineer")
    roster = roster_of(person("tomas.ward", role="security"))
    plan = build_plan(iam, roster, TODAY)
    (action,) = plan.actions
    assert action.kind == "fix-groups"
    assert action.groups_add == ("security-audit",)
    assert action.groups_remove == ("engineering",)

    apply_plan(iam, plan, EvidenceLog(tmp_path / "e.jsonl", actor="tester"))
    assert iamx.groups_for_user(iam, "tomas.ward") == ["security-audit", "staff"]
    assert iamx.user_tags(iam, "tomas.ward")["role"] == "security"
    assert build_plan(iam, roster, TODAY).is_empty


def test_missing_group_is_an_error_and_apply_refuses(iam, tmp_path):
    create_groups(iam, ("staff", "security-audit", "billing-readonly"))
    roster = roster_of(person("ana.rivera"))
    plan = build_plan(iam, roster, TODAY)
    assert plan.errors == [
        "group 'engineering' is used in the roster but does not exist in IAM "
        "(this tool does not create groups)"
    ]
    try:
        apply_plan(iam, plan, EvidenceLog(tmp_path / "e.jsonl", actor="tester"))
    except PlanHasErrors:
        pass
    else:
        raise AssertionError("apply should refuse a plan with errors")
    assert iam.list_users()["Users"] == []


def test_format_plan_lists_every_section(iam):
    create_groups(iam)
    create_managed_user(iam, "gone.user")
    roster = roster_of(person("ana.rivera"))
    text = format_plan(build_plan(iam, roster, TODAY))
    assert "Onboard (1)" in text
    assert "Offboard (1)" in text
    assert "gone.user: not in the roster [no ticket]" in text
    assert text.endswith("2 change(s) planned.")
