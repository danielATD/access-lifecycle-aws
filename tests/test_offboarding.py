import json

import pytest

from access_lifecycle import iam as iamx
from access_lifecycle.actions import apply_plan
from access_lifecycle.evidence import EvidenceLog, read_log
from access_lifecycle.planner import build_plan

from .helpers import (
    TODAY,
    CallRecorder,
    admin_policy,
    create_groups,
    create_managed_user,
    days_ago,
    person,
    readonly_policy,
    roster_of,
)

SSH_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 test@example"


def give_everything(iam, username):
    """Every kind of access a user can have that moto supports."""
    iam.create_access_key(UserName=username)
    iam.create_access_key(UserName=username)
    iam.create_login_profile(UserName=username, Password="Correct-Horse-9-Battery")
    iam.attach_user_policy(UserName=username, PolicyArn=readonly_policy(iam))
    iam.put_user_policy(UserName=username, PolicyName="legacy", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))
    iam.upload_ssh_public_key(UserName=username, SSHPublicKeyBody=SSH_KEY)


def offboard_by_roster(iam, tmp_path, username="lena.okafor"):
    create_groups(iam)
    create_managed_user(iam, username, role="finance")
    give_everything(iam, username)
    roster = roster_of(person(username, role="finance", start=days_ago(400), end=days_ago(1),
                              ticket="IT-1032", offboard_ticket="IT-1140"))
    log = EvidenceLog(tmp_path / "evidence.jsonl", actor="arn:aws:sts::123456789012:user/tester")
    plan = build_plan(iam, roster, TODAY)
    return plan, log, roster


def test_offboarding_leaves_no_working_access_path(iam, tmp_path):
    plan, log, _ = offboard_by_roster(iam, tmp_path)
    assert [(a.kind, a.username) for a in plan.actions] == [("offboard", "lena.okafor")]
    apply_plan(iam, plan, log)

    keys = iam.list_access_keys(UserName="lena.okafor")["AccessKeyMetadata"]
    assert len(keys) == 2, "keys are deactivated, not deleted"
    assert {k["Status"] for k in keys} == {"Inactive"}
    assert not iamx.has_login_profile(iam, "lena.okafor")
    assert iamx.groups_for_user(iam, "lena.okafor") == []
    assert iamx.attached_policies(iam, "lena.okafor") == []
    assert {k["Status"] for k in iamx.ssh_public_keys(iam, "lena.okafor")} == {"Inactive"}
    deny = iamx.inline_policy_document(iam, "lena.okafor", iamx.DENY_POLICY_NAME)
    assert deny["Statement"] == [{"Effect": "Deny", "Action": "*", "Resource": "*"}]
    tags = iamx.user_tags(iam, "lena.okafor")
    assert tags["offboarded-on"] == TODAY.isoformat()
    assert tags["offboard-ticket"] == "IT-1140"

    state = iamx.read_user_state(iam, iam.get_user(UserName="lena.okafor")["User"])
    assert state.remaining_access() == []


def test_offboarding_is_recorded_in_the_evidence_log(iam, tmp_path):
    plan, log, _ = offboard_by_roster(iam, tmp_path)
    apply_plan(iam, plan, log)
    records = read_log(log.path)
    actions = [r["action"] for r in records]
    assert actions == [
        "attach-deny-policy",
        "deactivate-access-key",
        "deactivate-access-key",
        "delete-login-profile",
        "deactivate-ssh-public-key",
        "remove-from-group",
        "remove-from-group",
        "detach-user-policy",
        "tag-offboarded",
    ]
    for record in records:
        assert set(record) >= {"time", "actor", "action", "target", "before", "after", "ticket"}
        assert record["actor"] == "arn:aws:sts::123456789012:user/tester"
        assert record["target"] == "lena.okafor"
        assert record["ticket"] == "IT-1140"
    assert records[0]["reason"] == f"end date {days_ago(1)} reached"


def test_deny_policy_is_attached_before_anything_else(iam, tmp_path):
    plan, log, _ = offboard_by_roster(iam, tmp_path)
    recorder = CallRecorder(iam)
    apply_plan(iam, plan, log)
    assert recorder.writes[0] == "PutUserPolicy"
    assert recorder.writes[-1] == "TagUser"


def test_offboarding_twice_changes_nothing(iam, tmp_path):
    plan, log, roster = offboard_by_roster(iam, tmp_path)
    apply_plan(iam, plan, log)
    written = log.written
    again = build_plan(iam, roster, TODAY)
    assert again.is_empty
    assert log.written == written


def test_half_finished_offboarding_is_completed(iam, tmp_path):
    plan, log, roster = offboard_by_roster(iam, tmp_path)
    apply_plan(iam, plan, log)
    # Someone turns a key back on by hand.
    key_id = iam.list_access_keys(UserName="lena.okafor")["AccessKeyMetadata"][0]["AccessKeyId"]
    iam.update_access_key(UserName="lena.okafor", AccessKeyId=key_id, Status="Active")

    plan = build_plan(iam, roster, TODAY)
    (action,) = plan.actions
    assert action.kind == "offboard"
    assert f"active access key {key_id}" in action.reason
    apply_plan(iam, plan, log)
    keys = iam.list_access_keys(UserName="lena.okafor")["AccessKeyMetadata"]
    assert {k["Status"] for k in keys} == {"Inactive"}
    assert read_log(log.path)[-1]["action"] == "deactivate-access-key"
    # The original offboarding date is kept, the grace period does not restart.
    assert iamx.user_tags(iam, "lena.okafor")["offboarded-on"] == TODAY.isoformat()


def test_managed_user_removed_from_roster_is_offboarded(iam, tmp_path):
    create_groups(iam)
    create_managed_user(iam, "old.hire")
    plan = build_plan(iam, roster_of(person("someone.else")), TODAY)
    offboards = plan.by_kind("offboard")
    assert [(a.username, a.reason, a.ticket) for a in offboards] == [
        ("old.hire", "not in the roster", None)]


def test_offboarded_person_back_in_roster_is_not_reactivated(iam, tmp_path):
    plan, log, _ = offboard_by_roster(iam, tmp_path)
    apply_plan(iam, plan, log)
    rehired = roster_of(person("lena.okafor", role="finance", start=days_ago(400)))
    plan = build_plan(iam, rehired, TODAY)
    assert plan.is_empty
    assert "reactivating a user is a manual decision" in plan.notes[0]


@pytest.mark.parametrize("in_roster", [True, False])
def test_unmanaged_users_are_never_modified(iam, tmp_path, in_roster):
    create_groups(iam)
    iam.create_user(UserName="legacy.admin")
    iam.add_user_to_group(GroupName="staff", UserName="legacy.admin")
    iam.create_access_key(UserName="legacy.admin")
    iam.attach_user_policy(UserName="legacy.admin", PolicyArn=admin_policy(iam))
    people = [person("legacy.admin", end=days_ago(1), start=days_ago(500))] if in_roster else []
    roster = roster_of(person("ana.rivera"), *people)

    recorder = CallRecorder(iam)
    plan = build_plan(iam, roster, TODAY)
    assert [a.username for a in plan.actions] == ["ana.rivera"]
    assert any(n.startswith("legacy.admin:") for n in plan.notes)
    apply_plan(iam, plan, EvidenceLog(tmp_path / "e.jsonl", actor="tester"))

    assert recorder.writes == ["CreateUser", "AddUserToGroup", "AddUserToGroup"]
    assert iam.list_access_keys(UserName="legacy.admin")["AccessKeyMetadata"][0]["Status"] == "Active"
    assert iamx.groups_for_user(iam, "legacy.admin") == ["staff"]
    assert iamx.inline_policy_names(iam, "legacy.admin") == []
    assert "managed-by" not in iamx.user_tags(iam, "legacy.admin")

