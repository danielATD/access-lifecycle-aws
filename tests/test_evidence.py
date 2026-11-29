import json

import boto3
import pytest

from access_lifecycle.actions import apply_plan, find_purge_candidates, offboard, purge_user
from access_lifecycle.evidence import EvidenceLog, SecretInEvidenceError, check_no_secret, read_log
from access_lifecycle.planner import Action, build_plan

from .helpers import TODAY, create_groups, create_managed_user, days_ago, person, roster_of


def test_evidence_log_never_contains_a_secret(iam, sts, tmp_path):
    """Run every kind of change on users that hold real-looking credentials, then
    search the log for the secret values."""
    create_groups(iam)
    secrets = []
    for name in ("leaver.one", "leaver.two"):
        create_managed_user(iam, name)
        secrets.append(iam.create_access_key(UserName=name)["AccessKey"]["SecretAccessKey"])
        password = f"Pw-{name}-Correct-Horse-9"
        iam.create_login_profile(UserName=name, Password=password)
        secrets.append(password)
    create_managed_user(iam, "drifter", groups=("staff",))
    # leaver.one is offboarded by apply; leaver.two by hand 60 days ago, then purged.
    roster = roster_of(person("new.hire"), person("drifter"), person("leaver.two"),
                       person("leaver.one", end=days_ago(1), start=days_ago(300)))

    log = EvidenceLog(tmp_path / "evidence.jsonl", actor=sts.get_caller_identity()["Arn"])
    apply_plan(iam, build_plan(iam, roster, TODAY), log)
    offboard(iam, Action("offboard", "leaver.two", "test", None), log, days_ago(60))
    for candidate in find_purge_candidates(iam, 30, TODAY):
        purge_user(iam, candidate.username, log)

    text = log.path.read_text(encoding="utf-8")
    assert {r["action"] for r in read_log(log.path)} >= {
        "create-user", "add-to-group", "attach-deny-policy", "deactivate-access-key",
        "delete-login-profile", "purge-start", "delete-access-key", "delete-user"}
    for secret in secrets:
        assert secret not in text
    assert "SecretAccessKey" not in text
    assert "Password" not in text
    # And nothing in the log matches the shape of a secret key.
    for record in read_log(log.path):
        check_no_secret(record)


@pytest.mark.parametrize("record", [
    {"after": {"SecretAccessKey": "x"}},
    {"after": [{"password": "x"}]},
    {"note": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"},
])
def test_secret_guard_refuses_secret_looking_records(record, tmp_path):
    with pytest.raises(SecretInEvidenceError):
        check_no_secret(record)
    log = EvidenceLog(tmp_path / "e.jsonl", actor="tester")
    with pytest.raises(SecretInEvidenceError):
        log.record("test", "x", before=None, after=record, ticket=None)
    assert not log.path.exists()


def test_secret_guard_accepts_what_the_tool_logs():
    check_no_secret({
        "actor": "arn:aws:sts::123456789012:user/moto",
        "target": "arn:aws:iam::123456789012:user/ana.rivera",
        "after": {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "status": "Inactive"},
        "ticket": "IT-1001",
    })


def test_records_are_json_lines_with_the_required_fields(tmp_path):
    log = EvidenceLog(tmp_path / "sub" / "e.jsonl", actor="arn:aws:sts::123456789012:user/moto")
    log.record("create-user", "ana", None, {"user": "ana"}, "IT-1")
    log.record("add-to-group", "ana", None, {"group": "staff"}, "IT-1")
    lines = log.path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    first = json.loads(lines[0])
    assert list(first) == ["time", "actor", "action", "target", "before", "after", "ticket"]


def test_actor_comes_from_sts_caller_identity(sts):
    # Under moto the caller is moto's fake user. Against AWS this is the real caller ARN.
    assert sts.get_caller_identity()["Arn"] == "arn:aws:sts::123456789012:user/moto"
    assert boto3.client("sts").get_caller_identity()["Account"] == "123456789012"
