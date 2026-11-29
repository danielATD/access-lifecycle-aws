import json
from pathlib import Path

import boto3
import pytest

from access_lifecycle import cli
from access_lifecycle import iam as iamx
from access_lifecycle.actions import offboard
from access_lifecycle.evidence import EvidenceLog, read_log
from access_lifecycle.planner import Action

from .helpers import (
    CallRecorder,
    admin_policy,
    create_groups,
    create_managed_user,
    days_ago,
    moto_clock,
    person,
    write_roster,
)
from .test_purge import SSH_KEY, self_signed_cert

POLICIES = Path(__file__).resolve().parent.parent / "policies"


def policy_actions(name: str) -> set[str]:
    doc = json.loads((POLICIES / name).read_text(encoding="utf-8"))
    actions: set[str] = set()
    for statement in doc["Statement"]:
        value = statement["Action"]
        actions.update([value] if isinstance(value, str) else value)
    return actions


@pytest.fixture
def recorded(monkeypatch):
    """Make the CLI use clients whose IAM calls are recorded."""
    iam = boto3.client("iam")
    recorder = CallRecorder(iam)
    monkeypatch.setattr(cli, "_clients", lambda: (iam, boto3.client("sts")))
    return recorder


def seed(iam, tmp_path):
    create_groups(iam)
    create_managed_user(iam, "drifter", groups=("staff",))
    create_managed_user(iam, "leaver", role="finance")
    iam.create_access_key(UserName="leaver")
    iam.create_login_profile(UserName="leaver", Password="Correct-Horse-9-Battery")
    iam.upload_ssh_public_key(UserName="leaver", SSHPublicKeyBody=SSH_KEY)
    iam.upload_signing_certificate(UserName="leaver", CertificateBody=self_signed_cert())
    iam.attach_user_policy(UserName="leaver", PolicyArn=admin_policy(iam))
    # Offboarded 45 days ago, waiting to be purged, with an MFA device left over.
    with moto_clock(days_ago(45)):
        create_managed_user(iam, "gone", groups=())
        iam.create_access_key(UserName="gone")
        iam.upload_ssh_public_key(UserName="gone", SSHPublicKeyBody=SSH_KEY)
        iam.upload_signing_certificate(UserName="gone", CertificateBody=self_signed_cert())
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="gone")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="gone", SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    offboard(iam, Action("offboard", "gone", "test", None),
             EvidenceLog(tmp_path / "seed.jsonl", "seed"), days_ago(45))
    iam.create_user(UserName="legacy-admin")
    iam.attach_user_policy(UserName="legacy-admin", PolicyArn=admin_policy(iam, "LegacyAdmin"))
    return write_roster(
        tmp_path,
        person("new.hire"),
        person("drifter"),
        person("leaver", role="finance", start=days_ago(300), end=days_ago(1)),
        person("gone", start=days_ago(400), end=days_ago(45)),
    )


def test_plan_prints_changes_and_changes_nothing(iam, tmp_path, capsys, recorded):
    roster = seed(iam, tmp_path)
    assert cli.main(["plan", "--roster", str(roster)]) == 0
    out = capsys.readouterr().out
    assert "Onboard (1)\n  new.hire:" in out
    assert "Fix group drift (1)\n  drifter: missing engineering" in out
    assert "Offboard (1)\n  leaver: end date" in out
    assert "legacy-admin: not in the roster and not managed by this tool, left alone" in out
    assert recorded.writes == []


def test_apply_without_yes_is_a_dry_run(iam, tmp_path, capsys, recorded):
    roster = seed(iam, tmp_path)
    log = tmp_path / "evidence.jsonl"
    assert cli.main(["apply", "--roster", str(roster), "--evidence-log", str(log)]) == 0
    assert "Dry run: nothing was changed" in capsys.readouterr().out
    assert recorded.writes == []
    assert not log.exists()


def test_apply_with_yes_then_again(iam, tmp_path, capsys):
    roster = seed(iam, tmp_path)
    log = tmp_path / "evidence.jsonl"
    assert cli.main(["apply", "--roster", str(roster), "--yes", "--evidence-log", str(log)]) == 0
    first = len(read_log(log))
    assert first > 0
    capsys.readouterr()
    assert cli.main(["apply", "--roster", str(roster), "--yes", "--evidence-log", str(log)]) == 0
    assert "Nothing to change." in capsys.readouterr().out
    assert len(read_log(log)) == first
    assert {r["actor"] for r in read_log(log)} == {"arn:aws:sts::123456789012:user/moto"}


def test_purge_needs_yes_and_respects_the_grace_period(iam, tmp_path, capsys):
    seed(iam, tmp_path)
    log = tmp_path / "evidence.jsonl"
    assert cli.main(["purge", "--older-than", "30d", "--evidence-log", str(log)]) == 0
    assert "gone: offboarded on" in capsys.readouterr().out
    assert iamx.user_tags(iam, "gone")  # still there
    assert cli.main(["purge", "--older-than", "60d", "--yes", "--evidence-log", str(log)]) == 0
    assert "Nothing to purge." in capsys.readouterr().out
    assert cli.main(["purge", "--older-than", "30d", "--yes", "--evidence-log", str(log)]) == 0
    assert "deleted gone" in capsys.readouterr().out
    assert "gone" not in [u["UserName"] for u in iam.list_users()["Users"]]
    assert read_log(log)[-1]["action"] == "delete-user"


def test_bad_older_than_is_a_usage_error():
    with pytest.raises(SystemExit) as info:
        cli.main(["purge", "--older-than", "a month"])
    assert info.value.code == 2


def test_invalid_roster_exits_2(tmp_path, capsys):
    path = write_roster(tmp_path, person("ana", role="wizard"))
    assert cli.main(["plan", "--roster", str(path)]) == 2
    assert "unknown role 'wizard'" in capsys.readouterr().err


def test_missing_group_exits_2_and_apply_changes_nothing(iam, tmp_path, recorded):
    path = write_roster(tmp_path, person("ana"))
    log = tmp_path / "evidence.jsonl"
    assert cli.main(["apply", "--roster", str(path), "--yes", "--evidence-log", str(log)]) == 2
    assert recorded.writes == []


@pytest.mark.parametrize("fail_on, code", [
    ("critical", 1),  # moto always reports root MFA as off, a critical finding
    ("none", 0),
])
def test_review_exit_code_follows_fail_on(iam, tmp_path, capsys, fail_on, code):
    seed(iam, tmp_path)
    out_dir = tmp_path / "reports"
    assert cli.main(["review", "--out-dir", str(out_dir), "--fail-on", fail_on]) == code
    files = sorted(p.name for p in out_dir.iterdir())
    assert len(files) == 3
    assert files[0].endswith("-findings.csv")


def test_review_fail_on_threshold_without_root_finding(iam, tmp_path, monkeypatch):
    monkeypatch.setattr(iamx, "account_summary",
                        lambda iam: {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0})
    iam.create_user(UserName="ops")
    iam.put_user_policy(UserName="ops", PolicyName="p", PolicyDocument=json.dumps(
        {"Version": "2012-10-17",
         "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]}))
    args = ["review", "--out-dir", str(tmp_path)]
    assert cli.main([*args, "--fail-on", "low"]) == 1  # one low finding: the inline policy
    assert cli.main([*args, "--fail-on", "medium"]) == 0
    assert cli.main([*args]) == 0  # default is high


def test_review_thresholds_from_the_command_line(iam, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(iamx, "account_summary",
                        lambda iam: {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0})
    with moto_clock(days_ago(50)):
        iam.create_user(UserName="ci-bot")
        iam.create_access_key(UserName="ci-bot")
    args = ["review", "--out-dir", str(tmp_path), "--fail-on", "medium"]
    assert cli.main(args) == 0
    assert cli.main([*args, "--key-max-age-days", "30", "--unused-days", "40"]) == 1
    out = capsys.readouterr().out
    assert "ACCESS_KEY_TOO_OLD" in out and "CREDENTIAL_UNUSED" in out


def test_permission_policies_match_the_calls_the_tool_makes(iam, tmp_path, recorded, monkeypatch):
    """Run every command and compare the IAM calls with policies/tool-*.json.

    Read-only commands must stay inside the read-only policy. Every action in the
    two policies must be used by some command, so neither policy grants extra.
    The calls moto lacks are stubbed, so they are added by name here.
    """
    roster = seed(iam, tmp_path)
    log = str(tmp_path / "evidence.jsonl")
    out = str(tmp_path / "reports")

    cli.main(["plan", "--roster", str(roster)])
    cli.main(["review", "--roster", str(roster), "--out-dir", out])
    read_calls = {f"iam:{c}" for c in recorded.calls} | {"iam:ListServiceSpecificCredentials"}
    recorded.calls.clear()

    monkeypatch.setattr(iamx, "list_service_specific_credentials", lambda c, u: [])
    cli.main(["apply", "--roster", str(roster), "--yes", "--evidence-log", log])
    cli.main(["purge", "--older-than", "30d", "--yes", "--evidence-log", log])
    write_calls = {f"iam:{c}" for c in recorded.calls} | {
        "iam:UpdateServiceSpecificCredential", "iam:DeleteServiceSpecificCredential"}

    readonly = policy_actions("tool-readonly.json")
    write = policy_actions("tool-write.json")
    assert read_calls <= readonly
    assert write_calls <= readonly | write
    assert readonly <= read_calls | write_calls, "read-only policy grants unused actions"
    assert write <= write_calls, "write policy grants unused actions"
