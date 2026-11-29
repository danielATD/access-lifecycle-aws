"""Every review finding has a test that triggers it and one that does not."""

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest

from access_lifecycle import iam as iamx
from access_lifecycle.actions import offboard
from access_lifecycle.evidence import EvidenceLog
from access_lifecycle.planner import Action
from access_lifecycle.review import (
    CHECKS,
    Thresholds,
    collect,
    evaluate,
    findings_csv,
    markdown_report,
    policy_breadth,
    should_fail,
    users_csv,
)

from .helpers import (
    TODAY,
    admin_policy,
    create_groups,
    create_managed_user,
    days_ago,
    moto_clock,
    person,
    readonly_policy,
    roster_of,
)

NOW = datetime.now(UTC)
ROOT_OK = {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}


@pytest.fixture
def root_ok(monkeypatch):
    """moto always reports root MFA as off. Stub the summary to test the other checks alone."""
    monkeypatch.setattr(iamx, "account_summary", lambda iam: dict(ROOT_OK))


def run(iam, roster=None, thresholds=None):
    data = collect(iam, boto3.client("sts"))
    return evaluate(data, roster, thresholds or Thresholds(), datetime.now(UTC))


def checks(findings, target=None):
    return sorted(f.check for f in findings if target is None or f.target == target)


def put_inline(iam, user, name, actions):
    doc = {"Version": "2012-10-17",
           "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    iam.put_user_policy(UserName=user, PolicyName=name, PolicyDocument=json.dumps(doc))


def use_key(key, when):
    """Make one signed request with the key, so moto records when it was last used."""
    with moto_clock(when):
        boto3.client("sts", aws_access_key_id=key["AccessKeyId"],
                     aws_secret_access_key=key["SecretAccessKey"]).get_caller_identity()


# --- Account level ---


def test_root_without_mfa_is_reported_from_moto_summary(iam):
    # moto has no way to turn on root MFA, so the real summary always says 0.
    findings = run(iam)
    assert [(f.check, f.severity) for f in findings] == [("ROOT_NO_MFA", "critical")]


def test_root_checks_pass_with_mfa_and_no_keys(iam, root_ok):
    assert run(iam) == []


def test_root_access_keys_are_reported(iam, monkeypatch):
    monkeypatch.setattr(iamx, "account_summary",
                        lambda iam: {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1})
    assert checks(run(iam)) == ["ROOT_ACCESS_KEYS"]


def test_missing_summary_keys_are_reported_not_assumed(iam, monkeypatch):
    monkeypatch.setattr(iamx, "account_summary", lambda iam: {"Users": 3})
    findings = run(iam)
    assert checks(findings) == ["ROOT_ACCESS_KEYS", "ROOT_NO_MFA"]
    assert all("check by hand" in f.detail for f in findings)


# --- Console and MFA ---


def test_console_without_mfa(iam, root_ok):
    iam.create_user(UserName="ana")
    iam.create_login_profile(UserName="ana", Password="Correct-Horse-9-Battery")
    assert checks(run(iam)) == ["CONSOLE_WITHOUT_MFA"]


def test_console_with_mfa_is_fine(iam, root_ok):
    iam.create_user(UserName="ana")
    iam.create_login_profile(UserName="ana", Password="Correct-Horse-9-Battery")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="ana")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="ana", SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    assert run(iam) == []


def test_no_console_means_no_mfa_finding(iam, root_ok):
    iam.create_user(UserName="ci-bot")
    assert run(iam) == []


# --- Access key age ---


def test_old_active_access_key(iam, root_ok):
    with moto_clock(days_ago(120)):
        iam.create_user(UserName="ci-bot")
        key = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    use_key(key, days_ago(1))
    findings = run(iam)
    assert checks(findings) == ["ACCESS_KEY_TOO_OLD"]
    assert findings[0].detail == f"access key {key['AccessKeyId']} is 120 days old"


def test_young_key_and_inactive_old_key_are_fine(iam, root_ok):
    with moto_clock(days_ago(120)):
        iam.create_user(UserName="ci-bot")
        old = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    iam.update_access_key(UserName="ci-bot", AccessKeyId=old["AccessKeyId"], Status="Inactive")
    with moto_clock(days_ago(30)):
        iam.create_access_key(UserName="ci-bot")
    assert run(iam) == []


def test_key_age_threshold_is_configurable(iam, root_ok):
    with moto_clock(days_ago(120)):
        iam.create_user(UserName="ci-bot")
        key = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    use_key(key, days_ago(1))
    assert run(iam, thresholds=Thresholds(key_max_age_days=180)) == []
    assert checks(run(iam, thresholds=Thresholds(key_max_age_days=119))) == ["ACCESS_KEY_TOO_OLD"]


# --- Unused credentials ---


def test_key_never_used(iam, root_ok):
    with moto_clock(days_ago(95)):
        iam.create_user(UserName="ci-bot")
        key = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    findings = run(iam)
    assert checks(findings) == ["ACCESS_KEY_TOO_OLD", "CREDENTIAL_UNUSED"]
    unused = next(f for f in findings if f.check == "CREDENTIAL_UNUSED")
    assert unused.detail == f"access key {key['AccessKeyId']} never used, created 95 days ago"


def test_key_last_used_long_ago(iam, root_ok):
    with moto_clock(days_ago(80)):
        iam.create_user(UserName="ci-bot")
        key = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    use_key(key, days_ago(79))
    assert run(iam) == []  # 79 days idle, under the default 90
    findings = run(iam, thresholds=Thresholds(unused_days=60))
    assert [f.detail for f in findings] == [f"access key {key['AccessKeyId']} last used 79 days ago"]


def test_key_used_recently_is_fine(iam, root_ok):
    with moto_clock(days_ago(60)):
        iam.create_user(UserName="ci-bot")
        key = iam.create_access_key(UserName="ci-bot")["AccessKey"]
    use_key(key, days_ago(2))
    assert run(iam) == []


def _console_user_with_mfa(iam, name, created):
    with moto_clock(created):
        iam.create_user(UserName=name)
        iam.create_login_profile(UserName=name, Password="Correct-Horse-9-Battery")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName=name)["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName=name, SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")


def test_console_password_never_used(iam, root_ok):
    # moto never records password use (see test_moto_gaps.py), so this is the moto path.
    _console_user_with_mfa(iam, "ana", days_ago(200))
    findings = run(iam)
    assert [(f.check, f.detail) for f in findings] == [
        ("CREDENTIAL_UNUSED", "console password never used, user created 200 days ago")]


def test_console_password_used_recently_is_fine(iam, root_ok, monkeypatch):
    _console_user_with_mfa(iam, "ana", days_ago(200))
    monkeypatch.setattr(iamx, "password_last_used",
                        lambda iam, user: datetime.combine(days_ago(10), datetime.min.time(), UTC))
    assert run(iam) == []


def test_console_password_used_long_ago(iam, root_ok, monkeypatch):
    _console_user_with_mfa(iam, "ana", days_ago(200))
    monkeypatch.setattr(iamx, "password_last_used",
                        lambda iam, user: datetime.now(UTC) - timedelta(days=150))
    findings = run(iam)
    assert [f.detail for f in findings] == ["console password last used 150 days ago"]


# --- Policies on users ---


def test_admin_managed_policy_attached_to_user(iam, root_ok):
    iam.create_user(UserName="ops")
    iam.attach_user_policy(UserName="ops", PolicyArn=admin_policy(iam))
    findings = run(iam)
    assert [(f.check, f.detail) for f in findings] == [
        ("USER_ADMIN_POLICY", "managed policy FullAdmin allows * on *")]


def test_narrow_managed_policy_is_fine(iam, root_ok):
    iam.create_user(UserName="ops")
    iam.attach_user_policy(UserName="ops", PolicyArn=readonly_policy(iam))
    assert run(iam) == []


def test_inline_admin_policy(iam, root_ok):
    iam.create_user(UserName="ops")
    put_inline(iam, "ops", "everything", "*")
    assert checks(run(iam)) == ["INLINE_POLICY", "USER_ADMIN_POLICY"]


def test_wildcard_service_policy(iam, root_ok):
    iam.create_user(UserName="ops")
    put_inline(iam, "ops", "s3-all", ["s3:*"])
    assert checks(run(iam)) == ["INLINE_POLICY", "USER_WILDCARD_POLICY"]


def test_inline_narrow_policy_is_only_an_inline_finding(iam, root_ok):
    iam.create_user(UserName="ops")
    put_inline(iam, "ops", "read-one", ["s3:GetObject"])
    findings = run(iam)
    assert [(f.check, f.severity) for f in findings] == [("INLINE_POLICY", "low")]


def test_user_without_policies_is_fine(iam, root_ok):
    create_groups(iam)
    create_managed_user(iam, "ana")
    assert run(iam) == []


@pytest.mark.parametrize("statement, expected", [
    ({"Effect": "Allow", "Action": "*", "Resource": "*"}, "admin"),
    ({"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}, "admin"),
    ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket/*"}, "wildcard"),
    ({"Effect": "Allow", "Action": "iam:*", "Resource": "*"}, "wildcard"),
    ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}, "wildcard"),
    ({"Effect": "Allow", "Action": "s3:List*", "Resource": "*"}, None),
    ({"Effect": "Deny", "Action": "*", "Resource": "*"}, None),
])
def test_policy_breadth(statement, expected):
    assert policy_breadth({"Version": "2012-10-17", "Statement": [statement]}) == expected
    assert policy_breadth({"Version": "2012-10-17", "Statement": statement}) == expected


# --- Roster checks ---


def test_user_not_in_roster(iam, root_ok):
    iam.create_user(UserName="old-contractor")
    findings = run(iam, roster=roster_of(person("ana")))
    assert [(f.check, f.target, f.detail) for f in findings] == [
        ("NOT_IN_ROSTER", "old-contractor", "no roster entry (not managed by this tool)")]


def test_user_in_roster_or_no_roster_given_is_fine(iam, root_ok):
    create_groups(iam)
    create_managed_user(iam, "ana")
    assert run(iam, roster=roster_of(person("ana"))) == []
    iam.create_user(UserName="old-contractor")
    assert run(iam, roster=None) == []  # without a roster the check does not run


def test_offboarded_user_with_access_left(iam, root_ok, tmp_path):
    create_managed_user(iam, "lena", groups=())
    iam.create_access_key(UserName="lena")
    offboard(iam, Action("offboard", "lena", "test", None), EvidenceLog(tmp_path / "e", "t"), TODAY)
    key_id = iam.list_access_keys(UserName="lena")["AccessKeyMetadata"][0]["AccessKeyId"]
    iam.update_access_key(UserName="lena", AccessKeyId=key_id, Status="Active")
    findings = run(iam, roster=roster_of(person("ana")))
    assert [(f.check, f.detail) for f in findings] == [
        ("OFFBOARDED_STILL_ACTIVE",
         f"offboarded on {TODAY}, still has: active access key {key_id}")]


def test_fully_offboarded_user_is_fine_and_not_flagged_as_missing_from_roster(iam, root_ok, tmp_path):
    create_managed_user(iam, "lena", groups=())
    iam.create_access_key(UserName="lena")
    offboard(iam, Action("offboard", "lena", "test", None), EvidenceLog(tmp_path / "e", "t"), TODAY)
    # The deny-all inline policy is expected here and is not an INLINE_POLICY finding.
    assert run(iam, roster=roster_of(person("ana"))) == []


def test_person_ended_in_roster_but_user_still_active(iam, root_ok):
    create_groups(iam)
    iam.create_user(UserName="lena")  # created by hand, so apply will not offboard it
    iam.add_user_to_group(GroupName="staff", UserName="lena")
    roster = roster_of(person("lena", start=days_ago(300), end=days_ago(5)))
    findings = run(iam, roster=roster)
    assert checks(findings) == ["OFFBOARDED_STILL_ACTIVE"]
    assert findings[0].detail.startswith(
        f"end date {days_ago(5)} in the roster, still has: member of group staff")


# --- Failing the run, and the report files ---


@pytest.mark.parametrize("fail_on, fails", [
    ("low", True), ("medium", True), ("high", True), ("critical", False), ("none", False)])
def test_should_fail(iam, root_ok, fail_on, fails):
    iam.create_user(UserName="ana")
    iam.create_login_profile(UserName="ana", Password="Correct-Horse-9-Battery")  # one high finding
    assert should_fail(run(iam), fail_on) is fails


def test_no_findings_never_fails(iam, root_ok):
    assert not should_fail(run(iam), "low")


def test_every_check_has_a_known_severity():
    assert {sev for sev, _ in CHECKS.values()} <= {"low", "medium", "high", "critical"}


def test_reports_list_every_user_and_finding(iam, root_ok):
    create_groups(iam)
    create_managed_user(iam, "ana", owner="ana@example.com")
    iam.create_user(UserName="ops")
    put_inline(iam, "ops", "everything", "*")
    roster = roster_of(person("ana"))
    data = collect(iam, boto3.client("sts"))
    findings = evaluate(data, roster, Thresholds(), NOW)

    md = markdown_report(data, findings, roster, Thresholds(), NOW)
    assert md.startswith(f"# Access review, account 123456789012, {TODAY}")
    assert "| high | USER_ADMIN_POLICY | ops | inline policy everything allows * on * |" in md
    assert "| ana | ana@example.com | yes | yes |" in md
    assert "## Sign-off" in md

    users = users_csv(data, roster, NOW).splitlines()
    assert users[0].startswith("user,owner,managed,in_roster,offboarded_on,console,mfa")
    assert len(users) == 3
    rows = findings_csv(findings).splitlines()
    assert rows[0] == "severity,check,target,detail"
    assert len(rows) == 1 + len(findings) == 4
