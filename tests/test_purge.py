import json
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from access_lifecycle import iam as iamx
from access_lifecycle.actions import find_purge_candidates, offboard, purge_user
from access_lifecycle.evidence import EvidenceLog, read_log
from access_lifecycle.planner import Action

from .helpers import TODAY, CallRecorder, create_groups, create_managed_user, days_ago, readonly_policy

SSH_KEY = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 test@example"


def self_signed_cert() -> str:
    """A throwaway X.509 certificate, because moto checks the format of signing certificates."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def offboarded_user(iam, tmp_path, username: str, days: int) -> EvidenceLog:
    create_managed_user(iam, username, groups=())
    iam.create_access_key(UserName=username)
    log = EvidenceLog(tmp_path / "evidence.jsonl", actor="tester")
    offboard(iam, Action("offboard", username, "not in the roster", None), log, days_ago(days))
    return log


def test_purge_respects_the_grace_period(iam, tmp_path):
    offboarded_user(iam, tmp_path, "left.long.ago", days=31)
    offboarded_user(iam, tmp_path, "left.exactly.30", days=30)
    offboarded_user(iam, tmp_path, "left.recently", days=10)
    candidates = find_purge_candidates(iam, older_than_days=30, today=TODAY)
    assert [(c.username, c.age_days) for c in candidates] == [("left.long.ago", 31)]
    assert candidates[0].blocked_by == ()


def test_purge_skips_users_with_access_left(iam, tmp_path):
    offboarded_user(iam, tmp_path, "left.long.ago", days=60)
    key_id = iam.list_access_keys(UserName="left.long.ago")["AccessKeyMetadata"][0]["AccessKeyId"]
    iam.update_access_key(UserName="left.long.ago", AccessKeyId=key_id, Status="Active")
    (candidate,) = find_purge_candidates(iam, older_than_days=30, today=TODAY)
    assert candidate.blocked_by == (f"active access key {key_id}",)


def test_purge_ignores_unmanaged_and_active_users(iam, tmp_path):
    iam.create_user(UserName="someone", Tags=[{"Key": "offboarded-on", "Value": "2020-01-01"}])
    create_groups(iam)
    create_managed_user(iam, "still.here")
    assert find_purge_candidates(iam, older_than_days=30, today=TODAY) == []


def test_purge_deletes_cleanly_in_the_order_iam_requires(iam, tmp_path):
    create_groups(iam)
    log = offboarded_user(iam, tmp_path, "lena.okafor", days=45)
    # Give the user every dependent object, so purge has to remove each kind.
    iam.create_login_profile(UserName="lena.okafor", Password="Correct-Horse-9-Battery")
    iam.upload_signing_certificate(UserName="lena.okafor", CertificateBody=self_signed_cert())
    iam.upload_ssh_public_key(UserName="lena.okafor", SSHPublicKeyBody=SSH_KEY)
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="lena.okafor")[
        "VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="lena.okafor", SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    iam.put_user_policy(UserName="lena.okafor", PolicyName="legacy", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:List*",
                                                  "Resource": "*"}]}))
    iam.attach_user_policy(UserName="lena.okafor", PolicyArn=readonly_policy(iam))
    iam.add_user_to_group(GroupName="staff", UserName="lena.okafor")

    recorder = CallRecorder(iam)
    purge_user(iam, "lena.okafor", log)

    expected_order = [
        "DeleteLoginProfile",
        "DeleteAccessKey",
        "DeleteSigningCertificate",
        "DeleteSSHPublicKey",
        "DeactivateMFADevice",
        "DeleteVirtualMFADevice",
        "DeleteUserPolicy",  # the deny-all policy and the legacy one
        "DeleteUserPolicy",
        "DetachUserPolicy",
        "RemoveUserFromGroup",
        "DeleteUser",
    ]
    assert recorder.writes == expected_order
    assert iam.list_users()["Users"] == []
    assert iam.list_virtual_mfa_devices()["VirtualMFADevices"] == []
    actions = [r["action"] for r in read_log(log.path)]
    assert actions[actions.index("purge-start"):] == [
        "purge-start", "delete-login-profile", "delete-access-key", "delete-signing-certificate",
        "delete-ssh-public-key", "remove-mfa-device", "delete-inline-policy",
        "delete-inline-policy", "detach-user-policy", "remove-from-group", "delete-user",
    ]
    start = next(r for r in read_log(log.path) if r["action"] == "purge-start")
    assert start["before"]["mfa_devices"] == [serial]


def test_moto_does_not_enforce_delete_conflicts_for_credentials(iam):
    """Why the purge test checks the call order instead of relying on moto.

    Real IAM refuses DeleteUser while the user still has access keys, an SSH key,
    a group and so on (DeleteConflict). moto only checks attached and inline
    policies. If moto starts enforcing this, this test fails and can be removed.
    """
    create_groups(iam)
    iam.create_user(UserName="x")
    iam.create_access_key(UserName="x")
    iam.add_user_to_group(GroupName="staff", UserName="x")
    iam.delete_user(UserName="x")
    assert iam.list_users()["Users"] == []


def test_moto_does_enforce_policy_delete_conflicts(iam):
    iam.create_user(UserName="x")
    iam.put_user_policy(UserName="x", PolicyName="p", PolicyDocument=json.dumps(iamx.DENY_ALL_DOCUMENT))
    with pytest.raises(iam.exceptions.DeleteConflictException):
        iam.delete_user(UserName="x")


def test_purge_records_carry_the_offboarding_ticket(iam, tmp_path):
    create_managed_user(iam, "lena.okafor", groups=())
    log = EvidenceLog(tmp_path / "evidence.jsonl", actor="tester")
    offboard(iam, Action("offboard", "lena.okafor", "end date reached", "IT-1140"), log, days_ago(40))
    purge_user(iam, "lena.okafor", log)
    purge_records = read_log(log.path)[-3:]
    assert [r["action"] for r in purge_records] == ["purge-start", "delete-inline-policy", "delete-user"]
    assert {r["ticket"] for r in purge_records} == {"IT-1140"}
