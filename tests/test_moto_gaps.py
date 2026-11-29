"""The IAM calls moto does not implement or does not fill in, and the stubs used for them.

Each gap has two kinds of test: one that shows the gap is real in the installed moto
(if moto closes the gap, that test fails and the stub can be retired), and one that
tests the small wrapper function against a stub client that answers like the
documented AWS API.
"""

from datetime import UTC, datetime

import pytest

from access_lifecycle import iam as iamx
from access_lifecycle.actions import offboard, purge_user
from access_lifecycle.evidence import EvidenceLog, read_log
from access_lifecycle.iam import list_service_specific_credentials as real_list_service_credentials
from access_lifecycle.planner import Action

from .helpers import TODAY, create_managed_user, days_ago

CRED = {
    "UserName": "dev.user",
    "Status": "Active",
    "ServiceUserName": "dev.user-at-123456789012",
    "CreateDate": datetime(2026, 1, 5, tzinfo=UTC),
    "ServiceSpecificCredentialId": "ACCAEXAMPLE1234567890",
    "ServiceName": "codecommit.amazonaws.com",
}


class StubIAM:
    """Answers the few calls under test the way the IAM API reference documents them."""

    def __init__(self):
        self.calls = []

    def list_service_specific_credentials(self, **kwargs):
        self.calls.append(("list_service_specific_credentials", kwargs))
        return {"ServiceSpecificCredentials": [CRED]}

    def update_service_specific_credential(self, **kwargs):
        self.calls.append(("update_service_specific_credential", kwargs))
        return {}

    def delete_service_specific_credential(self, **kwargs):
        self.calls.append(("delete_service_specific_credential", kwargs))
        return {}

    def get_user(self, **kwargs):
        self.calls.append(("get_user", kwargs))
        return {"User": {"UserName": kwargs["UserName"],
                         "PasswordLastUsed": datetime(2026, 8, 1, tzinfo=UTC)}}


@pytest.mark.parametrize("call, kwargs", [
    ("list_service_specific_credentials", {"UserName": "x"}),
    ("update_service_specific_credential",
     {"UserName": "x", "ServiceSpecificCredentialId": "ACCAEXAMPLE1234567890", "Status": "Inactive"}),
    ("delete_service_specific_credential",
     {"UserName": "x", "ServiceSpecificCredentialId": "ACCAEXAMPLE1234567890"}),
])
def test_gap_moto_does_not_implement_service_specific_credentials(iam, call, kwargs):
    iam.create_user(UserName="x")
    with pytest.raises(NotImplementedError):
        getattr(iam, call)(**kwargs)


def test_gap_moto_never_fills_password_last_used(iam):
    iam.create_user(UserName="x")
    iam.create_login_profile(UserName="x", Password="Correct-Horse-9-Battery")
    assert "PasswordLastUsed" not in iam.get_user(UserName="x")["User"]


def test_list_service_specific_credentials_wrapper():
    stub = StubIAM()
    # conftest stubs this function for every test, so call the original here.
    assert real_list_service_credentials(stub, "dev.user") == [CRED]
    assert stub.calls == [("list_service_specific_credentials", {"UserName": "dev.user"})]


def test_service_credential_status_and_delete_wrappers():
    stub = StubIAM()
    iamx.set_service_specific_credential_status(stub, "dev.user", "ACCAEXAMPLE1234567890", "Inactive")
    iamx.delete_service_specific_credential(stub, "dev.user", "ACCAEXAMPLE1234567890")
    assert stub.calls == [
        ("update_service_specific_credential", {"UserName": "dev.user",
         "ServiceSpecificCredentialId": "ACCAEXAMPLE1234567890", "Status": "Inactive"}),
        ("delete_service_specific_credential", {"UserName": "dev.user",
         "ServiceSpecificCredentialId": "ACCAEXAMPLE1234567890"}),
    ]


def test_password_last_used_wrapper():
    assert iamx.password_last_used(StubIAM(), "dev.user") == datetime(2026, 8, 1, tzinfo=UTC)


def test_offboarding_deactivates_service_credentials(iam, tmp_path, monkeypatch):
    create_managed_user(iam, "dev.user", groups=())
    changed = []
    monkeypatch.setattr(iamx, "list_service_specific_credentials", lambda c, u: [CRED])
    monkeypatch.setattr(iamx, "set_service_specific_credential_status",
                        lambda c, u, cid, status: changed.append((u, cid, status)))
    log = EvidenceLog(tmp_path / "e.jsonl", actor="tester")
    offboard(iam, Action("offboard", "dev.user", "not in the roster", None), log, TODAY)
    assert changed == [("dev.user", "ACCAEXAMPLE1234567890", "Inactive")]
    assert "deactivate-service-credential" in [r["action"] for r in read_log(log.path)]


def test_purge_deletes_service_credentials(iam, tmp_path, monkeypatch):
    create_managed_user(iam, "dev.user", groups=())
    log = EvidenceLog(tmp_path / "e.jsonl", actor="tester")
    offboard(iam, Action("offboard", "dev.user", "not in the roster", None), log, days_ago(40))
    deleted = []
    monkeypatch.setattr(iamx, "list_service_specific_credentials",
                        lambda c, u: [dict(CRED, Status="Inactive")])
    monkeypatch.setattr(iamx, "delete_service_specific_credential",
                        lambda c, u, cid: deleted.append((u, cid)))
    purge_user(iam, "dev.user", log)
    assert deleted == [("dev.user", "ACCAEXAMPLE1234567890")]
    assert iam.list_users()["Users"] == []
