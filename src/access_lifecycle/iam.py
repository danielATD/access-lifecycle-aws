"""Read helpers for IAM, and the tags and policy names this tool owns.

Every IAM read the tool does goes through this module, which keeps the list of
API calls short and easy to compare with the permission policies in `policies/`.

Two helpers wrap calls that moto (the AWS mock used by the tests) does not
implement or does not fill in. They are kept small on purpose so tests can stub
them and the rest of the code can be tested against moto:

- `list_service_specific_credentials`, `set_service_specific_credential_status` and
  `delete_service_specific_credential`: moto raises NotImplementedError for all three.
- `password_last_used`: moto always returns no PasswordLastUsed value.
"""

from __future__ import annotations

import json
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

TOOL_NAME = "access-lifecycle"
TAG_MANAGED_BY = "managed-by"
TAG_OWNER = "owner"
TAG_ROLE = "role"
TAG_START_DATE = "start-date"
TAG_TICKET = "ticket"
TAG_OFFBOARDED_ON = "offboarded-on"
TAG_OFFBOARD_REASON = "offboard-reason"
TAG_OFFBOARD_TICKET = "offboard-ticket"
DENY_POLICY_NAME = "access-lifecycle-deny-all"

# The deny-all policy from the IAM User Guide page "Remove or deactivate an IAM user",
# section "Deactivating an IAM user".
DENY_ALL_DOCUMENT: dict[str, Any] = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}],
}


def _paginate(iam: Any, operation: str, key: str, **kwargs: Any) -> list[Any]:
    items: list[Any] = []
    for page in iam.get_paginator(operation).paginate(**kwargs):
        items.extend(page.get(key, []))
    return items


def list_users(iam: Any) -> list[dict[str, Any]]:
    return sorted(_paginate(iam, "list_users", "Users"), key=lambda u: u["UserName"].lower())


def list_group_names(iam: Any) -> set[str]:
    return {g["GroupName"] for g in _paginate(iam, "list_groups", "Groups")}


def user_tags(iam: Any, username: str) -> dict[str, str]:
    tags = _paginate(iam, "list_user_tags", "Tags", UserName=username)
    return {t["Key"]: t["Value"] for t in tags}


def is_managed(tags: dict[str, str]) -> bool:
    return tags.get(TAG_MANAGED_BY) == TOOL_NAME


def groups_for_user(iam: Any, username: str) -> list[str]:
    groups = _paginate(iam, "list_groups_for_user", "Groups", UserName=username)
    return sorted(g["GroupName"] for g in groups)


def has_login_profile(iam: Any, username: str) -> bool:
    try:
        iam.get_login_profile(UserName=username)
    except iam.exceptions.NoSuchEntityException:
        return False
    return True


def access_keys(iam: Any, username: str) -> list[dict[str, Any]]:
    keys = _paginate(iam, "list_access_keys", "AccessKeyMetadata", UserName=username)
    return sorted(keys, key=lambda k: k["AccessKeyId"])


def access_key_last_used(iam: Any, access_key_id: str) -> datetime | None:
    data = iam.get_access_key_last_used(AccessKeyId=access_key_id)
    return data.get("AccessKeyLastUsed", {}).get("LastUsedDate")


def mfa_devices(iam: Any, username: str) -> list[str]:
    devices = _paginate(iam, "list_mfa_devices", "MFADevices", UserName=username)
    return sorted(d["SerialNumber"] for d in devices)


def attached_policies(iam: Any, username: str) -> list[dict[str, str]]:
    policies = _paginate(iam, "list_attached_user_policies", "AttachedPolicies", UserName=username)
    return sorted(policies, key=lambda p: p["PolicyArn"])


def inline_policy_names(iam: Any, username: str) -> list[str]:
    return sorted(_paginate(iam, "list_user_policies", "PolicyNames", UserName=username))


def _decode_document(document: Any) -> dict[str, Any]:
    # boto3 normally returns policy documents already decoded. The raw API returns
    # URL-encoded JSON, so handle a string too.
    if isinstance(document, str):
        return json.loads(urllib.parse.unquote(document))
    return document


def inline_policy_document(iam: Any, username: str, policy_name: str) -> dict[str, Any]:
    data = iam.get_user_policy(UserName=username, PolicyName=policy_name)
    return _decode_document(data["PolicyDocument"])


def managed_policy_document(iam: Any, policy_arn: str) -> dict[str, Any]:
    policy = iam.get_policy(PolicyArn=policy_arn)["Policy"]
    version = iam.get_policy_version(PolicyArn=policy_arn, VersionId=policy["DefaultVersionId"])
    return _decode_document(version["PolicyVersion"]["Document"])


def ssh_public_keys(iam: Any, username: str) -> list[dict[str, Any]]:
    return _paginate(iam, "list_ssh_public_keys", "SSHPublicKeys", UserName=username)


def signing_certificates(iam: Any, username: str) -> list[dict[str, Any]]:
    return _paginate(iam, "list_signing_certificates", "Certificates", UserName=username)


def account_summary(iam: Any) -> dict[str, int]:
    return iam.get_account_summary()["SummaryMap"]


# --- Calls that moto does not support. Keep them small, the tests stub them. ---


def list_service_specific_credentials(iam: Any, username: str) -> list[dict[str, Any]]:
    """Git credentials for CodeCommit and similar. Not implemented in moto."""
    data = iam.list_service_specific_credentials(UserName=username)
    return data.get("ServiceSpecificCredentials", [])


def set_service_specific_credential_status(
    iam: Any, username: str, credential_id: str, status: str
) -> None:
    """Not implemented in moto."""
    iam.update_service_specific_credential(
        UserName=username, ServiceSpecificCredentialId=credential_id, Status=status
    )


def delete_service_specific_credential(iam: Any, username: str, credential_id: str) -> None:
    """Not implemented in moto."""
    iam.delete_service_specific_credential(
        UserName=username, ServiceSpecificCredentialId=credential_id
    )


def password_last_used(iam: Any, username: str) -> datetime | None:
    """When the console password was last used. moto never fills this in."""
    return iam.get_user(UserName=username)["User"].get("PasswordLastUsed")


# --- A snapshot of everything that can give a user access. ---


@dataclass
class UserState:
    name: str
    arn: str
    created: datetime
    tags: dict[str, str]
    groups: list[str] = field(default_factory=list)
    login_profile: bool = False
    keys: list[dict[str, Any]] = field(default_factory=list)
    attached: list[dict[str, str]] = field(default_factory=list)
    inline: list[str] = field(default_factory=list)
    ssh_keys: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)
    service_credentials: list[dict[str, Any]] = field(default_factory=list)
    mfa: list[str] = field(default_factory=list)

    @property
    def managed(self) -> bool:
        return is_managed(self.tags)

    @property
    def offboarded_on(self) -> str | None:
        return self.tags.get(TAG_OFFBOARDED_ON)

    def remaining_access(self) -> list[str]:
        """Everything that still gives this user a way in, in plain words.

        An empty list means: no active credential, no group, no attached policy,
        and the deny-all policy is in place.
        """
        left: list[str] = []
        for key in self.keys:
            if key["Status"] == "Active":
                left.append(f"active access key {key['AccessKeyId']}")
        if self.login_profile:
            left.append("console password")
        for item in self.ssh_keys:
            if item["Status"] == "Active":
                left.append(f"active SSH public key {item['SSHPublicKeyId']}")
        for item in self.certificates:
            if item["Status"] == "Active":
                left.append(f"active signing certificate {item['CertificateId']}")
        for item in self.service_credentials:
            if item["Status"] == "Active":
                left.append(f"active service credential {item['ServiceSpecificCredentialId']}")
        for group in self.groups:
            left.append(f"member of group {group}")
        for policy in self.attached:
            left.append(f"managed policy {policy['PolicyName']} attached")
        if DENY_POLICY_NAME not in self.inline:
            left.append(f"no {DENY_POLICY_NAME} policy")
        return left

    def summary(self) -> dict[str, Any]:
        """A small description of the access state, for the evidence log. No secrets."""
        return {
            "groups": list(self.groups),
            "login_profile": self.login_profile,
            "access_keys": [{"id": k["AccessKeyId"], "status": k["Status"]} for k in self.keys],
            "attached_policies": [p["PolicyArn"] for p in self.attached],
            "inline_policies": list(self.inline),
            "ssh_public_keys": [
                {"id": k["SSHPublicKeyId"], "status": k["Status"]} for k in self.ssh_keys
            ],
            "signing_certificates": [
                {"id": c["CertificateId"], "status": c["Status"]} for c in self.certificates
            ],
            "service_credentials": [
                {"id": c["ServiceSpecificCredentialId"], "status": c["Status"]}
                for c in self.service_credentials
            ],
            "mfa_devices": list(self.mfa),
            "tags": dict(sorted(self.tags.items())),
        }


def read_user_state(iam: Any, user: dict[str, Any]) -> UserState:
    name = user["UserName"]
    return UserState(
        name=name,
        arn=user["Arn"],
        created=user["CreateDate"],
        tags=user_tags(iam, name),
        groups=groups_for_user(iam, name),
        login_profile=has_login_profile(iam, name),
        keys=access_keys(iam, name),
        attached=attached_policies(iam, name),
        inline=inline_policy_names(iam, name),
        ssh_keys=ssh_public_keys(iam, name),
        certificates=signing_certificates(iam, name),
        service_credentials=list_service_specific_credentials(iam, name),
        mfa=mfa_devices(iam, name),
    )
