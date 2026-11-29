"""The changes: onboarding, group drift, offboarding and purge.

Every function checks the current state before it changes anything, so running
the same plan twice changes nothing the second time, and a run that stopped
half way can simply be run again. Every change is written to the evidence log.
No function here creates, reads or prints a credential.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import date
from typing import Any

from . import iam as iamx
from .evidence import EvidenceLog
from .planner import Action, Plan


class PlanHasErrors(RuntimeError):
    pass


@dataclass
class Result:
    lines: list[str] = field(default_factory=list)
    changes: int = 0

    def add(self, line: str) -> None:
        self.lines.append(line)


def _find_user(iam: Any, username: str) -> dict[str, Any] | None:
    try:
        return iam.get_user(UserName=username)["User"]
    except iam.exceptions.NoSuchEntityException:
        return None


def apply_plan(iam: Any, plan: Plan, log: EvidenceLog) -> Result:
    if plan.errors:
        raise PlanHasErrors("the plan has errors, nothing was applied")
    result = Result()
    for action in plan.actions:
        before = log.written
        if action.kind == "onboard":
            onboard(iam, action, log)
        elif action.kind == "fix-groups":
            fix_groups(iam, action, log)
        elif action.kind == "offboard":
            offboard(iam, action, log, plan.today)
        else:  # pragma: no cover, the planner only builds the three kinds above
            raise ValueError(f"unknown action {action.kind}")
        made = log.written - before
        result.changes += made
        result.add(f"{action.kind} {action.username}: {made} change(s)")
    return result


# --- Onboarding ---


def onboard(iam: Any, action: Action, log: EvidenceLog) -> None:
    person = action.person
    if person is None:
        raise ValueError("an onboard action needs a roster entry")
    tags = {
        iamx.TAG_MANAGED_BY: iamx.TOOL_NAME,
        iamx.TAG_OWNER: person.email,
        iamx.TAG_ROLE: person.role,
        iamx.TAG_START_DATE: person.start_date.isoformat(),
        iamx.TAG_TICKET: person.ticket,
    }
    user = _find_user(iam, person.username)
    if user is None:
        created = iam.create_user(
            UserName=person.username,
            Tags=[{"Key": k, "Value": v} for k, v in tags.items()],
        )["User"]
        log.record(
            "create-user",
            person.username,
            before=None,
            after={"arn": created["Arn"], "tags": tags},
            ticket=person.ticket,
            reason=action.reason,
        )
    elif not iamx.is_managed(iamx.user_tags(iam, person.username)):
        # Someone created the user by hand between plan and apply. Do not take it over.
        return
    for group in action.groups_add:
        if group in iamx.groups_for_user(iam, person.username):
            continue
        iam.add_user_to_group(GroupName=group, UserName=person.username)
        log.record(
            "add-to-group",
            person.username,
            before=None,
            after={"group": group},
            ticket=person.ticket,
        )


# --- Group drift ---


def fix_groups(iam: Any, action: Action, log: EvidenceLog) -> None:
    current = set(iamx.groups_for_user(iam, action.username))
    for group in action.groups_add:
        if group in current:
            continue
        iam.add_user_to_group(GroupName=group, UserName=action.username)
        log.record("add-to-group", action.username, None, {"group": group}, action.ticket,
                   reason="group drift")
    for group in action.groups_remove:
        if group not in current:
            continue
        iam.remove_user_from_group(GroupName=group, UserName=action.username)
        log.record("remove-from-group", action.username, {"group": group}, None, action.ticket,
                   reason="group drift")
    if action.role_tag:
        old = iamx.user_tags(iam, action.username).get(iamx.TAG_ROLE)
        if old != action.role_tag:
            iam.tag_user(UserName=action.username,
                         Tags=[{"Key": iamx.TAG_ROLE, "Value": action.role_tag}])
            log.record("tag-user", action.username, {iamx.TAG_ROLE: old},
                       {iamx.TAG_ROLE: action.role_tag}, action.ticket, reason="role changed")


# --- Offboarding, step one: immediate and reversible ---


def offboard(iam: Any, action: Action, log: EvidenceLog, today: date) -> None:
    """Remove every working access path, in this order.

    1. Attach the deny-all inline policy. It applies to every request the user
       makes, including temporary credentials already issued from their keys,
       which deactivating a key does not stop. It goes first so the user is cut
       off even if a later step fails.
    2. Deactivate access keys (not deleted, so they can be turned back on).
    3. Delete the console login profile.
    4. Deactivate SSH public keys, signing certificates and service credentials.
    5. Remove the user from every group and detach managed policies. The evidence
       log keeps the list, so access can be restored from it.
    6. Tag the user with the offboarding date. This goes last: the purge grace
       period starts only once every step above has worked.
    """
    name = action.username
    ticket = action.ticket
    state = iamx.read_user_state(iam, iam.get_user(UserName=name)["User"])
    if not state.managed:  # never touch a user this tool does not manage
        return

    if iamx.DENY_POLICY_NAME not in state.inline:
        iam.put_user_policy(
            UserName=name,
            PolicyName=iamx.DENY_POLICY_NAME,
            PolicyDocument=json.dumps(iamx.DENY_ALL_DOCUMENT),
        )
        log.record("attach-deny-policy", name, None,
                   {"inline_policy": iamx.DENY_POLICY_NAME, "document": iamx.DENY_ALL_DOCUMENT},
                   ticket, reason=action.reason)

    for key in state.keys:
        if key["Status"] == "Active":
            iam.update_access_key(UserName=name, AccessKeyId=key["AccessKeyId"], Status="Inactive")
            log.record("deactivate-access-key", name,
                       {"access_key_id": key["AccessKeyId"], "status": "Active"},
                       {"access_key_id": key["AccessKeyId"], "status": "Inactive"}, ticket)

    if state.login_profile:
        iam.delete_login_profile(UserName=name)
        log.record("delete-login-profile", name, {"login_profile": True},
                   {"login_profile": False}, ticket)

    for item in state.ssh_keys:
        if item["Status"] == "Active":
            iam.update_ssh_public_key(UserName=name, SSHPublicKeyId=item["SSHPublicKeyId"],
                                      Status="Inactive")
            log.record("deactivate-ssh-public-key", name,
                       {"ssh_public_key_id": item["SSHPublicKeyId"], "status": "Active"},
                       {"ssh_public_key_id": item["SSHPublicKeyId"], "status": "Inactive"}, ticket)
    for item in state.certificates:
        if item["Status"] == "Active":
            iam.update_signing_certificate(UserName=name, CertificateId=item["CertificateId"],
                                           Status="Inactive")
            log.record("deactivate-signing-certificate", name,
                       {"certificate_id": item["CertificateId"], "status": "Active"},
                       {"certificate_id": item["CertificateId"], "status": "Inactive"}, ticket)
    for item in state.service_credentials:
        if item["Status"] == "Active":
            cred_id = item["ServiceSpecificCredentialId"]
            iamx.set_service_specific_credential_status(iam, name, cred_id, "Inactive")
            log.record("deactivate-service-credential", name,
                       {"credential_id": cred_id, "status": "Active"},
                       {"credential_id": cred_id, "status": "Inactive"}, ticket)

    for group in state.groups:
        iam.remove_user_from_group(GroupName=group, UserName=name)
        log.record("remove-from-group", name, {"group": group}, None, ticket)
    for policy in state.attached:
        iam.detach_user_policy(UserName=name, PolicyArn=policy["PolicyArn"])
        log.record("detach-user-policy", name, {"policy_arn": policy["PolicyArn"]}, None, ticket)

    if state.offboarded_on is None:
        tags = {
            iamx.TAG_OFFBOARDED_ON: today.isoformat(),
            iamx.TAG_OFFBOARD_REASON: _tag_safe(action.reason),
        }
        if ticket:
            tags[iamx.TAG_OFFBOARD_TICKET] = ticket
        iam.tag_user(UserName=name, Tags=[{"Key": k, "Value": v} for k, v in tags.items()])
        log.record("tag-offboarded", name, {iamx.TAG_OFFBOARDED_ON: None}, tags, ticket,
                   reason=action.reason)


def _tag_safe(text: str) -> str:
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _.:/=+-@")
    return "".join(c if c in allowed else " " for c in text)[:256]


# --- Offboarding, step two: purge after the grace period ---


@dataclass(frozen=True)
class PurgeCandidate:
    username: str
    offboarded_on: date
    age_days: int
    blocked_by: tuple[str, ...] = ()


def find_purge_candidates(iam: Any, older_than_days: int, today: date) -> list[PurgeCandidate]:
    candidates = []
    for user in iamx.list_users(iam):
        tags = iamx.user_tags(iam, user["UserName"])
        if not iamx.is_managed(tags) or iamx.TAG_OFFBOARDED_ON not in tags:
            continue
        try:
            offboarded = date.fromisoformat(tags[iamx.TAG_OFFBOARDED_ON])
        except ValueError:
            continue
        age = (today - offboarded).days
        if age <= older_than_days:
            continue
        state = iamx.read_user_state(iam, user)
        candidates.append(
            PurgeCandidate(user["UserName"], offboarded, age, tuple(state.remaining_access()))
        )
    return candidates


def purge_user(iam: Any, username: str, log: EvidenceLog) -> None:
    """Delete an offboarded user, removing first everything IAM requires.

    The order follows the DeleteUser API reference and the IAM User Guide page
    "Remove or deactivate an IAM user": login profile, access keys, signing
    certificates, SSH public keys, service specific credentials, MFA devices,
    inline policies, attached managed policies, group memberships, then the user.
    Credentials go before policies, so the deny-all policy stays in place until
    there is nothing left to sign in with.
    """
    state = iamx.read_user_state(iam, iam.get_user(UserName=username)["User"])
    if not state.managed or not state.offboarded_on:
        return
    ticket = state.tags.get(iamx.TAG_OFFBOARD_TICKET)
    log.record("purge-start", username, state.summary(), None, ticket,
               reason=f"offboarded on {state.offboarded_on}")

    if state.login_profile:
        iam.delete_login_profile(UserName=username)
        log.record("delete-login-profile", username, {"login_profile": True}, None, ticket)
    for key in state.keys:
        iam.delete_access_key(UserName=username, AccessKeyId=key["AccessKeyId"])
        log.record("delete-access-key", username, {"access_key_id": key["AccessKeyId"]}, None,
                   ticket)
    for cert in state.certificates:
        iam.delete_signing_certificate(UserName=username, CertificateId=cert["CertificateId"])
        log.record("delete-signing-certificate", username,
                   {"certificate_id": cert["CertificateId"]}, None, ticket)
    for item in state.ssh_keys:
        iam.delete_ssh_public_key(UserName=username, SSHPublicKeyId=item["SSHPublicKeyId"])
        log.record("delete-ssh-public-key", username,
                   {"ssh_public_key_id": item["SSHPublicKeyId"]}, None, ticket)
    for item in state.service_credentials:
        iamx.delete_service_specific_credential(iam, username, item["ServiceSpecificCredentialId"])
        log.record("delete-service-credential", username,
                   {"credential_id": item["ServiceSpecificCredentialId"]}, None, ticket)
    for serial in state.mfa:
        iam.deactivate_mfa_device(UserName=username, SerialNumber=serial)
        # Virtual devices have an ARN as serial number and must also be deleted.
        # Hardware devices only need to be deactivated.
        if serial.startswith("arn:"):
            iam.delete_virtual_mfa_device(SerialNumber=serial)
        log.record("remove-mfa-device", username, {"serial_number": serial}, None, ticket)
    for policy_name in state.inline:
        iam.delete_user_policy(UserName=username, PolicyName=policy_name)
        log.record("delete-inline-policy", username, {"policy_name": policy_name}, None, ticket)
    for policy in state.attached:
        iam.detach_user_policy(UserName=username, PolicyArn=policy["PolicyArn"])
        log.record("detach-user-policy", username, {"policy_arn": policy["PolicyArn"]}, None,
                   ticket)
    for group in state.groups:
        iam.remove_user_from_group(GroupName=group, UserName=username)
        log.record("remove-from-group", username, {"group": group}, None, ticket)

    iam.delete_user(UserName=username)
    log.record("delete-user", username, {"arn": state.arn}, None, ticket)
