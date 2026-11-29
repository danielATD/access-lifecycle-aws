"""Reproduce docs/sample-output/ against a mocked AWS account.

The company (Larkspur Data) and every person in it are invented. Nothing here
talks to AWS: the script sets dummy credentials, starts moto, and stops if the
caller identity is anything other than moto's fake account.

Run from the repository root:

    .venv/bin/python scripts/demo.py

Two things moto cannot do are filled in by hand, and the output says so:

- moto never records when a console password was used, so the demo supplies
  invented sign-in dates through `access_lifecycle.iam.password_last_used`.
- moto does not implement service specific credentials, so the demo reports
  none through `access_lifecycle.iam.list_service_specific_credentials`.

To show keys that are months old, the demo creates them with moto's clock set
back in time (`backdated`). The tool itself only reads the dates IAM returns.
"""

from __future__ import annotations

import os

for _var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
             "AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE"):
    os.environ.pop(_var, None)
os.environ.update({
    "AWS_ACCESS_KEY_ID": "testing",
    "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_DEFAULT_REGION": "us-east-1",
    "AWS_CONFIG_FILE": "/nonexistent/access-lifecycle-demo/config",
    "AWS_SHARED_CREDENTIALS_FILE": "/nonexistent/access-lifecycle-demo/credentials",
    "AWS_EC2_METADATA_DISABLED": "true",
})

import contextlib  # noqa: E402
import io  # noqa: E402
import json  # noqa: E402
import sys  # noqa: E402
from datetime import UTC, date, datetime, timedelta  # noqa: E402
from pathlib import Path  # noqa: E402
from unittest import mock  # noqa: E402

import boto3  # noqa: E402
import yaml  # noqa: E402
from moto import mock_aws  # noqa: E402

from access_lifecycle import cli  # noqa: E402
from access_lifecycle import iam as iamx  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "sample-output"
NOW = datetime.now(UTC)
TODAY = NOW.date()
PASSWORD = "Demo-Only-Passw0rd!"  # only exists inside the mocked account


def ago(days: int) -> date:
    return TODAY - timedelta(days=days)


@contextlib.contextmanager
def backdated(days: int):
    """Make moto stamp new users and keys with a time `days` in the past."""
    when = (NOW - timedelta(days=days)).replace(tzinfo=None)
    with mock.patch("moto.iam.models.utcnow", return_value=when):
        yield


ROLES = {
    "engineer": ["staff", "engineering"],
    "security": ["staff", "security-audit"],
    "finance": ["staff", "billing-readonly"],
}


def roster_people() -> list[dict]:
    def p(username, name, role, start, ticket, end=None, offboard_ticket=None):
        entry = {"username": username, "name": name, "email": f"{username}@larkspur.example",
                 "role": role, "start_date": start.isoformat(), "ticket": ticket}
        if end:
            entry["end_date"] = end.isoformat()
        if offboard_ticket:
            entry["offboard_ticket"] = offboard_ticket
        return entry

    return [
        p("ana.rivera", "Ana Rivera", "engineer", ago(400), "IT-101"),
        p("tomas.ward", "Tomas Ward", "security", ago(380), "IT-104"),  # moved from engineering
        p("lena.okafor", "Lena Okafor", "finance", ago(300), "IT-110", end=ago(2),
          offboard_ticket="IT-188"),
        p("marco.bianchi", "Marco Bianchi", "engineer", ago(250), "IT-115"),
        p("chen.wei", "Chen Wei", "engineer", ago(200), "IT-121"),
        p("fatima.zahra", "Fatima Zahra", "finance", ago(150), "IT-130"),
        p("diego.ramos", "Diego Ramos", "engineer", ago(330), "IT-112", end=ago(45),
          offboard_ticket="IT-171"),
        p("elif.demir", "Elif Demir", "engineer", ago(280), "IT-118", end=ago(12),
          offboard_ticket="IT-183"),
        p("priya.nair", "Priya Nair", "engineer", ago(1), "IT-190"),
        p("sam.lee", "Sam Lee", "finance", TODAY, "IT-191"),
        p("jonas.berg", "Jonas Berg", "security", TODAY + timedelta(days=14), "IT-192"),
    ]


# Invented console sign-in dates, because moto never records them.
PASSWORD_LAST_USED = {
    "ana.rivera": NOW - timedelta(days=2),
    "tomas.ward": NOW - timedelta(days=20),
    "fatima.zahra": NOW - timedelta(days=5),
}


def managed_tags(username: str, role: str, start: date, ticket: str) -> list[dict]:
    tags = {iamx.TAG_MANAGED_BY: iamx.TOOL_NAME, iamx.TAG_OWNER: f"{username}@larkspur.example",
            iamx.TAG_ROLE: role, iamx.TAG_START_DATE: start.isoformat(), iamx.TAG_TICKET: ticket}
    return [{"Key": k, "Value": v} for k, v in tags.items()]


def enable_mfa(iam, username: str) -> None:
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName=username)[
        "VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName=username, SerialNumber=serial,
                          AuthenticationCode1="123456", AuthenticationCode2="654321")


def use_key(key: dict, days_ago: int) -> None:
    """One signed request with the key, so moto records a last-used date."""
    with backdated(days_ago):
        boto3.client("sts", aws_access_key_id=key["AccessKeyId"],
                     aws_secret_access_key=key["SecretAccessKey"]).get_caller_identity()


def seed(iam) -> None:
    """The account as it looks before the tool runs today."""
    require_mfa = (ROOT / "policies" / "require-mfa.json").read_text(encoding="utf-8")
    mfa_arn = iam.create_policy(PolicyName="RequireMFA", PolicyDocument=require_mfa)["Policy"]["Arn"]
    for group in ("staff", "engineering", "security-audit", "billing-readonly"):
        iam.create_group(GroupName=group)
    iam.attach_group_policy(GroupName="staff", PolicyArn=mfa_arn)

    def managed(username, role, created_days_ago, ticket, groups=None):
        with backdated(created_days_ago):
            iam.create_user(UserName=username,
                            Tags=managed_tags(username, role, ago(created_days_ago), ticket))
        for group in groups if groups is not None else ROLES[role]:
            iam.add_user_to_group(GroupName=group, UserName=username)

    # Ana: console with MFA, a 60 day old key used three days ago. Nothing to report.
    managed("ana.rivera", "engineer", 400, "IT-101")
    iam.create_login_profile(UserName="ana.rivera", Password=PASSWORD)
    enable_mfa(iam, "ana.rivera")
    with backdated(60):
        key = iam.create_access_key(UserName="ana.rivera")["AccessKey"]
    use_key(key, 3)

    # Tomas: moved to security in the roster, IAM still has him in engineering. No MFA.
    managed("tomas.ward", "engineer", 380, "IT-104")
    iam.create_login_profile(UserName="tomas.ward", Password=PASSWORD)

    # Lena: leaves today, still has a key and a console password.
    managed("lena.okafor", "finance", 300, "IT-110")
    iam.create_login_profile(UserName="lena.okafor", Password=PASSWORD)
    enable_mfa(iam, "lena.okafor")
    with backdated(100):
        iam.create_access_key(UserName="lena.okafor")

    # Marco: a 200 day old key, last used 120 days ago.
    managed("marco.bianchi", "engineer", 250, "IT-115")
    with backdated(200):
        key = iam.create_access_key(UserName="marco.bianchi")["AccessKey"]
    use_key(key, 120)

    # Chen: someone added him to security-audit by hand.
    managed("chen.wei", "engineer", 200, "IT-121", groups=["staff", "engineering", "security-audit"])

    # Fatima: console with MFA, used recently.
    managed("fatima.zahra", "finance", 150, "IT-130")
    iam.create_login_profile(UserName="fatima.zahra", Password=PASSWORD)
    enable_mfa(iam, "fatima.zahra")

    # Diego and Elif were offboarded earlier, 45 and 12 days ago.
    for username, days, ticket in (("diego.ramos", 45, "IT-171"), ("elif.demir", 12, "IT-183")):
        managed(username, "engineer", 300, "IT-112" if username == "diego.ramos" else "IT-118",
                groups=[])
        with backdated(200):
            iam.create_access_key(UserName=username)
        key_id = iam.list_access_keys(UserName=username)["AccessKeyMetadata"][0]["AccessKeyId"]
        iam.update_access_key(UserName=username, AccessKeyId=key_id, Status="Inactive")
        iam.put_user_policy(UserName=username, PolicyName=iamx.DENY_POLICY_NAME,
                            PolicyDocument=json.dumps(iamx.DENY_ALL_DOCUMENT))
        iam.tag_user(UserName=username, Tags=[
            {"Key": iamx.TAG_OFFBOARDED_ON, "Value": ago(days).isoformat()},
            {"Key": iamx.TAG_OFFBOARD_REASON, "Value": f"end date {ago(days)} reached"},
            {"Key": iamx.TAG_OFFBOARD_TICKET, "Value": ticket}])

    # Kai: managed by the tool, but removed from the roster last week.
    managed("kai.hoffmann", "engineer", 500, "IT-099")
    iam.create_login_profile(UserName="kai.hoffmann", Password=PASSWORD)
    with backdated(90):
        key = iam.create_access_key(UserName="kai.hoffmann")["AccessKey"]
    use_key(key, 10)

    # Two users created by hand years ago. The tool never changes them, the review reports them.
    admin = iam.create_policy(PolicyName="LegacyDeployAdmin", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))["Policy"]["Arn"]
    with backdated(400):
        iam.create_user(UserName="ci-deploy")
        key = iam.create_access_key(UserName="ci-deploy")["AccessKey"]
    use_key(key, 200)
    iam.attach_user_policy(UserName="ci-deploy", PolicyArn=admin)
    iam.put_user_policy(UserName="ci-deploy", PolicyName="s3-everything", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))
    with backdated(300):
        iam.create_user(UserName="old-contractor")
        iam.create_login_profile(UserName="old-contractor", Password=PASSWORD)


def run(args: list[str], filename: str) -> int:
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer), contextlib.redirect_stderr(buffer):
        code = cli.main(args)
    text = f"$ access-lifecycle {' '.join(args)}\n{buffer.getvalue()}(exit code {code})\n"
    (OUT / filename).write_text(text, encoding="utf-8")
    print(text)
    return code


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    roster_path = OUT / "roster.yaml"
    roster_path.write_text(
        "# Invented company for the demo. Dates are relative to the day the demo ran.\n"
        + yaml.safe_dump({"roles": ROLES, "people": roster_people()}, sort_keys=False),
        encoding="utf-8")
    evidence = OUT / "evidence.jsonl"
    evidence.unlink(missing_ok=True)

    with mock_aws():
        identity = boto3.client("sts").get_caller_identity()
        if identity["Account"] != "123456789012":
            print("refusing to run: not moto's fake account", file=sys.stderr)
            return 3
        iam = boto3.client("iam")
        seed(iam)

        last_used = lambda client, user: PASSWORD_LAST_USED.get(user)  # noqa: E731
        no_service_creds = lambda client, user: []  # noqa: E731
        # Run from the output folder with relative paths, so the sample output does not
        # contain paths from the machine that produced it.
        os.chdir(OUT)
        with mock.patch.object(iamx, "password_last_used", last_used), \
                mock.patch.object(iamx, "list_service_specific_credentials", no_service_creds):
            roster = roster_path.name
            log = evidence.name
            run(["plan", "--roster", roster], "plan.txt")
            run(["apply", "--roster", roster, "--yes", "--evidence-log", log], "apply.txt")
            run(["apply", "--roster", roster, "--yes", "--evidence-log", log], "apply-second-run.txt")
            run(["purge", "--older-than", "30d", "--yes", "--evidence-log", log], "purge.txt")
            run(["review", "--roster", roster, "--out-dir", ".", "--fail-on", "high"], "review.txt")

    stem = f"access-review-{TODAY.isoformat()}"
    for suffix, name in ((".md", "review.md"), ("-users.csv", "review-users.csv"),
                         ("-findings.csv", "review-findings.csv")):
        (OUT / f"{stem}{suffix}").replace(OUT / name)
    print(f"Sample output written to {OUT.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    sys.exit(main())
