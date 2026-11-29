# access-lifecycle-aws

[![ci](https://github.com/danielATD/access-lifecycle-aws/actions/workflows/ci.yml/badge.svg)](https://github.com/danielATD/access-lifecycle-aws/actions/workflows/ci.yml)

A small Python command line tool that keeps AWS IAM users in line with a staff roster
(onboarding, role changes, offboarding) and writes the evidence an access review needs.

I built it as a portfolio project for IT and security support work: provisioning and
removing accounts, checking who has access, and producing evidence for SOC 2 or ISO 27001
audits. It is meant for a small company that still uses IAM users in a single AWS account.

**Status: tested against moto 5.2.6 (a mock of AWS) with boto3 1.44.13. It has not been run
against a real AWS account yet.** Everything below, including the sample output, comes from
the mock. I do not have a production AWS account, so I have not been able to check the
behaviour that moto does not model (see [Limits](#limits)).

## What it does

There are four commands. `plan` and `review` only read. `apply` and `purge` change IAM,
and only when you pass `--yes`.

The tool only ever changes users that carry its tag `managed-by=access-lifecycle`. Users
without the tag are reported and never modified.

### `plan --roster roster.yaml`

Compares the roster with IAM and prints what `apply` would change:

- people to onboard (start date reached, no IAM user yet),
- group drift (a managed user whose groups do not match their role),
- people to offboard (end date reached, or a managed user who is no longer in the roster,
  or an offboarded user who still has some access left),
- what it leaves alone, and why.

Roles map to IAM groups in the roster file (see [`roster.example.yaml`](roster.example.yaml)).
The tool does not create groups. If a group in the roster does not exist, `plan` reports an
error and `apply` refuses to run.

Real output from the demo (see [`docs/sample-output/plan.txt`](docs/sample-output/plan.txt)):

```
Plan for 2026-11-29

Onboard (2)
  priya.nair: in the roster as engineer since 2026-11-28 [IT-190]
    groups: staff, engineering
  sam.lee: in the roster as finance since 2026-11-29 [IT-191]
    groups: staff, billing-readonly

Fix group drift (2)
  chen.wei: extra security-audit [IT-121]
    remove from: security-audit
  tomas.ward: missing security-audit; extra engineering; role tag 'engineer' -> 'security' [IT-104]
    add to: security-audit
    remove from: engineering

Offboard (2)
  kai.hoffmann: not in the roster [no ticket]
  lena.okafor: end date 2026-11-27 reached [IT-188]

Not changed (3)
  jonas.berg: starts on 2026-12-13, not created yet
  ci-deploy: not in the roster and not managed by this tool, left alone (the review reports it)
  old-contractor: not in the roster and not managed by this tool, left alone (the review reports it)

6 action(s) planned.
```

### `apply --roster roster.yaml --yes`

Runs the plan. Without `--yes` it prints the plan and says nothing was changed.

- **Onboarding** creates the user, tags it (`owner`, `role`, `start-date`, `ticket`,
  `managed-by`) and adds it to the role's groups. It never creates access keys or a
  console password, and never prints or stores a secret. Credentials are issued separately.
  In a real company that would be SSO through IAM Identity Center, not IAM users.
- **Drift** adds and removes group memberships and updates the `role` tag.
- **Offboarding** is described in [the next section](#the-offboarding-sequence).

Every change is one line in the evidence log. Running `apply` a second time changes nothing:

```
Applied:
  onboard priya.nair: 3 change(s)
  onboard sam.lee: 3 change(s)
  fix-groups chen.wei: 1 change(s)
  fix-groups tomas.ward: 3 change(s)
  offboard kai.hoffmann: 6 change(s)
  offboard lena.okafor: 6 change(s)
22 change(s) written to evidence.jsonl
```

```
$ access-lifecycle apply --roster roster.yaml --yes --evidence-log evidence.jsonl
...
Nothing to change.
```

### `purge --older-than 30d --yes`

Deletes managed users whose `offboarded-on` tag is more than the given number of days old.
A user that still has some access left (for example a key someone turned back on) is
skipped with a message, because that needs a person to look at it first.

```
Users offboarded more than 30 days ago: 1
  diego.ramos: offboarded on 2026-10-15 (45 days ago)
  deleted diego.ramos
4 record(s) written to evidence.jsonl
```

### `review [--roster roster.yaml]`

Writes the access review as one Markdown file and two CSV files (users and findings). For
each user it lists console access, MFA, password last used, access keys with age and last
use, groups, attached policies and inline policies.

| Check | Severity | Triggers when |
|---|---|---|
| ROOT_NO_MFA | critical | `AccountMFAEnabled` in the account summary is not 1 |
| ROOT_ACCESS_KEYS | critical | `AccountAccessKeysPresent` in the account summary is not 0 |
| CONSOLE_WITHOUT_MFA | high | the user has a login profile and no MFA device |
| OFFBOARDED_STILL_ACTIVE | high | the user is offboarded, or their roster end date has passed, and still has an active key, password, SSH key, certificate, group, attached policy, or lacks the deny-all policy |
| USER_ADMIN_POLICY | high | a policy attached to the user (managed or inline) allows `*` on `*` |
| USER_WILDCARD_POLICY | medium | a policy on the user allows `service:*`, `*` on some resources, or uses `NotAction` with Allow |
| ACCESS_KEY_TOO_OLD | medium | an active key is older than `--key-max-age-days` (default 90) |
| CREDENTIAL_UNUSED | medium | a password or active key has not been used for more than `--unused-days` (default 90). Never used counts from the creation date |
| NOT_IN_ROSTER | medium | the user matches nobody in the roster (only with `--roster`; offboarded users waiting for purge are not reported) |
| INLINE_POLICY | low | the user has an inline policy (the deny-all policy on offboarded users is expected and not reported) |

If a key is missing from the account summary, the root check reports it as a finding that
says "check by hand" instead of assuming a value.

The exit code is 1 when a finding at or above `--fail-on` exists (default `high`; use
`none` to always exit 0), so it can run on a schedule. Exit code 2 means invalid input.

The demo account gives 13 findings (1 critical, 3 high, 8 medium, 1 low). The critical one
is ROOT_NO_MFA, because moto always reports root MFA as off. Full report:
[`docs/sample-output/review.md`](docs/sample-output/review.md).

```
Reviewed 12 IAM users in account 123456789012.
Findings: 1 critical, 3 high, 8 medium, 1 low
  [critical] ROOT_NO_MFA root: AccountMFAEnabled is 0
  [high] CONSOLE_WITHOUT_MFA old-contractor: has a console password and no MFA device
  [high] CONSOLE_WITHOUT_MFA tomas.ward: has a console password and no MFA device
  [high] USER_ADMIN_POLICY ci-deploy: managed policy LegacyDeployAdmin allows * on *
  (9 medium and low findings cut here, see docs/sample-output/review.txt)
Exit code 1: worst finding is critical, --fail-on is high.
```

### The evidence log

JSON lines, one record per change, appended to `evidence/evidence.jsonl` by default
(`--evidence-log` to change it). Example from the demo:

```json
{"time": "2026-11-29T22:30:33+00:00", "actor": "arn:aws:sts::123456789012:user/moto", "action": "delete-login-profile", "target": "lena.okafor", "before": {"login_profile": true}, "after": {"login_profile": false}, "ticket": "IT-188"}
```

`actor` comes from `sts:GetCallerIdentity` (under moto it is moto's fake user). Before a
record is written it is checked for fields named like secrets and for values shaped like an
AWS secret access key; such a record is refused with an error. The tool never handles
secrets, so this check is a second line, not the first.

## The offboarding sequence

Step one, run by `apply` on the day access stops. Every step is reversible except the
deletion of the console password, which can be replaced by issuing a new one.

1. **Attach the deny-all inline policy** (`access-lifecycle-deny-all`, the policy from the
   IAM User Guide page [Remove or deactivate an IAM user](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_remove.html#id_users_deactivating)).
   This goes first. Deactivating an access key does not end temporary credentials that were
   already issued from it (for example with `GetSessionToken`), but policies are evaluated
   on every request, so an explicit deny does stop them
   ([Disabling permissions for temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_disable-perms.html)).
   It also means the user is cut off even if a later step fails. AWS notes that policy
   changes can take a few minutes to apply.
2. **Deactivate every access key.** Not deleted, so they can be turned back on.
3. **Delete the console login profile.**
4. **Deactivate SSH public keys, signing certificates and service specific credentials.**
5. **Remove the user from every group and detach managed policies.** The evidence log keeps
   the list, so the access can be restored from it.
6. **Tag the user** with `offboarded-on`, `offboard-reason` and `offboard-ticket`. This is
   last on purpose: the purge grace period starts only once every step above has worked.

If a step fails, the next `plan` still sees the user as not fully offboarded (it checks the
actual state, not only the tag) and `apply` finishes the job.

Step two, `purge`, after the grace period. `DeleteUser` fails with `DeleteConflict` while
the user still has dependent objects. The order follows the
[DeleteUser API reference](https://docs.aws.amazon.com/IAM/latest/APIReference/API_DeleteUser.html)
and the User Guide page linked above: login profile, access keys, signing certificates, SSH
public keys, service specific credentials, MFA devices (deactivate, then delete if virtual),
inline policies, attached managed policies, group memberships, then the user. Credentials
go before policies, so the deny-all policy stays until there is nothing left to sign in with.

## Running it

Requires Python 3.12.

```
python3.12 -m venv .venv
.venv/bin/pip install -e ".[dev]"

.venv/bin/access-lifecycle plan --roster roster.example.yaml
.venv/bin/access-lifecycle apply --roster roster.example.yaml          # dry run
.venv/bin/access-lifecycle apply --roster roster.example.yaml --yes
.venv/bin/access-lifecycle purge --older-than 30d                      # dry run
.venv/bin/access-lifecycle review --roster roster.example.yaml --out-dir reports --fail-on high
```

It uses the normal boto3 credential chain, so it runs as whatever identity your environment
provides. Use a dedicated role with the permissions below, not personal admin credentials.

To reproduce `docs/sample-output/` without AWS:

```
.venv/bin/python scripts/demo.py
```

The demo seeds a mocked account with an invented company (Larkspur Data, 11 people in the
roster plus 3 users outside it) and runs every command. Dates are relative to the day you
run it.

## Tests

```
.venv/bin/ruff check .
.venv/bin/pytest -q
```

105 tests (89 test functions, some parametrized). They run against moto with dummy
credentials. The test setup removes AWS profile variables, points the config and
credential files at paths that do not exist, and stops the run if boto3 resolves any key
other than the dummy one, or if the mocked caller is not moto's fake account. CI runs the
same two commands on every push and pull request.

What the tests cover:

- roster validation: duplicate people (user name, case-insensitive, and email), unknown
  role, end date before start date, missing and unknown fields, bad dates and names;
- onboarding creates exactly what the roster says, no keys or passwords, and is idempotent;
- `plan` and `apply` without `--yes` make no write calls (checked by recording every IAM call);
- offboarding leaves no working access path, writes the expected evidence, attaches the
  deny policy first and tags last, and completes a half-finished offboarding;
- unmanaged users are never modified, whether or not they are in the roster;
- purge respects the grace period (31 days is purged, 30 is not), skips users with access
  left, and removes every dependent object in the documented order before `DeleteUser`;
- every review finding has a test that triggers it and one that does not, including root
  MFA and root keys, and the thresholds and `--fail-on` exit codes;
- the evidence log does not contain the secret keys or passwords created in the test;
- the permission policies in `policies/` contain exactly the IAM actions the commands call,
  no more and no fewer.

## Minimal IAM permissions

Replace `ACCOUNT_ID`, and in the write policy list your roster's groups.

`sts:GetCallerIdentity` is used for the actor but needs no permission
([API reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)).

Read-only, enough for `plan` and `review`
([`policies/tool-readonly.json`](policies/tool-readonly.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AccountWideLists",
      "Effect": "Allow",
      "Action": ["iam:GetAccountSummary", "iam:ListGroups", "iam:ListUsers"],
      "Resource": "*"
    },
    {
      "Sid": "ReadUsers",
      "Effect": "Allow",
      "Action": [
        "iam:GetAccessKeyLastUsed", "iam:GetLoginProfile", "iam:GetUser", "iam:GetUserPolicy",
        "iam:ListAccessKeys", "iam:ListAttachedUserPolicies", "iam:ListGroupsForUser",
        "iam:ListMFADevices", "iam:ListSSHPublicKeys", "iam:ListServiceSpecificCredentials",
        "iam:ListSigningCertificates", "iam:ListUserPolicies", "iam:ListUserTags"
      ],
      "Resource": "arn:aws:iam::ACCOUNT_ID:user/*"
    },
    {
      "Sid": "ReadPoliciesAttachedToUsers",
      "Effect": "Allow",
      "Action": ["iam:GetPolicy", "iam:GetPolicyVersion"],
      "Resource": ["arn:aws:iam::ACCOUNT_ID:policy/*", "arn:aws:iam::aws:policy/*"]
    }
  ]
}
```

Write, added on top of the read-only policy for `apply` and `purge`
([`policies/tool-write.json`](policies/tool-write.json)):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ChangeUsers",
      "Effect": "Allow",
      "Action": [
        "iam:CreateUser", "iam:DeactivateMFADevice", "iam:DeleteAccessKey",
        "iam:DeleteLoginProfile", "iam:DeleteSSHPublicKey", "iam:DeleteServiceSpecificCredential",
        "iam:DeleteSigningCertificate", "iam:DeleteUser", "iam:DeleteUserPolicy",
        "iam:DetachUserPolicy", "iam:PutUserPolicy", "iam:TagUser", "iam:UpdateAccessKey",
        "iam:UpdateSSHPublicKey", "iam:UpdateServiceSpecificCredential",
        "iam:UpdateSigningCertificate"
      ],
      "Resource": "arn:aws:iam::ACCOUNT_ID:user/*"
    },
    {
      "Sid": "AddOnlyToRosterGroups",
      "Effect": "Allow",
      "Action": "iam:AddUserToGroup",
      "Resource": [
        "arn:aws:iam::ACCOUNT_ID:group/staff",
        "arn:aws:iam::ACCOUNT_ID:group/engineering",
        "arn:aws:iam::ACCOUNT_ID:group/security-audit",
        "arn:aws:iam::ACCOUNT_ID:group/billing-readonly"
      ]
    },
    {
      "Sid": "RemoveFromAnyGroup",
      "Effect": "Allow",
      "Action": "iam:RemoveUserFromGroup",
      "Resource": "arn:aws:iam::ACCOUNT_ID:group/*"
    },
    {
      "Sid": "DeleteVirtualMFADevicesOnPurge",
      "Effect": "Allow",
      "Action": "iam:DeleteVirtualMFADevice",
      "Resource": "arn:aws:iam::ACCOUNT_ID:mfa/*"
    }
  ]
}
```

Resource types come from the
[IAM service authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsidentityandaccessmanagementiam.html).
A test checks that these two files list exactly the actions the code calls. moto does not
evaluate IAM policies by default, so nothing has checked that these policies are
sufficient in a real account.

A warning about the write policy: `iam:PutUserPolicy` and `iam:CreateUser` on `user/*` are
powerful. An identity with them could give any user, including itself, any inline policy.
Adding to groups is limited to the roster groups for the same reason, while removing is
allowed from any group so that offboarding can take someone out of a group that was added
by hand. See [What I would do next](#what-i-would-do-next) for how I would narrow this.

## The require-MFA policy

[`policies/require-mfa.json`](policies/require-mfa.json) is for the staff groups. It denies
every action except setting up one's own MFA device when the request was not made with MFA.
It is the policy from the AWS example
[Allows MFA-authenticated IAM users to manage their own MFA device on the Security credentials page](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_examples_aws_my-sec-creds-self-manage-mfa-only.html),
copied without changes. That page explains each statement. One consequence is that access
keys without an MFA session are denied too (the `BoolIfExists` condition), so command line
users need `sts:GetSessionToken` with an MFA code first.

## Limits

- **moto only.** Tested against moto 5.2.6, not against a real AWS account. moto does not
  enforce IAM policies by default, so the effect of the deny-all policy and the require-MFA
  policy, and whether the permission policies are enough, are not tested.
- **moto gaps I found by running the calls** (each has a test in
  [`tests/test_moto_gaps.py`](tests/test_moto_gaps.py) that fails if moto closes the gap):

  | Call | What moto does | How I handled it |
  |---|---|---|
  | `ListServiceSpecificCredentials`, `UpdateServiceSpecificCredential`, `DeleteServiceSpecificCredential` | Raises `NotImplementedError` | Wrapped in three small functions in `iam.py`. Tests stub them, and test the wrappers against a stub client. The demo reports none. |
  | `PasswordLastUsed` on `GetUser` / `ListUsers` | Never filled in | Read through `password_last_used()`. Tests stub it; under moto every password shows as never used. The demo supplies invented sign-in dates. |
  | `DeleteUser` | Only refuses when policies are attached or inline. Real IAM also refuses while keys, a login profile, groups, MFA and other credentials exist | The purge test records the order of IAM calls and checks every dependent object is removed before `DeleteUser`, instead of relying on moto to refuse. |
  | `GetAccountSummary` | Always `AccountMFAEnabled: 0` and `AccountAccessKeysPresent: 0` | The root checks are tested with a stubbed summary for the other cases. |
  | Credential report | Works, but `password_last_used` is never a date (`no_information` or `not_supported`), and the key last used region and service columns are always `not_supported` | I did not use it. The review uses list and get calls per user, which moto does support. In a large account the credential report would be faster. |
  | `GetAccessKeyLastUsed` | Works. moto records a date when a request is signed with that key | Tests make a signed request to produce a real last-used date. |

  To create keys that are months old, the tests and the demo set moto's internal clock back
  while creating them (`moto.iam.models.utcnow`). The tool only reads dates from IAM.
- **IAM users, not IAM Identity Center.** Most companies should give people SSO access
  through IAM Identity Center and not IAM users at all. This tool is for the case where IAM
  users still exist, and for reviewing the ones that remain.
- **One account.** No AWS Organizations support.
- **Users only.** IAM roles, what groups allow, resource policies and permission boundaries
  are not reviewed. The review lists group names, not group permissions.
- **No activity data.** It does not read CloudTrail or service last accessed data
  (`GenerateServiceLastAccessedDetails` is also not implemented in moto).
- **Dates are UTC.** "Today" is the UTC date when the command runs.
- **The evidence log is a local file.** It is only useful as evidence if it is copied
  somewhere it cannot be edited.

## What I would do next

1. Run it against a real sandbox account with the two permission policies, and fix what
   moto hid. This is the first thing, before anything else on this list.
2. Replace the inline deny policy with the AWS managed `AWSDenyAll` policy attached through
   `iam:AttachUserPolicy`, limited with the `iam:PolicyARN` condition to that one policy.
   Then the tool would no longer need `iam:PutUserPolicy`, which is a privilege escalation
   path.
3. Limit the user actions with `iam:ResourceTag/managed-by` and `aws:RequestTag/managed-by`
   conditions, so the tool can only touch users it manages. I have not tested how these
   conditions behave with `CreateUser`, so I left them out rather than ship a policy I
   could not check.
4. Run the scheduled review from CI with a read-only role through OIDC, no stored keys.
5. Send the evidence log to an S3 bucket with Object Lock instead of a local file.
6. A `restore` command that reverses step one of offboarding from the evidence log.
7. Support IAM Identity Center users and group assignments.

## Notes on AI

AI was used to draft parts of the code, tests and documentation. Everything was run before
it was kept: the tests, the linter and the demo. The moto gaps above were found by calling
each API under moto, and the IAM details (deletion order, account summary keys, the deny
and MFA policies, resource types) were checked against the AWS documentation pages linked
in this README.

## Layout

```
src/access_lifecycle/   roster.py, planner.py, actions.py, review.py, evidence.py, iam.py, cli.py
tests/                  pytest + moto
scripts/demo.py         seeds a mocked account and writes docs/sample-output/
policies/               require-mfa.json, tool-readonly.json, tool-write.json
docs/                   review procedure, onboarding and offboarding checklist, controls mapping
```
