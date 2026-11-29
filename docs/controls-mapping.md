# Controls mapping

Which outputs of this tool could serve as evidence for which controls.

I am not an auditor. I wrote this mapping from the public descriptions of the SOC 2 Trust
Services Criteria (AICPA, 2017, with the 2022 revised points of focus) and the control
titles of ISO/IEC 27001:2022 Annex A. The criteria are paraphrased here; read the original
text before relying on any line. An auditor decides what counts as sufficient evidence, and
a tool on its own never satisfies a control: the procedure around it (who approves, who
reviews, what happens with findings) is what the auditor tests.

All of this applies only to IAM users in one AWS account.

## Outputs

| Output | What it shows |
|---|---|
| `roster.yaml` in git, with reviewed pull requests | Who should have access, with the approving ticket. |
| `plan` output | Differences between the roster and IAM at a point in time. |
| Evidence log (`evidence.jsonl`) | Each change: time, actor, action, user, before, after, ticket. |
| `review` report (Markdown and CSV) with the sign-off | The state of every IAM user, the findings and the review decision. |
| `policies/require-mfa.json` attached to the staff group | A technical control that blocks access without MFA. |
| `policies/tool-readonly.json` and `tool-write.json` | The tool runs with limited permissions. |

## SOC 2 Trust Services Criteria

| Criterion (paraphrased) | Outputs that could help | What is missing |
|---|---|---|
| **CC6.1** Logical access security over protected assets is implemented | `require-mfa.json`; review findings for MFA, admin policies on users, root MFA and root keys; the scoped tool policies | The design of the rest of the access architecture (network, SSO, roles). |
| **CC6.2** New users are registered and authorized before credentials are issued, and credentials are removed when access is no longer authorized | Roster pull request with ticket, `create-user` records in the evidence log, offboarding records (`attach-deny-policy`, `deactivate-access-key`, `delete-login-profile`), review showing no OFFBOARDED_STILL_ACTIVE | The tool does not issue credentials, so the issuing step needs its own evidence. Timeliness: the gap between the HR end date and the change must be shown from HR records. |
| **CC6.3** Access is granted, changed and removed based on roles, with least privilege and segregation of duties in mind | Role to group mapping in the roster, drift fixes in the evidence log, the signed quarterly review, USER_ADMIN_POLICY and INLINE_POLICY findings | What each group allows is not reviewed by this tool. Segregation of duties comes from the procedure (preparer is not approver), not from the tool. |
| **CC7.1** Detection and monitoring procedures find configuration changes that introduce weaknesses | A scheduled `review --fail-on high` run and the tickets it opens | This is a weak fit on its own. Real monitoring would also use CloudTrail, AWS Config or Security Hub. |

I did not map CC6.6, CC6.7 or CC6.8 (boundary protection, data in transit, malware). The
tool has nothing to do with them.

## ISO/IEC 27001:2022 Annex A

| Control | Outputs that could help | What is missing |
|---|---|---|
| **5.15** Access control | The roster as the written rule of who gets what, the role to group mapping | The access control policy document itself. |
| **5.16** Identity management | Create, change and delete of IAM users tied to tickets in the evidence log; purge after the grace period | Identities in every other system. |
| **5.17** Authentication information | `require-mfa.json`; CONSOLE_WITHOUT_MFA, ACCESS_KEY_TOO_OLD and CREDENTIAL_UNUSED findings | How passwords and keys are issued and handed over (the tool never touches them). |
| **5.18** Access rights | `apply` (provide, change, remove), `review` and its sign-off (periodic review of rights) | Review of access rights outside AWS IAM users. |
| **6.5** Responsibilities after termination or change of employment | Offboarding records in the evidence log | This control is mainly about obligations that continue after leaving (confidentiality), which is HR and legal work. The tool only helps with the access part. |
| **8.2** Privileged access rights | USER_ADMIN_POLICY and USER_WILDCARD_POLICY findings, ROOT_NO_MFA and ROOT_ACCESS_KEYS | Who holds privileged roles and how they are approved. |
| **8.5** Secure authentication | `require-mfa.json`, MFA findings | Sign-in to anything that is not AWS. |
| **8.15** Logging | The evidence log of changes the tool made | It only logs this tool's own changes. It is not a replacement for CloudTrail, and it is only trustworthy if it is stored where it cannot be edited. |

## Things I would ask an auditor

- Whether a JSON lines log written by the tool is enough for the change record, or whether
  they expect CloudTrail events for the same changes (CloudTrail records every IAM API call,
  so the two can be cross-checked).
- How long they want the review reports and the evidence log kept.
- Whether a signed ticket with the report attached is acceptable as the sign-off.
