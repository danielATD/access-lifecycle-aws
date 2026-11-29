# Onboarding and offboarding checklist

A checklist for a small remote company. Most of it is outside AWS and outside this tool.
The column "Tool" says what `access-lifecycle` does for each line:

- **yes**: the tool does it and writes it to the evidence log.
- **checks**: the tool does not do it, but `review` reports it if it is missing or wrong.
- **no**: manual, or done by another system.

Every line should end up in the onboarding or offboarding ticket with who did it and when.

## Onboarding

| # | Step | Owner | Tool |
|---|---|---|---|
| 1 | Start date, role and manager confirmed in the HR system | HR | no |
| 2 | Onboarding ticket opened with the role and the manager's approval | Manager | no |
| 3 | Identity provider account created (for example Google Workspace), MFA required from the first sign-in | IT | no |
| 4 | Person added to `roster.yaml` with role, start date and ticket, through a pull request approved by a second person | IT | no |
| 5 | AWS IAM user created and tagged (owner, role, start date, ticket) | IT | yes (`apply`) |
| 6 | AWS IAM user added to the groups of the role | IT | yes (`apply`) |
| 7 | AWS sign-in issued. The tool never creates passwords or access keys. In a real company this would be SSO through IAM Identity Center instead of IAM users | IT | no |
| 8 | AWS MFA set up. The `require-mfa.json` policy on the staff group blocks everything else until it is | Person | checks (CONSOLE_WITHOUT_MFA) |
| 9 | GitHub organisation invite, the right teams, two-factor authentication required by the organisation | IT | no |
| 10 | Password manager account and only the shared vaults the role needs | IT | no |
| 11 | Laptop enrolled in MDM: disk encryption, screen lock, OS updates, remote wipe possible | IT | no |
| 12 | Chat, email groups and calendar | IT | no |
| 13 | Seats in AI tools the role uses, on the company plan (not personal accounts) | IT | no |
| 14 | Security awareness training and policy acknowledgement signed | Person | no |
| 15 | On day one, the person confirms each access works; IT closes the ticket | IT | no |

## Change of role

| # | Step | Owner | Tool |
|---|---|---|---|
| 1 | Role change approved in a ticket by the new manager | Manager | no |
| 2 | `roster.yaml` updated with the new role | IT | no |
| 3 | AWS groups changed to the new role's groups, role tag updated | IT | yes (`apply`, shown as drift in `plan`) |
| 4 | Access from the old role removed in every other system (GitHub teams, vaults, tools) | IT | no |

## Offboarding

The order matters. The identity provider goes first, because it is the way into most
other systems.

| # | Step | Owner | Tool |
|---|---|---|---|
| 1 | End date confirmed by HR; offboarding ticket opened | HR | no |
| 2 | `roster.yaml` updated with `end_date` and `offboard_ticket` | IT | no |
| 3 | Identity provider account suspended and all its sessions signed out | IT | no |
| 4 | AWS: deny-all inline policy attached | IT | yes (`apply`) |
| 5 | AWS: access keys deactivated (kept, so they can be turned back on if needed) | IT | yes (`apply`) |
| 6 | AWS: console login profile deleted | IT | yes (`apply`) |
| 7 | AWS: SSH public keys, signing certificates and service specific credentials deactivated | IT | yes (`apply`) |
| 8 | AWS: removed from every group, managed policies detached | IT | yes (`apply`) |
| 9 | AWS: user tagged with the offboarding date, reason and ticket | IT | yes (`apply`) |
| 10 | AWS: IAM roles the person could assume and resources they own (EC2, S3, Lambda) reviewed and handed over | IT | no |
| 11 | GitHub: removed from the organisation, so their personal tokens and SSH keys no longer reach its private repositories; outside collaborator access checked; deploy keys and repository secrets they created rotated | IT | no |
| 12 | Password manager: account removed; every shared secret they could read is rotated | IT | no |
| 13 | Other shared secrets rotated: CI/CD secrets, third party API keys, office Wi-Fi if any | IT | no |
| 14 | MDM: device locked, wiped remotely if not returned, return of the laptop tracked | IT | no |
| 15 | AI tools: seats removed; API keys they created revoked; shared conversations or projects handed over | IT | no |
| 16 | Email forwarding or auto-reply, handover of documents and calendars | Manager | no |
| 17 | Next `review` run shows nothing left for the user (no OFFBOARDED_STILL_ACTIVE finding) | IT | checks |
| 18 | After the grace period (30 days), the AWS user is deleted | IT | yes (`purge --older-than 30d --yes`) |
| 19 | Ticket closed with the evidence log lines for the user attached | IT | no |

## What the tool covers, in short

Lines marked **yes** cover AWS IAM users in one account and nothing else. For a company
that uses SSO for AWS, steps 5 to 9 and 18 would happen in the identity provider and in
IAM Identity Center instead, and this tool would only be useful for the review of the
IAM users that still exist (break-glass and service users).
