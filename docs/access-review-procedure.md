# Quarterly access review procedure

This is how I would run a quarterly review of AWS IAM access with this tool at a small
remote company. It is a proposal written for this project, not a procedure that has been
through a real audit. The roles below assume a company of roughly 10 to 50 people.

## Roles

| Role | Who | What they do |
|---|---|---|
| Preparer | IT and security support analyst | Runs the tool, collects the evidence, opens tickets for fixes. |
| Reviewer | Each team lead, for the people in their team | Confirms that each person still needs the access listed for them. |
| Approver | Head of security or CTO | Reviews the decisions and signs off the review. |

The preparer does not approve their own access. If the preparer has an IAM user, the
approver reviews that line.

## When

- Every quarter, in the first two weeks after the quarter ends.
- Between quarters, `review --fail-on high` runs on a schedule (for example weekly in CI
  with a read-only role). A failed run opens a ticket. This does not replace the quarterly
  review, it only shortens the time a problem stays unseen.

## Steps

1. **Freeze the roster.** Export the current staff list from the HR system and compare it
   with `roster.yaml`. Any difference is fixed through a pull request that a second person
   approves. Record the commit hash of the roster used for the review.
2. **Bring IAM in line with the roster.** Run `access-lifecycle plan --roster roster.yaml`.
   If it plans changes, each one needs a ticket. Run `apply --yes` and keep the evidence
   log lines it writes. Changes that cannot be made yet (for example a person on leave)
   are written down and become review findings.
3. **Run the review.** Run `access-lifecycle review --roster roster.yaml --out-dir <folder>`.
   This writes the Markdown report and two CSV files (users and findings).
4. **Send each reviewer their part.** Each team lead gets the rows of the users CSV for
   their team. For every person they answer: keep, change (and how) or remove.
5. **Decide every finding.** For each finding the preparer records one of:
   - fix: a ticket with an owner and a due date,
   - accept: a written reason, who accepted it and an end date for the exception
     (for example a break-glass user that needs console access),
   - false positive: why the check does not apply.
6. **Fix and re-run.** After the fixes, run `plan` and `review` again. The second report
   shows which findings are closed. Keep both reports.
7. **Sign off.** The approver reads the final report and the decisions, then fills in the
   sign-off table at the end of the Markdown report (name, date, decision). A signature in
   the ticket system with a link to the report is enough. A signature in a chat message is not.

## Evidence kept

| Item | Produced by | Notes |
|---|---|---|
| Roster version used | git | The commit hash of `roster.yaml`. |
| Review report (Markdown) and both CSV files, first run | `review` | Shows the state before fixes. |
| Review report and CSV files, after fixes | `review` | Shows which findings were closed. |
| Evidence log lines for the quarter | `apply`, `purge` | Every change with actor, time, before, after and ticket. |
| Reviewer answers per team | Ticket or spreadsheet | One answer per person. |
| Decisions on findings and accepted exceptions | Ticket system | With an end date for every exception. |
| Sign-off | Ticket system | Approver name and date. |

## Where the evidence lives

- Not in this git repository (`evidence/` and `reports/` are in `.gitignore`).
- In a storage location that the people being reviewed cannot edit. On AWS that would be
  an S3 bucket in a separate account, with versioning and Object Lock, and read access
  limited to security and the auditor. A GRC tool or a locked shared drive also works.
- Kept at least as long as the audit period plus the current year. I would confirm the
  exact retention with the auditor instead of guessing it.

## What this review does not cover

- IAM roles, IAM Identity Center (SSO) users and permission sets, and other AWS accounts.
- Permissions that come from group policies (the report lists groups, not what each group allows).
- What a user actually did. For that you need CloudTrail, which this tool does not read.
- Systems outside AWS. See `onboarding-offboarding-checklist.md` for the rest.
