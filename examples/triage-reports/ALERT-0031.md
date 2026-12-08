# ALERT-0031: Off-hours login unusual for this user (R005)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `198.51.100.247` (external) |
| User(s) | liam |
| Host(s) | bastion01 |
| Window | 2026-11-14 04:08:01 to 2026-11-14 04:08:01 (0s) |
| Events in alert | 1 |

## What happened

'liam' logged in to bastion01 from 198.51.100.247 at 04:08, outside the hours this account normally works.

## Enrichment

- Source seen in this log from 2026-11-14 04:08:01 to 2026-11-14 04:08:01: 0 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** liam on bastion01 at 2026-11-14 04:08:01 (password)
- Account `liam` before this alert: 20 successful logins from 3 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0030.

## Timeline (evidence from the log, with line numbers)

```text
  6976: Nov 14 04:08:01 bastion01 sshd[54316]: Accepted password for liam from 198.51.100.247 port 42684 ssh2
  6977: Nov 14 04:08:01 bastion01 sshd[54316]: pam_unix(sshd:session): session opened for user liam(uid=1012) by (uid=0)
```

## Disposition

**ESCALATE**: Several independent anomalies point at the same login (rules R004, R005).

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: A successful login between 22:00 and 6:00 (log local time) by a user who has at least 10 earlier logins and less than 0.05 of them at night. On-call admins and nightly jobs build a night-time baseline and are not flagged.
- Known false positives: Someone working late once before a deadline. Confirm with the user.
- Parameters used: `night_start=22`, `night_end=6`, `min_history=10`, `max_night_ratio=0.05`, `learning_sec=604800`
