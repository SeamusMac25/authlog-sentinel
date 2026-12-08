# ALERT-0029: Off-hours login unusual for this user (R005)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **VERIFY WITH USER** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `100.64.13.58` (external) |
| User(s) | maya |
| Host(s) | bastion01 |
| Window | 2026-11-14 01:37:00 to 2026-11-14 01:37:00 (0s) |
| Events in alert | 1 |

## What happened

'maya' logged in to bastion01 from 100.64.13.58 at 01:37, outside the hours this account normally works.

## Enrichment

- Source seen in this log from 2026-11-02 15:28:02 to 2026-11-14 01:37:00: 0 failed and 7 successful logins in total.
- **Successful logins from this source (during or within 24h after):** maya on bastion01 at 2026-11-14 01:37:00 (publickey)
- Account `maya` before this alert: 19 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  6940: Nov 14 01:37:00 bastion01 sshd[33073]: Accepted publickey for maya from 100.64.13.58 port 34881 ssh2: ED25519 SHA256:0l5S3wtNM71HmISBxUjekbrZDBHrs4+8hPNv2wEUVHz
  6941: Nov 14 01:37:00 bastion01 sshd[33073]: pam_unix(sshd:session): session opened for user maya(uid=1013) by (uid=0)
```

## Disposition

**VERIFY WITH USER**: Valid credentials were used in an unusual way, but nothing else is suspicious yet. Confirm with the account owner.

## Recommended next steps

1. Contact the user through a known channel (not email from the session) and ask whether this login was them.
2. If yes: note the reason (travel, new ISP) and close as benign.
3. If no or no answer: treat as compromised and escalate.

## Rule notes

- What it detects: A successful login between 22:00 and 6:00 (log local time) by a user who has at least 10 earlier logins and less than 0.05 of them at night. On-call admins and nightly jobs build a night-time baseline and are not flagged.
- Known false positives: Someone working late once before a deadline. Confirm with the user.
- Parameters used: `night_start=22`, `night_end=6`, `min_history=10`, `max_night_ratio=0.05`, `learning_sec=604800`
