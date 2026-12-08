# ALERT-0037: Login from a new external source for this user (R004)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `192.0.2.1` (external) |
| User(s) | carol |
| Host(s) | bastion01 |
| Window | 2026-11-14 22:41:47 to 2026-11-14 22:41:47 (0s) |
| Events in alert | 1 |

## What happened

'carol' logged in to bastion01 from 192.0.2.1, an external address this account had never used before.

## Enrichment

- Source seen in this log from 2026-11-14 22:37:48 to 2026-11-14 22:41:47: 62 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** carol on bastion01 at 2026-11-14 22:41:47 (password)
- Failures from this source in the alert window (+1h before): 62 against 1 username(s), 0 for usernames that do not exist.
- Account `carol` before this alert: 22 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0035, ALERT-0036, ALERT-0038.

## Timeline (evidence from the log, with line numbers)

```text
  7583: Nov 14 22:41:47 bastion01 sshd[51158]: Accepted password for carol from 192.0.2.1 port 61787 ssh2
  7584: Nov 14 22:41:47 bastion01 sshd[51158]: pam_unix(sshd:session): session opened for user carol(uid=1003) by (uid=0)
```

## Disposition

**ESCALATE**: Several independent anomalies point at the same login (rules R001, R003, R004, R005).

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: A successful login from an external IP this user has never logged in from before. The first 604800 seconds of the log (7 days) is a learning period that builds each user's baseline and raises no alerts.
- Known false positives: Travel, a new home ISP address, or a phone hotspot. Expect these; the triage step is to confirm with the user, not to escalate straight away.
- Parameters used: `learning_sec=604800`
