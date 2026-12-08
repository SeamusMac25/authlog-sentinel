# ALERT-0010: Login from a new external source for this user (R004)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `192.0.2.254` (external) |
| User(s) | root |
| Host(s) | bastion01 |
| Window | 2026-11-11 06:32:53 to 2026-11-11 06:32:53 (0s) |
| Events in alert | 1 |

## What happened

'root' logged in to bastion01 from 192.0.2.254, an external address this account had never used before.

## Enrichment

- Source seen in this log from 2026-11-11 06:32:43 to 2026-11-11 06:32:53: 2 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** root on bastion01 at 2026-11-11 06:32:53 (password)
- Failures from this source in the alert window (+1h before): 2 against 1 username(s), 0 for usernames that do not exist.
- Account `root` has no successful login in this log before the alert (it may not exist, or is never used remotely).
- Related alerts on the same source (within 1h): ALERT-0011.

## Timeline (evidence from the log, with line numbers)

```text
  4420: Nov 11 06:32:53 bastion01 sshd[55345]: Accepted password for root from 192.0.2.254 port 53774 ssh2
  4421: Nov 11 06:32:53 bastion01 sshd[55345]: pam_unix(sshd:session): session opened for user root(uid=0) by (uid=0)
```

## Disposition

**ESCALATE**: Several independent anomalies point at the same login (rules R004, R007).

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: A successful login from an external IP this user has never logged in from before. The first 604800 seconds of the log (7 days) is a learning period that builds each user's baseline and raises no alerts.
- Known false positives: Travel, a new home ISP address, or a phone hotspot. Expect these; the triage step is to confirm with the user, not to escalate straight away.
- Parameters used: `learning_sec=604800`
