# ALERT-0035: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `192.0.2.1` (external) |
| User(s) | carol |
| Host(s) | bastion01 |
| Window | 2026-11-14 22:37:48 to 2026-11-14 22:41:42 (3m 54s) |
| Events in alert | 62 |

## What happened

An external source 192.0.2.1 failed to log in 62 times over 3m 54s against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-14 22:37:48 to 2026-11-14 22:41:47: 62 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** carol on bastion01 at 2026-11-14 22:41:47 (password)
- Failures from this source in the alert window (+1h before): 62 against 1 username(s), 0 for usernames that do not exist.
- Account `carol` before this alert: 22 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0036, ALERT-0037, ALERT-0038.

## Timeline (evidence from the log, with line numbers)

```text
  7489: Nov 14 22:37:48 bastion01 sshd[49789]: Failed password for carol from 192.0.2.1 port 44285 ssh2
  7490: Nov 14 22:37:52 bastion01 sshd[49817]: Failed password for carol from 192.0.2.1 port 63180 ssh2
  7492: Nov 14 22:37:58 bastion01 sshd[49854]: Failed password for carol from 192.0.2.1 port 57304 ssh2
  7494: Nov 14 22:38:01 bastion01 sshd[49871]: Failed password for carol from 192.0.2.1 port 39688 ssh2
  7496: Nov 14 22:38:03 bastion01 sshd[49895]: Failed password for carol from 192.0.2.1 port 33189 ssh2
  7497: Nov 14 22:38:09 bastion01 sshd[49933]: Failed password for carol from 192.0.2.1 port 52757 ssh2
   ...  (52 more evidence lines)
  7576: Nov 14 22:41:28 bastion01 sshd[51064]: Failed password for carol from 192.0.2.1 port 35041 ssh2
  7578: Nov 14 22:41:31 bastion01 sshd[51072]: Failed password for carol from 192.0.2.1 port 57524 ssh2
  7579: Nov 14 22:41:36 bastion01 sshd[51098]: Failed password for carol from 192.0.2.1 port 56857 ssh2
  7581: Nov 14 22:41:42 bastion01 sshd[51125]: Failed password for carol from 192.0.2.1 port 34217 ssh2
```

## Disposition

**ESCALATE**: The same source later logged in successfully as carol.

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: One source IP fails to log in at least 10 times inside any 300-second window, against at most 3 usernames (password guessing, not spraying). Failures separated by more than 600 seconds start a new burst, so one long attack becomes one alert instead of hundreds.
- Known false positives: A service account with a broken key or an old saved password retrying in a loop. Usually an internal source; check with the service owner.
- Parameters used: `threshold=10`, `window_sec=300`, `gap_sec=600`, `max_users=3`
