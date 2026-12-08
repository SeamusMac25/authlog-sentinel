# ALERT-0012: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `203.0.113.45` (external) |
| User(s) | erin |
| Host(s) | bastion01 |
| Window | 2026-11-11 06:54:21 to 2026-11-11 06:58:12 (3m 51s) |
| Events in alert | 65 |

## What happened

An external source 203.0.113.45 failed to log in 65 times over 3m 51s against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-11 06:54:21 to 2026-11-11 06:58:18: 65 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** erin on bastion01 at 2026-11-11 06:58:18 (password)
- Failures from this source in the alert window (+1h before): 65 against 1 username(s), 0 for usernames that do not exist.
- Account `erin` before this alert: 11 successful logins from 3 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0013, ALERT-0014.

## Timeline (evidence from the log, with line numbers)

```text
  4431: Nov 11 06:54:21 bastion01 sshd[47378]: Failed password for erin from 203.0.113.45 port 39558 ssh2
  4432: Nov 11 06:54:26 bastion01 sshd[47411]: Failed password for erin from 203.0.113.45 port 53868 ssh2
  4433: Nov 11 06:54:30 bastion01 sshd[47451]: Failed password for erin from 203.0.113.45 port 35379 ssh2
  4434: Nov 11 06:54:36 bastion01 sshd[47453]: Failed password for erin from 203.0.113.45 port 43920 ssh2
  4436: Nov 11 06:54:42 bastion01 sshd[47471]: Failed password for erin from 203.0.113.45 port 43918 ssh2
  4437: Nov 11 06:54:46 bastion01 sshd[47508]: Failed password for erin from 203.0.113.45 port 44091 ssh2
   ...  (55 more evidence lines)
  4522: Nov 11 06:58:03 bastion01 sshd[48588]: Failed password for erin from 203.0.113.45 port 45491 ssh2
  4524: Nov 11 06:58:05 bastion01 sshd[48596]: Failed password for erin from 203.0.113.45 port 35365 ssh2
  4525: Nov 11 06:58:10 bastion01 sshd[48608]: Failed password for erin from 203.0.113.45 port 61112 ssh2
  4526: Nov 11 06:58:12 bastion01 sshd[48625]: Failed password for erin from 203.0.113.45 port 39577 ssh2
```

## Disposition

**ESCALATE**: The same source later logged in successfully as erin.

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: One source IP fails to log in at least 10 times inside any 300-second window, against at most 3 usernames (password guessing, not spraying). Failures separated by more than 600 seconds start a new burst, so one long attack becomes one alert instead of hundreds.
- Known false positives: A service account with a broken key or an old saved password retrying in a loop. Usually an internal source; check with the service owner.
- Parameters used: `threshold=10`, `window_sec=300`, `gap_sec=600`, `max_users=3`
