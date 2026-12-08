# ALERT-0032: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `192.0.2.109` (external) |
| User(s) | erin |
| Host(s) | app01 |
| Window | 2026-11-14 04:37:16 to 2026-11-14 04:44:02 (6m 46s) |
| Events in alert | 92 |

## What happened

An external source 192.0.2.109 failed to log in 92 times over 6m 46s against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-14 04:37:16 to 2026-11-14 04:44:02: 92 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 92 against 1 username(s), 0 for usernames that do not exist.
- Account `erin` before this alert: 15 successful logins from 4 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  6978: Nov 14 04:37:16 app01 sshd[35406]: Failed password for erin from 192.0.2.109 port 53385 ssh2
  6979: Nov 14 04:37:18 app01 sshd[35443]: Failed password for erin from 192.0.2.109 port 49830 ssh2
  6981: Nov 14 04:37:22 app01 sshd[35464]: Failed password for erin from 192.0.2.109 port 34625 ssh2
  6982: Nov 14 04:37:24 app01 sshd[35481]: Failed password for erin from 192.0.2.109 port 56025 ssh2
  6984: Nov 14 04:37:29 app01 sshd[35484]: Failed password for erin from 192.0.2.109 port 37711 ssh2
  6985: Nov 14 04:37:34 app01 sshd[35485]: Failed password for erin from 192.0.2.109 port 47175 ssh2
   ...  (82 more evidence lines)
  7106: Nov 14 04:43:46 app01 sshd[37297]: Failed password for erin from 192.0.2.109 port 50119 ssh2
  7107: Nov 14 04:43:53 app01 sshd[37314]: Failed password for erin from 192.0.2.109 port 62163 ssh2
  7109: Nov 14 04:43:59 app01 sshd[37317]: Failed password for erin from 192.0.2.109 port 57378 ssh2
  7110: Nov 14 04:44:02 app01 sshd[37336]: Failed password for erin from 192.0.2.109 port 42085 ssh2
```

## Disposition

**CLOSE**: External source, no successful login from it anywhere in the log. The attempt failed; block the source and close.

## Recommended next steps

1. Block the source IP (firewall / fail2ban) if not already done.
2. Confirm PasswordAuthentication is off on exposed hosts, or that MFA is enforced.
3. Close as 'attempted, unsuccessful' and keep the source on a watch list.

## Rule notes

- What it detects: One source IP fails to log in at least 10 times inside any 300-second window, against at most 3 usernames (password guessing, not spraying). Failures separated by more than 600 seconds start a new burst, so one long attack becomes one alert instead of hundreds.
- Known false positives: A service account with a broken key or an old saved password retrying in a loop. Usually an internal source; check with the service owner.
- Parameters used: `threshold=10`, `window_sec=300`, `gap_sec=600`, `max_users=3`
