# ALERT-0002: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `203.0.113.207` (external) |
| User(s) | ubuntu |
| Host(s) | app01 |
| Window | 2026-11-09 09:30:58 to 2026-11-09 09:41:17 (10m 19s) |
| Events in alert | 100 |

## What happened

An external source 203.0.113.207 failed to log in 100 times over 10m 19s against 1 username(s) (100 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-09 09:30:56 to 2026-11-09 09:41:17: 100 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 100 against 1 username(s), 100 for usernames that do not exist.
- Account `ubuntu` has no successful login in this log before the alert (it may not exist, or is never used remotely).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  3101: Nov  9 09:30:58 app01 sshd[43542]: Failed password for invalid user ubuntu from 203.0.113.207 port 61435 ssh2
  3103: Nov  9 09:31:02 app01 sshd[43555]: Invalid user ubuntu from 203.0.113.207 port 53601
  3104: Nov  9 09:31:04 app01 sshd[43555]: Failed password for invalid user ubuntu from 203.0.113.207 port 53601 ssh2
  3106: Nov  9 09:31:08 app01 sshd[43567]: Invalid user ubuntu from 203.0.113.207 port 43172
  3107: Nov  9 09:31:10 app01 sshd[43567]: Failed password for invalid user ubuntu from 203.0.113.207 port 43172 ssh2
  3109: Nov  9 09:31:16 app01 sshd[43605]: Invalid user ubuntu from 203.0.113.207 port 60116
   ...  (189 more evidence lines)
  3355: Nov  9 09:41:06 app01 sshd[45450]: Invalid user ubuntu from 203.0.113.207 port 47394
  3356: Nov  9 09:41:08 app01 sshd[45450]: Failed password for invalid user ubuntu from 203.0.113.207 port 47394 ssh2
  3357: Nov  9 09:41:15 app01 sshd[45490]: Invalid user ubuntu from 203.0.113.207 port 36990
  3358: Nov  9 09:41:17 app01 sshd[45490]: Failed password for invalid user ubuntu from 203.0.113.207 port 36990 ssh2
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
