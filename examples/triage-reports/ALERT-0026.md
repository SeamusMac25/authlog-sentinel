# ALERT-0026: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `203.0.113.12` (external) |
| User(s) | admin |
| Host(s) | bastion01 |
| Window | 2026-11-13 04:04:26 to 2026-11-13 04:12:18 (7m 52s) |
| Events in alert | 77 |

## What happened

An external source 203.0.113.12 failed to log in 77 times over 7m 52s against 1 username(s) (77 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-13 04:04:24 to 2026-11-13 04:12:18: 77 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 77 against 1 username(s), 77 for usernames that do not exist.
- Account `admin` has no successful login in this log before the alert (it may not exist, or is never used remotely).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  6025: Nov 13 04:04:26 bastion01 sshd[33879]: Failed password for invalid user admin from 203.0.113.12 port 49686 ssh2
  6030: Nov 13 04:04:29 bastion01 sshd[33911]: Invalid user admin from 203.0.113.12 port 49376
  6031: Nov 13 04:04:31 bastion01 sshd[33911]: Failed password for invalid user admin from 203.0.113.12 port 49376 ssh2
  6032: Nov 13 04:04:39 bastion01 sshd[33918]: Invalid user admin from 203.0.113.12 port 57350
  6033: Nov 13 04:04:40 bastion01 sshd[33918]: Failed password for invalid user admin from 203.0.113.12 port 57350 ssh2
  6035: Nov 13 04:04:43 bastion01 sshd[33919]: Invalid user admin from 203.0.113.12 port 44574
   ...  (143 more evidence lines)
  6218: Nov 13 04:12:11 bastion01 sshd[35359]: Invalid user admin from 203.0.113.12 port 64882
  6219: Nov 13 04:12:13 bastion01 sshd[35359]: Failed password for invalid user admin from 203.0.113.12 port 64882 ssh2
  6220: Nov 13 04:12:17 bastion01 sshd[35379]: Invalid user admin from 203.0.113.12 port 48184
  6221: Nov 13 04:12:18 bastion01 sshd[35379]: Failed password for invalid user admin from 203.0.113.12 port 48184 ssh2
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
