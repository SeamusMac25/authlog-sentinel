# ALERT-0001: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `192.0.2.183` (external) |
| User(s) | admin |
| Host(s) | app01 |
| Window | 2026-11-09 07:33:42 to 2026-11-09 07:38:10 (4m 28s) |
| Events in alert | 41 |

## What happened

An external source 192.0.2.183 failed to log in 41 times over 4m 28s against 1 username(s) (41 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-09 07:33:40 to 2026-11-09 07:38:10: 41 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 41 against 1 username(s), 41 for usernames that do not exist.
- Account `admin` has no successful login in this log before the alert (it may not exist, or is never used remotely).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  2969: Nov  9 07:33:42 app01 sshd[33081]: Failed password for invalid user admin from 192.0.2.183 port 36723 ssh2
  2970: Nov  9 07:33:46 app01 sshd[33112]: Invalid user admin from 192.0.2.183 port 46052
  2971: Nov  9 07:33:48 app01 sshd[33112]: Failed password for invalid user admin from 192.0.2.183 port 46052 ssh2
  2972: Nov  9 07:33:55 app01 sshd[33136]: Invalid user admin from 192.0.2.183 port 61279
  2973: Nov  9 07:33:56 app01 sshd[33136]: Failed password for invalid user admin from 192.0.2.183 port 61279 ssh2
  2975: Nov  9 07:34:04 app01 sshd[33160]: Invalid user admin from 192.0.2.183 port 64968
   ...  (71 more evidence lines)
  3063: Nov  9 07:38:04 app01 sshd[33819]: Invalid user admin from 192.0.2.183 port 52187
  3064: Nov  9 07:38:05 app01 sshd[33819]: Failed password for invalid user admin from 192.0.2.183 port 52187 ssh2
  3065: Nov  9 07:38:09 app01 sshd[33841]: Invalid user admin from 192.0.2.183 port 35200
  3066: Nov  9 07:38:10 app01 sshd[33841]: Failed password for invalid user admin from 192.0.2.183 port 35200 ssh2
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
