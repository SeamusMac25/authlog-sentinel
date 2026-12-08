# ALERT-0018: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `198.51.100.52` (external) |
| User(s) | admin |
| Host(s) | bastion01 |
| Window | 2026-11-12 02:29:15 to 2026-11-12 02:40:22 (11m 7s) |
| Events in alert | 107 |

## What happened

An external source 198.51.100.52 failed to log in 107 times over 11m 7s against 1 username(s) (107 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-12 02:29:13 to 2026-11-12 02:40:22: 107 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 107 against 1 username(s), 107 for usernames that do not exist.
- Account `admin` has no successful login in this log before the alert (it may not exist, or is never used remotely).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  4969: Nov 12 02:29:15 bastion01 sshd[37361]: Failed password for invalid user admin from 198.51.100.52 port 33881 ssh2
  4971: Nov 12 02:29:23 bastion01 sshd[37374]: Invalid user admin from 198.51.100.52 port 35330
  4972: Nov 12 02:29:25 bastion01 sshd[37374]: Failed password for invalid user admin from 198.51.100.52 port 35330 ssh2
  4973: Nov 12 02:29:32 bastion01 sshd[37380]: Invalid user admin from 198.51.100.52 port 49685
  4974: Nov 12 02:29:33 bastion01 sshd[37380]: Failed password for invalid user admin from 198.51.100.52 port 49685 ssh2
  4976: Nov 12 02:29:41 bastion01 sshd[37390]: Invalid user admin from 198.51.100.52 port 52083
   ...  (203 more evidence lines)
  5233: Nov 12 02:40:16 bastion01 sshd[39591]: Invalid user admin from 198.51.100.52 port 60331
  5234: Nov 12 02:40:18 bastion01 sshd[39591]: Failed password for invalid user admin from 198.51.100.52 port 60331 ssh2
  5235: Nov 12 02:40:20 bastion01 sshd[39625]: Invalid user admin from 198.51.100.52 port 57868
  5236: Nov 12 02:40:22 bastion01 sshd[39625]: Failed password for invalid user admin from 198.51.100.52 port 57868 ssh2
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
