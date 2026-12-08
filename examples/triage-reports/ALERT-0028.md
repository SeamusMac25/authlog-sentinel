# ALERT-0028: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `203.0.113.130` (external) |
| User(s) | root |
| Host(s) | bastion01 |
| Window | 2026-11-13 22:15:20 to 2026-11-13 22:31:49 (16m 29s) |
| Events in alert | 189 |

## What happened

An external source 203.0.113.130 failed to log in 189 times over 16m 29s against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-13 22:15:20 to 2026-11-13 22:31:49: 189 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 189 against 1 username(s), 0 for usernames that do not exist.
- Account `root` before this alert: 1 successful logins from 1 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  6627: Nov 13 22:15:20 bastion01 sshd[39628]: Failed password for root from 203.0.113.130 port 57209 ssh2
  6628: Nov 13 22:15:26 bastion01 sshd[39647]: Failed password for root from 203.0.113.130 port 52753 ssh2
  6630: Nov 13 22:15:34 bastion01 sshd[39666]: Failed password for root from 203.0.113.130 port 41301 ssh2
  6632: Nov 13 22:15:39 bastion01 sshd[39670]: Failed password for root from 203.0.113.130 port 47603 ssh2
  6634: Nov 13 22:15:43 bastion01 sshd[39692]: Failed password for root from 203.0.113.130 port 56568 ssh2
  6636: Nov 13 22:15:48 bastion01 sshd[39697]: Failed password for root from 203.0.113.130 port 34763 ssh2
   ...  (179 more evidence lines)
  6913: Nov 13 22:31:34 bastion01 sshd[43445]: Failed password for root from 203.0.113.130 port 36985 ssh2
  6915: Nov 13 22:31:39 bastion01 sshd[43476]: Failed password for root from 203.0.113.130 port 39386 ssh2
  6916: Nov 13 22:31:44 bastion01 sshd[43484]: Failed password for root from 203.0.113.130 port 35149 ssh2
  6918: Nov 13 22:31:49 bastion01 sshd[43519]: Failed password for root from 203.0.113.130 port 46216 ssh2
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
