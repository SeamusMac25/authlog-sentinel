# ALERT-0033: Low-and-slow brute force (R006)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `198.51.100.78` (external) |
| User(s) | root |
| Host(s) | bastion01 |
| Window | 2026-11-14 07:35:20 to 2026-11-14 13:12:19 (5h 36m) |
| Events in alert | 79 |

## What happened

An external source 198.51.100.78 failed to log in 79 times over 5h 36m against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-14 07:35:20 to 2026-11-14 13:12:19: 79 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 79 against 1 username(s), 0 for usernames that do not exist.
- Account `root` before this alert: 1 successful logins from 1 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  7143: Nov 14 07:35:20 bastion01 sshd[52642]: Failed password for root from 198.51.100.78 port 61369 ssh2
  7144: Nov 14 07:39:43 bastion01 sshd[52646]: Failed password for root from 198.51.100.78 port 37874 ssh2
  7145: Nov 14 07:43:55 bastion01 sshd[52681]: Failed password for root from 198.51.100.78 port 57824 ssh2
  7147: Nov 14 07:49:32 bastion01 sshd[52714]: Failed password for root from 198.51.100.78 port 49976 ssh2
  7149: Nov 14 07:51:55 bastion01 sshd[52749]: Failed password for root from 198.51.100.78 port 56104 ssh2
  7151: Nov 14 07:56:05 bastion01 sshd[52761]: Failed password for root from 198.51.100.78 port 48746 ssh2
   ...  (69 more evidence lines)
  7343: Nov 14 12:58:29 bastion01 sshd[54184]: Failed password for root from 198.51.100.78 port 35455 ssh2
  7344: Nov 14 13:04:31 bastion01 sshd[54223]: Failed password for root from 198.51.100.78 port 56865 ssh2
  7350: Nov 14 13:09:45 bastion01 sshd[54263]: Failed password for root from 198.51.100.78 port 58960 ssh2
  7351: Nov 14 13:12:19 bastion01 sshd[54279]: Failed password for root from 198.51.100.78 port 45196 ssh2
```

## Disposition

**CLOSE**: External source, no successful login from it anywhere in the log. The attempt failed; block the source and close.

## Recommended next steps

1. Block the source IP (firewall / fail2ban) if not already done.
2. Confirm PasswordAuthentication is off on exposed hosts, or that MFA is enforced.
3. Close as 'attempted, unsuccessful' and keep the source on a watch list.

## Rule notes

- What it detects: Catches guessing that stays under R001's speed limit: one source with at least 30 failures spread over at least 3600 seconds, never reaching 10 failures in 300 seconds (so it does not duplicate R001).
- Known false positives: A misconfigured cron job or monitoring check that retries a bad password every few minutes all day.
- Parameters used: `min_failures=30`, `gap_sec=1800`, `min_duration_sec=3600`, `fast_threshold=10`, `window_sec=300`
