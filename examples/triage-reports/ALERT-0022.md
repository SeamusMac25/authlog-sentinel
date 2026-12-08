# ALERT-0022: Low-and-slow brute force (R006)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `203.0.113.106` (external) |
| User(s) | root |
| Host(s) | bastion01 |
| Window | 2026-11-12 05:45:19 to 2026-11-12 10:26:14 (4h 40m) |
| Events in alert | 68 |

## What happened

An external source 203.0.113.106 failed to log in 68 times over 4h 40m against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-12 05:45:19 to 2026-11-12 10:26:14: 68 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 68 against 1 username(s), 0 for usernames that do not exist.
- Account `root` before this alert: 1 successful logins from 1 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  5292: Nov 12 05:45:19 bastion01 sshd[51182]: Failed password for root from 203.0.113.106 port 60539 ssh2
  5305: Nov 12 05:48:25 bastion01 sshd[51219]: Failed password for root from 203.0.113.106 port 39928 ssh2
  5310: Nov 12 05:53:13 bastion01 sshd[51236]: Failed password for root from 203.0.113.106 port 55785 ssh2
  5311: Nov 12 05:55:34 bastion01 sshd[51256]: Failed password for root from 203.0.113.106 port 56423 ssh2
  5313: Nov 12 05:57:43 bastion01 sshd[51271]: Failed password for root from 203.0.113.106 port 61645 ssh2
  5316: Nov 12 06:03:07 bastion01 sshd[51284]: Failed password for root from 203.0.113.106 port 50036 ssh2
   ...  (58 more evidence lines)
  5477: Nov 12 10:12:18 bastion01 sshd[52560]: Failed password for root from 203.0.113.106 port 43619 ssh2
  5481: Nov 12 10:15:33 bastion01 sshd[52594]: Failed password for root from 203.0.113.106 port 47537 ssh2
  5485: Nov 12 10:21:58 bastion01 sshd[52609]: Failed password for root from 203.0.113.106 port 41661 ssh2
  5486: Nov 12 10:26:14 bastion01 sshd[52624]: Failed password for root from 203.0.113.106 port 33575 ssh2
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
