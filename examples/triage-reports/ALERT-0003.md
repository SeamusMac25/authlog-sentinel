# ALERT-0003: Password spray from a single source (R002)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) (Credential Access) |
| Source IP | `203.0.113.157` (external) |
| User(s) | ivan,git,alice,raj,pi,user,judy,carol,oracle,ftpuser,quinn,ubuntu,kim,heidi |
| Host(s) | bastion01 |
| Window | 2026-11-09 12:40:47 to 2026-11-09 12:52:44 (11m 57s) |
| Events in alert | 19 |

## What happened

An external source 203.0.113.157 failed to log in 19 times over 11m 57s against 14 username(s) (11 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-09 12:40:47 to 2026-11-09 12:52:44: 19 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 19 against 14 username(s), 11 for usernames that do not exist.
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  3454: Nov  9 12:40:47 bastion01 sshd[46070]: Failed password for ivan from 203.0.113.157 port 54568 ssh2
  3456: Nov  9 12:41:31 bastion01 sshd[46091]: Invalid user git from 203.0.113.157 port 49922
  3457: Nov  9 12:41:32 bastion01 sshd[46091]: Failed password for invalid user git from 203.0.113.157 port 49922 ssh2
  3458: Nov  9 12:42:04 bastion01 sshd[46097]: Invalid user git from 203.0.113.157 port 58635
  3459: Nov  9 12:42:06 bastion01 sshd[46097]: Failed password for invalid user git from 203.0.113.157 port 58635 ssh2
  3460: Nov  9 12:42:36 bastion01 sshd[46126]: Failed password for alice from 203.0.113.157 port 60202 ssh2
   ...  (20 more evidence lines)
  3495: Nov  9 12:51:57 bastion01 sshd[46420]: Invalid user ubuntu from 203.0.113.157 port 36882
  3496: Nov  9 12:51:59 bastion01 sshd[46420]: Failed password for invalid user ubuntu from 203.0.113.157 port 36882 ssh2
  3498: Nov  9 12:52:22 bastion01 sshd[46434]: Failed password for kim from 203.0.113.157 port 36032 ssh2
  3500: Nov  9 12:52:44 bastion01 sshd[46468]: Failed password for heidi from 203.0.113.157 port 57134 ssh2
```

## Disposition

**CLOSE**: External source, no successful login from it anywhere in the log. The attempt failed; block the source and close.

## Recommended next steps

1. Block the source IP (firewall / fail2ban) if not already done.
2. Confirm PasswordAuthentication is off on exposed hosts, or that MFA is enforced.
3. Close as 'attempted, unsuccessful' and keep the source on a watch list.

## Rule notes

- What it detects: One source IP fails against at least 6 different usernames in one burst (failures no more than 900 seconds apart). Spraying tries a few common passwords across many accounts to stay under per-account lockout limits.
- Known false positives: A shared jump box or NAT address where many real users mistype at once, or a vulnerability scanner you run yourself. Allowlist known scanners.
- Parameters used: `min_users=6`, `gap_sec=900`
