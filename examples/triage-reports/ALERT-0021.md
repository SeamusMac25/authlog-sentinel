# ALERT-0021: Password spray from a single source (R002)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) (Credential Access) |
| Source IP | `192.0.2.166` (external) |
| User(s) | ivan,ubuntu,hadoop,alice,postgres,ftpuser,erin,dave,git,heidi,grace,tom,oracle,judy,root |
| Host(s) | bastion01 |
| Window | 2026-11-12 05:37:17 to 2026-11-12 05:50:53 (13m 36s) |
| Events in alert | 21 |

## What happened

An external source 192.0.2.166 failed to log in 21 times over 13m 36s against 15 username(s) (10 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-12 05:37:17 to 2026-11-12 05:50:53: 21 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 21 against 15 username(s), 10 for usernames that do not exist.
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  5265: Nov 12 05:37:17 bastion01 sshd[46987]: Failed password for ivan from 192.0.2.166 port 56860 ssh2
  5267: Nov 12 05:37:55 bastion01 sshd[46991]: Failed password for ivan from 192.0.2.166 port 62246 ssh2
  5268: Nov 12 05:38:53 bastion01 sshd[47021]: Invalid user ubuntu from 192.0.2.166 port 51774
  5269: Nov 12 05:38:55 bastion01 sshd[47021]: Failed password for invalid user ubuntu from 192.0.2.166 port 51774 ssh2
  5271: Nov 12 05:39:32 bastion01 sshd[47022]: Invalid user ubuntu from 192.0.2.166 port 50850
  5272: Nov 12 05:39:33 bastion01 sshd[47022]: Failed password for invalid user ubuntu from 192.0.2.166 port 50850 ssh2
   ...  (21 more evidence lines)
  5306: Nov 12 05:49:11 bastion01 sshd[47332]: Invalid user oracle from 192.0.2.166 port 51618
  5307: Nov 12 05:49:12 bastion01 sshd[47332]: Failed password for invalid user oracle from 192.0.2.166 port 51618 ssh2
  5308: Nov 12 05:49:54 bastion01 sshd[47350]: Failed password for judy from 192.0.2.166 port 46366 ssh2
  5309: Nov 12 05:50:53 bastion01 sshd[47363]: Failed password for root from 192.0.2.166 port 53828 ssh2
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
