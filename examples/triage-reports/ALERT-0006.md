# ALERT-0006: Password spray from a single source (R002)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) (Credential Access) |
| Source IP | `198.51.100.129` (external) |
| User(s) | oracle,heidi,alice,pi,frank,bob,maya,root,mysql,erin,olga,support,guest,user,admin,test,git,kim,pat,judy,liam,ivan,grace,carol,dave |
| Host(s) | bastion01 |
| Window | 2026-11-09 20:56:50 to 2026-11-09 21:14:24 (17m 34s) |
| Events in alert | 28 |

## What happened

An external source 198.51.100.129 failed to log in 28 times over 17m 34s against 25 username(s) (10 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-09 20:56:48 to 2026-11-09 21:14:24: 28 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 28 against 25 username(s), 10 for usernames that do not exist.
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  3741: Nov  9 20:56:50 bastion01 sshd[46484]: Failed password for invalid user oracle from 198.51.100.129 port 43706 ssh2
  3750: Nov  9 20:57:19 bastion01 sshd[46501]: Failed password for heidi from 198.51.100.129 port 33932 ssh2
  3760: Nov  9 20:58:02 bastion01 sshd[46504]: Failed password for alice from 198.51.100.129 port 57797 ssh2
  3762: Nov  9 20:58:29 bastion01 sshd[46544]: Invalid user pi from 198.51.100.129 port 33325
  3763: Nov  9 20:58:30 bastion01 sshd[46544]: Failed password for invalid user pi from 198.51.100.129 port 33325 ssh2
  3765: Nov  9 20:59:23 bastion01 sshd[46575]: Failed password for frank from 198.51.100.129 port 44688 ssh2
   ...  (27 more evidence lines)
  3815: Nov  9 21:12:39 bastion01 sshd[46922]: Failed password for ivan from 198.51.100.129 port 50914 ssh2
  3817: Nov  9 21:13:16 bastion01 sshd[46931]: Failed password for grace from 198.51.100.129 port 53608 ssh2
  3819: Nov  9 21:13:55 bastion01 sshd[46941]: Failed password for carol from 198.51.100.129 port 41328 ssh2
  3820: Nov  9 21:14:24 bastion01 sshd[46960]: Failed password for dave from 198.51.100.129 port 40627 ssh2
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
