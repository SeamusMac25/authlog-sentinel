# ALERT-0024: Password spray from a single source (R002)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **CLOSE** |
| MITRE ATT&CK | [T1110.003 Brute Force: Password Spraying](https://attack.mitre.org/techniques/T1110/003/) (Credential Access) |
| Source IP | `192.0.2.204` (external) |
| User(s) | tom,olga,bob,ivan,frank,user,raj,hadoop,liam,judy,oracle,support,test,pat,alice,noah,quinn,dev,maya,mysql |
| Host(s) | bastion01 |
| Window | 2026-11-12 22:31:57 to 2026-11-12 22:50:24 (18m 27s) |
| Events in alert | 27 |

## What happened

An external source 192.0.2.204 failed to log in 27 times over 18m 27s against 20 username(s) (10 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-12 22:31:57 to 2026-11-12 22:50:24: 27 failed and 0 successful logins in total.
- No successful login from this source during or within 24h after the alert.
- Failures from this source in the alert window (+1h before): 27 against 20 username(s), 10 for usernames that do not exist.
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  5806: Nov 12 22:31:57 bastion01 sshd[45509]: Failed password for tom from 192.0.2.204 port 50222 ssh2
  5808: Nov 12 22:32:46 bastion01 sshd[45525]: Failed password for olga from 192.0.2.204 port 63984 ssh2
  5809: Nov 12 22:33:09 bastion01 sshd[45560]: Failed password for olga from 192.0.2.204 port 39735 ssh2
  5811: Nov 12 22:34:03 bastion01 sshd[45600]: Failed password for bob from 192.0.2.204 port 35864 ssh2
  5812: Nov 12 22:34:26 bastion01 sshd[45627]: Failed password for ivan from 192.0.2.204 port 40954 ssh2
  5814: Nov 12 22:35:05 bastion01 sshd[45660]: Failed password for frank from 192.0.2.204 port 33238 ssh2
   ...  (27 more evidence lines)
  5859: Nov 12 22:49:13 bastion01 sshd[45981]: Failed password for maya from 192.0.2.204 port 52953 ssh2
  5860: Nov 12 22:50:02 bastion01 sshd[46011]: Failed password for maya from 192.0.2.204 port 56321 ssh2
  5862: Nov 12 22:50:22 bastion01 sshd[46036]: Invalid user mysql from 192.0.2.204 port 47234
  5863: Nov 12 22:50:24 bastion01 sshd[46036]: Failed password for invalid user mysql from 192.0.2.204 port 47234 ssh2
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
