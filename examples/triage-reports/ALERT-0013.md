# ALERT-0013: Successful login after repeated failures (R003)

| Field | Value |
|---|---|
| Severity | **HIGH** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access / Initial Access) |
| Source IP | `203.0.113.45` (external) |
| User(s) | erin |
| Host(s) | bastion01 |
| Window | 2026-11-11 06:54:21 to 2026-11-11 06:58:18 (3m 57s) |
| Events in alert | 65 |

## What happened

203.0.113.45 (external) failed 65 times, then logged in successfully as 'erin' on bastion01.

## Enrichment

- Source seen in this log from 2026-11-11 06:54:21 to 2026-11-11 06:58:18: 65 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** erin on bastion01 at 2026-11-11 06:58:18 (password)
- Failures from this source in the alert window (+1h before): 65 against 1 username(s), 0 for usernames that do not exist.
- Account `erin` before this alert: 11 successful logins from 3 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0012, ALERT-0014.

## Timeline (evidence from the log, with line numbers)

```text
  4431: Nov 11 06:54:21 bastion01 sshd[47378]: Failed password for erin from 203.0.113.45 port 39558 ssh2
  4432: Nov 11 06:54:26 bastion01 sshd[47411]: Failed password for erin from 203.0.113.45 port 53868 ssh2
  4433: Nov 11 06:54:30 bastion01 sshd[47451]: Failed password for erin from 203.0.113.45 port 35379 ssh2
  4434: Nov 11 06:54:36 bastion01 sshd[47453]: Failed password for erin from 203.0.113.45 port 43920 ssh2
  4436: Nov 11 06:54:42 bastion01 sshd[47471]: Failed password for erin from 203.0.113.45 port 43918 ssh2
  4437: Nov 11 06:54:46 bastion01 sshd[47508]: Failed password for erin from 203.0.113.45 port 44091 ssh2
   ...  (57 more evidence lines)
  4525: Nov 11 06:58:10 bastion01 sshd[48608]: Failed password for erin from 203.0.113.45 port 61112 ssh2
  4526: Nov 11 06:58:12 bastion01 sshd[48625]: Failed password for erin from 203.0.113.45 port 39577 ssh2
  4527: Nov 11 06:58:18 bastion01 sshd[48642]: Accepted password for erin from 203.0.113.45 port 36433 ssh2
  4528: Nov 11 06:58:18 bastion01 sshd[48642]: pam_unix(sshd:session): session opened for user erin(uid=1005) by (uid=0)
```

## Disposition

**ESCALATE**: A login succeeded from the same source right after repeated failures, so the guessing may have worked.

## Recommended next steps

1. Hand off to Tier 2 / incident response with this report attached.
2. Disable or lock the affected account(s) and force a password reset; revoke SSH keys.
3. Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.
4. Block the source IP at the firewall and search other hosts' logs for it.

## Rule notes

- What it detects: A login succeeds from a source IP that had at least 5 failed logins in the 3600 seconds before it. This is the "the guessing worked" rule and the most important one to triage fast.
- Known false positives: A real user who forgot a new password and got it right on the 6th try. Check the source against the user's known locations and ask them.
- Parameters used: `min_failures=5`, `lookback_sec=3600`
