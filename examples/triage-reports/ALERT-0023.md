# ALERT-0023: Successful login after repeated failures (R003)

| Field | Value |
|---|---|
| Severity | **HIGH** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access / Initial Access) |
| Source IP | `100.64.11.52` (external) |
| User(s) | kim |
| Host(s) | bastion01 |
| Window | 2026-11-12 09:12:00 to 2026-11-12 09:13:51 (1m 51s) |
| Events in alert | 6 |

## What happened

100.64.11.52 (external) failed 6 times, then logged in successfully as 'kim' on bastion01.

## Enrichment

- Source seen in this log from 2026-11-03 10:04:00 to 2026-11-13 14:33:59: 6 failed and 6 successful logins in total.
- **Successful logins from this source (during or within 24h after):** kim on bastion01 at 2026-11-12 09:13:51 (password)
- Failures from this source in the alert window (+1h before): 6 against 1 username(s), 0 for usernames that do not exist.
- Account `kim` before this alert: 17 successful logins from 3 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  5422: Nov 12 09:12:00 bastion01 sshd[32772]: Failed password for kim from 100.64.11.52 port 49109 ssh2
  5423: Nov 12 09:12:17 bastion01 sshd[32812]: Failed password for kim from 100.64.11.52 port 58035 ssh2
  5424: Nov 12 09:12:41 bastion01 sshd[32842]: Failed password for kim from 100.64.11.52 port 34616 ssh2
  5425: Nov 12 09:13:00 bastion01 sshd[32850]: Failed password for kim from 100.64.11.52 port 53624 ssh2
  5427: Nov 12 09:13:15 bastion01 sshd[32883]: Failed password for kim from 100.64.11.52 port 62176 ssh2
  5428: Nov 12 09:13:43 bastion01 sshd[32910]: Failed password for kim from 100.64.11.52 port 39101 ssh2
  5430: Nov 12 09:13:51 bastion01 sshd[32932]: Accepted password for kim from 100.64.11.52 port 62270 ssh2
  5431: Nov 12 09:13:51 bastion01 sshd[32932]: pam_unix(sshd:session): session opened for user kim(uid=1011) by (uid=0)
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
