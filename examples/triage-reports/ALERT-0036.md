# ALERT-0036: Successful login after repeated failures (R003)

| Field | Value |
|---|---|
| Severity | **HIGH** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access / Initial Access) |
| Source IP | `192.0.2.1` (external) |
| User(s) | carol |
| Host(s) | bastion01 |
| Window | 2026-11-14 22:37:48 to 2026-11-14 22:41:47 (3m 59s) |
| Events in alert | 62 |

## What happened

192.0.2.1 (external) failed 62 times, then logged in successfully as 'carol' on bastion01.

## Enrichment

- Source seen in this log from 2026-11-14 22:37:48 to 2026-11-14 22:41:47: 62 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** carol on bastion01 at 2026-11-14 22:41:47 (password)
- Failures from this source in the alert window (+1h before): 62 against 1 username(s), 0 for usernames that do not exist.
- Account `carol` before this alert: 22 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0035, ALERT-0037, ALERT-0038.

## Timeline (evidence from the log, with line numbers)

```text
  7489: Nov 14 22:37:48 bastion01 sshd[49789]: Failed password for carol from 192.0.2.1 port 44285 ssh2
  7490: Nov 14 22:37:52 bastion01 sshd[49817]: Failed password for carol from 192.0.2.1 port 63180 ssh2
  7492: Nov 14 22:37:58 bastion01 sshd[49854]: Failed password for carol from 192.0.2.1 port 57304 ssh2
  7494: Nov 14 22:38:01 bastion01 sshd[49871]: Failed password for carol from 192.0.2.1 port 39688 ssh2
  7496: Nov 14 22:38:03 bastion01 sshd[49895]: Failed password for carol from 192.0.2.1 port 33189 ssh2
  7497: Nov 14 22:38:09 bastion01 sshd[49933]: Failed password for carol from 192.0.2.1 port 52757 ssh2
   ...  (54 more evidence lines)
  7579: Nov 14 22:41:36 bastion01 sshd[51098]: Failed password for carol from 192.0.2.1 port 56857 ssh2
  7581: Nov 14 22:41:42 bastion01 sshd[51125]: Failed password for carol from 192.0.2.1 port 34217 ssh2
  7583: Nov 14 22:41:47 bastion01 sshd[51158]: Accepted password for carol from 192.0.2.1 port 61787 ssh2
  7584: Nov 14 22:41:47 bastion01 sshd[51158]: pam_unix(sshd:session): session opened for user carol(uid=1003) by (uid=0)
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
