# ALERT-0005: Successful login after repeated failures (R003)

| Field | Value |
|---|---|
| Severity | **HIGH** |
| Disposition | **ESCALATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access / Initial Access) |
| Source IP | `203.0.113.36` (external) |
| User(s) | noah |
| Host(s) | bastion01 |
| Window | 2026-11-09 20:54:26 to 2026-11-09 20:57:38 (3m 12s) |
| Events in alert | 50 |

## What happened

203.0.113.36 (external) failed 50 times, then logged in successfully as 'noah' on bastion01.

## Enrichment

- Source seen in this log from 2026-11-09 20:54:26 to 2026-11-09 20:57:38: 50 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** noah on bastion01 at 2026-11-09 20:57:38 (password)
- Failures from this source in the alert window (+1h before): 50 against 1 username(s), 0 for usernames that do not exist.
- Account `noah` before this alert: 8 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0004, ALERT-0007.

## Timeline (evidence from the log, with line numbers)

```text
  3684: Nov  9 20:54:26 bastion01 sshd[48643]: Failed password for noah from 203.0.113.36 port 53470 ssh2
  3686: Nov  9 20:54:31 bastion01 sshd[48655]: Failed password for noah from 203.0.113.36 port 63800 ssh2
  3688: Nov  9 20:54:33 bastion01 sshd[48658]: Failed password for noah from 203.0.113.36 port 49046 ssh2
  3690: Nov  9 20:54:36 bastion01 sshd[48668]: Failed password for noah from 203.0.113.36 port 32993 ssh2
  3692: Nov  9 20:54:38 bastion01 sshd[48703]: Failed password for noah from 203.0.113.36 port 54000 ssh2
  3693: Nov  9 20:54:42 bastion01 sshd[48715]: Failed password for noah from 203.0.113.36 port 42619 ssh2
   ...  (42 more evidence lines)
  3756: Nov  9 20:57:34 bastion01 sshd[49707]: Failed password for noah from 203.0.113.36 port 43901 ssh2
  3757: Nov  9 20:57:36 bastion01 sshd[49746]: Failed password for noah from 203.0.113.36 port 34515 ssh2
  3758: Nov  9 20:57:38 bastion01 sshd[49786]: Accepted password for noah from 203.0.113.36 port 38889 ssh2
  3759: Nov  9 20:57:38 bastion01 sshd[49786]: pam_unix(sshd:session): session opened for user noah(uid=1014) by (uid=0)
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
