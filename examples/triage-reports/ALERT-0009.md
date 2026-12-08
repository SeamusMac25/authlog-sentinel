# ALERT-0009: Login from a new external source for this user (R004)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **VERIFY WITH USER** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `100.64.11.185` (external) |
| User(s) | kim |
| Host(s) | app01 |
| Window | 2026-11-10 09:50:46 to 2026-11-10 09:50:46 (0s) |
| Events in alert | 1 |

## What happened

'kim' logged in to app01 from 100.64.11.185, an external address this account had never used before.

## Enrichment

- Source seen in this log from 2026-11-10 09:50:46 to 2026-11-10 09:50:46: 0 failed and 1 successful logins in total.
- **Successful logins from this source (during or within 24h after):** kim on app01 at 2026-11-10 09:50:46 (password)
- Account `kim` before this alert: 11 successful logins from 2 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  3991: Nov 10 09:50:46 app01 sshd[5985]: Accepted password for kim from 100.64.11.185 port 42247 ssh2
  3992: Nov 10 09:50:46 app01 sshd[5985]: pam_unix(sshd:session): session opened for user kim(uid=1011) by (uid=0)
```

## Disposition

**VERIFY WITH USER**: Valid credentials were used in an unusual way, but nothing else is suspicious yet. Confirm with the account owner.

## Recommended next steps

1. Contact the user through a known channel (not email from the session) and ask whether this login was them.
2. If yes: note the reason (travel, new ISP) and close as benign.
3. If no or no answer: treat as compromised and escalate.

## Rule notes

- What it detects: A successful login from an external IP this user has never logged in from before. The first 604800 seconds of the log (7 days) is a learning period that builds each user's baseline and raises no alerts.
- Known false positives: Travel, a new home ISP address, or a phone hotspot. Expect these; the triage step is to confirm with the user, not to escalate straight away.
- Parameters used: `learning_sec=604800`
