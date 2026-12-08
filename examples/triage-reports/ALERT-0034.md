# ALERT-0034: Login from a new external source for this user (R004)

| Field | Value |
|---|---|
| Severity | **LOW** |
| Disposition | **VERIFY WITH USER** |
| MITRE ATT&CK | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) (Initial Access) |
| Source IP | `203.0.113.5` (external) |
| User(s) | noah |
| Host(s) | bastion01 |
| Window | 2026-11-14 08:14:00 to 2026-11-14 08:14:00 (0s) |
| Events in alert | 1 |

## What happened

'noah' logged in to bastion01 from 203.0.113.5, an external address this account had never used before.

## Enrichment

- Source seen in this log from 2026-11-14 08:14:00 to 2026-11-14 14:56:00: 0 failed and 3 successful logins in total.
- **Successful logins from this source (during or within 24h after):** noah on bastion01 at 2026-11-14 08:14:00 (publickey), noah on bastion01 at 2026-11-14 11:53:00 (publickey), noah on bastion01 at 2026-11-14 14:56:00 (publickey)
- Account `noah` before this alert: 17 successful logins from 3 source(s); 0% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): none.

## Timeline (evidence from the log, with line numbers)

```text
  7161: Nov 14 08:14:00 bastion01 sshd[33017]: Accepted publickey for noah from 203.0.113.5 port 49581 ssh2: ED25519 SHA256:+N85tGB6SZY3w5GxDbe4iPG+QTcoyBX5tliPW5iJcux
  7162: Nov 14 08:14:00 bastion01 sshd[33017]: pam_unix(sshd:session): session opened for user noah(uid=1014) by (uid=0)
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
