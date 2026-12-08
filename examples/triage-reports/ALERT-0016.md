# ALERT-0016: Successful login after repeated failures (R003)

| Field | Value |
|---|---|
| Severity | **HIGH** |
| Disposition | **INVESTIGATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access / Initial Access) |
| Source IP | `10.0.5.11` (internal) |
| User(s) | monitor |
| Host(s) | app01 |
| Window | 2026-11-11 10:03:00 to 2026-11-11 11:01:26 (58m 26s) |
| Events in alert | 14 |

## What happened

10.0.5.11 (internal) failed 14 times, then logged in successfully as 'monitor' on app01.

## Enrichment

- Source seen in this log from 2026-11-02 00:03:58 to 2026-11-15 23:04:22: 14 failed and 336 successful logins in total.
- **Successful logins from this source (during or within 24h after):** monitor on app01 at 2026-11-11 11:01:26 (publickey), monitor on app01 at 2026-11-11 12:03:35 (publickey), monitor on app01 at 2026-11-11 13:03:48 (publickey), monitor on app01 at 2026-11-11 14:01:03 (publickey), monitor on app01 at 2026-11-11 15:01:12 (publickey)
- Failures from this source in the alert window (+1h before): 14 against 1 username(s), 0 for usernames that do not exist.
- Account `monitor` before this alert: 227 successful logins from 1 source(s); 34% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0015.

## Timeline (evidence from the log, with line numbers)

```text
  4602: Nov 11 10:03:00 app01 sshd[32504]: Failed publickey for monitor from 10.0.5.11 port 54841 ssh2
  4607: Nov 11 10:03:21 app01 sshd[32533]: Failed publickey for monitor from 10.0.5.11 port 64654 ssh2
  4608: Nov 11 10:03:35 app01 sshd[32567]: Failed publickey for monitor from 10.0.5.11 port 38193 ssh2
  4610: Nov 11 10:03:45 app01 sshd[32574]: Failed publickey for monitor from 10.0.5.11 port 46511 ssh2
  4611: Nov 11 10:04:06 app01 sshd[32581]: Failed publickey for monitor from 10.0.5.11 port 43112 ssh2
  4612: Nov 11 10:04:26 app01 sshd[32592]: Failed publickey for monitor from 10.0.5.11 port 48551 ssh2
   ...  (6 more evidence lines)
  4622: Nov 11 10:06:41 app01 sshd[32753]: Failed publickey for monitor from 10.0.5.11 port 45202 ssh2
  4624: Nov 11 10:06:55 app01 sshd[32761]: Failed publickey for monitor from 10.0.5.11 port 59068 ssh2
  4661: Nov 11 11:01:26 app01 sshd[14840]: Accepted publickey for monitor from 10.0.5.11 port 41743 ssh2: ED25519 SHA256:68mkRqi7eJja+po1pjMZGGWknEh6UMwM+BRxE/9L/6a
  4662: Nov 11 11:01:26 app01 sshd[14840]: pam_unix(sshd:session): session opened for user monitor(uid=992) by (uid=0)
```

## Disposition

**INVESTIGATE**: Failures then success, but from an internal address this account has always used: looks like a service retrying after a config or key problem. Confirm with the owner before closing.

## Recommended next steps

1. Identify the system that owns the internal IP (asset inventory / DHCP logs).
2. Contact the service owner; check for an expired key, rotated password or broken config.
3. If nobody owns the activity, escalate as possible lateral movement.

## Rule notes

- What it detects: A login succeeds from a source IP that had at least 5 failed logins in the 3600 seconds before it. This is the "the guessing worked" rule and the most important one to triage fast.
- Known false positives: A real user who forgot a new password and got it right on the 6th try. Check the source against the user's known locations and ask them.
- Parameters used: `min_failures=5`, `lookback_sec=3600`
