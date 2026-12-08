# ALERT-0015: SSH brute force from a single source (R001)

| Field | Value |
|---|---|
| Severity | **MEDIUM** |
| Disposition | **INVESTIGATE** |
| MITRE ATT&CK | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) (Credential Access) |
| Source IP | `10.0.5.11` (internal) |
| User(s) | monitor |
| Host(s) | app01 |
| Window | 2026-11-11 10:03:00 to 2026-11-11 10:06:55 (3m 55s) |
| Events in alert | 14 |

## What happened

An internal source 10.0.5.11 failed to log in 14 times over 3m 55s against 1 username(s) (0 attempts used usernames that do not exist on the host).

## Enrichment

- Source seen in this log from 2026-11-02 00:03:58 to 2026-11-15 23:04:22: 14 failed and 336 successful logins in total.
- **Successful logins from this source (during or within 24h after):** monitor on app01 at 2026-11-11 11:01:26 (publickey), monitor on app01 at 2026-11-11 12:03:35 (publickey), monitor on app01 at 2026-11-11 13:03:48 (publickey), monitor on app01 at 2026-11-11 14:01:03 (publickey), monitor on app01 at 2026-11-11 15:01:12 (publickey)
- Failures from this source in the alert window (+1h before): 14 against 1 username(s), 0 for usernames that do not exist.
- Account `monitor` before this alert: 227 successful logins from 1 source(s); 34% of them at night (22:00-06:00).
- Related alerts on the same source (within 1h): ALERT-0016.

## Timeline (evidence from the log, with line numbers)

```text
  4602: Nov 11 10:03:00 app01 sshd[32504]: Failed publickey for monitor from 10.0.5.11 port 54841 ssh2
  4607: Nov 11 10:03:21 app01 sshd[32533]: Failed publickey for monitor from 10.0.5.11 port 64654 ssh2
  4608: Nov 11 10:03:35 app01 sshd[32567]: Failed publickey for monitor from 10.0.5.11 port 38193 ssh2
  4610: Nov 11 10:03:45 app01 sshd[32574]: Failed publickey for monitor from 10.0.5.11 port 46511 ssh2
  4611: Nov 11 10:04:06 app01 sshd[32581]: Failed publickey for monitor from 10.0.5.11 port 43112 ssh2
  4612: Nov 11 10:04:26 app01 sshd[32592]: Failed publickey for monitor from 10.0.5.11 port 48551 ssh2
   ...  (4 more evidence lines)
  4618: Nov 11 10:06:08 app01 sshd[32698]: Failed publickey for monitor from 10.0.5.11 port 53777 ssh2
  4620: Nov 11 10:06:28 app01 sshd[32723]: Failed publickey for monitor from 10.0.5.11 port 61599 ssh2
  4622: Nov 11 10:06:41 app01 sshd[32753]: Failed publickey for monitor from 10.0.5.11 port 45202 ssh2
  4624: Nov 11 10:06:55 app01 sshd[32761]: Failed publickey for monitor from 10.0.5.11 port 59068 ssh2
```

## Disposition

**INVESTIGATE**: Internal source; the only successful logins from it are by accounts that normally use it. Likely a misconfigured service.

## Recommended next steps

1. Identify the system that owns the internal IP (asset inventory / DHCP logs).
2. Contact the service owner; check for an expired key, rotated password or broken config.
3. If nobody owns the activity, escalate as possible lateral movement.

## Rule notes

- What it detects: One source IP fails to log in at least 10 times inside any 300-second window, against at most 3 usernames (password guessing, not spraying). Failures separated by more than 600 seconds start a new burst, so one long attack becomes one alert instead of hundreds.
- Known false positives: A service account with a broken key or an old saved password retrying in a loop. Usually an internal source; check with the service owner.
- Parameters used: `threshold=10`, `window_sec=300`, `gap_sec=600`, `max_users=3`
