# AuthLog Sentinel

[![tests](https://github.com/SeamusMac25/authlog-sentinel/actions/workflows/tests.yml/badge.svg)](https://github.com/SeamusMac25/authlog-sentinel/actions/workflows/tests.yml)

**Detection rules for Linux SSH logins, written in SQL, tested against attacks with known answers, and turned into analyst triage reports.**

AuthLog Sentinel reads an OpenSSH `auth.log` and loads it into SQLite. It then runs seven detection rules written as plain SQL, each mapped to MITRE ATT&CK. Every alert becomes a triage report of the kind a SOC analyst would hand to the next shift: what happened, enrichment, the evidence lines from the log, a disposition (escalate / verify / investigate / close), and next steps.

To show that the rules work, and not just claim it, the project includes a seeded generator. It produces two weeks of realistic synthetic SSH traffic with 19 labeled attacks mixed in, so precision and recall are measured against ground truth.

Built with AI agents directed by Seamus McNamara.

Python 3.10+ and SQLite only, with no third-party runtime dependencies (pytest is used for the tests).

---

## Why this matters to a SOC

- **Detections are the job.** Tier 1 analysts spend their day on alerts like "many failed logins" and "login from a new place". These rules show how those alerts are built, tuned and documented, not just that they exist.
- **Measured, not guessed.** Every rule is scored against injected attacks with known labels. The README reports the false positives and the attack it misses, along with the hits.
- **Alert to disposition.** The triage step decides from the log evidence alone, without looking at the labels. The results then check those decisions against the truth. In this run every attack where the attacker really logged in was escalated, and no successful attack was closed.
- **Tuning is shown with data.** A sweep over 20 random seeds and threshold experiments show the precision and recall trade-off of each knob.

## How it works

```text
 generator.py              parser.py + db.py            rules/*.sql (engine.py)       triage.py                 evaluate.py
 ┌───────────────┐        ┌──────────────────┐         ┌─────────────────────┐       ┌──────────────────┐      ┌───────────────────┐
 │ synthetic     │ auth   │ regex-parse sshd │ SQLite  │ 7 SQL detections,   │alerts │ enrich, evidence │      │ alerts vs labels: │
 │ auth.log +    │──.log─▶│ lines into an    │────────▶│ tunable :params,    │──────▶│ timeline, decide │─────▶│ TP / FP, precision│
 │ labels.json   │        │ events table     │         │ ATT&CK mapped       │       │ disposition      │      │ recall, coverage  │
 └───────────────┘        └──────────────────┘         └─────────────────────┘       └──────────────────┘      └───────────────────┘
      (seeded)            raw lines kept for evidence       window functions          Markdown per alert       labels never seen by triage
```

1. **Generate** (`generator.py`). Two weeks of activity on three hosts: 20 fictional employees working weekdays from office or home, three service accounts (backup, deploy, monitor), two on-call admins, and low-volume internet scanner noise. Then 19 attacks are injected and written to `labels.json` with their IPs, time span, ATT&CK technique and the rules that should catch them. It also adds benign events that are known to be tricky: a service with a broken key, a user who forgot a reset password, staff logging in from hotels, and one late-night worker.
2. **Parse and load** (`parser.py`, `db.py`). Regular expressions turn sshd lines (classic syslog or ISO-8601 timestamps, with Dec-to-Jan year rollover) into rows in an `events` table. Every raw line is kept, so alerts can quote the exact evidence with line numbers.
3. **Detect** (`rules/*.sql`, `engine.py`). Each rule is a `.sql` file with a metadata header (ID, ATT&CK technique, severity, parameters, false-positive notes). The rules use SQLite window functions (`COUNT(*) OVER (... RANGE BETWEEN :window_sec PRECEDING ...)`) for sliding windows, and a gaps-and-islands pattern to turn a 200-attempt attack into one alert instead of 200.
4. **Triage** (`triage.py`). Each alert is enriched: has this source ever logged in successfully, how many usernames were tried and how many don't exist, what this account's normal history looks like, and which other alerts hit the same source. A disposition rule then picks ESCALATE / VERIFY WITH USER / INVESTIGATE / CLOSE and writes a Markdown report.
5. **Evaluate** (`evaluate.py`). Alerts are matched to labels by source IP and time overlap to get per-rule precision and recall, per-attack coverage, and a check of triage decisions against the truth.

## Detection rules

| ID | Rule | ATT&CK | Severity | Default logic (all tunable) |
|---|---|---|---|---|
| R001 | SSH brute force from a single source | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) Password Guessing | medium | ≥10 failures in any 5 min from one IP, ≤3 usernames |
| R002 | Password spray from a single source | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) Password Spraying | medium | one IP fails against ≥6 usernames in one burst |
| R003 | Successful login after repeated failures | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | high | success from an IP with ≥5 failures in the hour before |
| R004 | Login from a new external source for this user | [T1078](https://attack.mitre.org/techniques/T1078/) Valid Accounts | low | first success for this user from this external IP, after a 7-day learning period |
| R005 | Off-hours login unusual for this user | [T1078](https://attack.mitre.org/techniques/T1078/) | low | success 22:00-06:00 by a user with ≥10 earlier logins, <5% of them at night |
| R006 | Low-and-slow brute force | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | medium | ≥30 failures over ≥1 h from one IP that never reach R001's speed |
| R007 | Direct remote login as root | [T1078.003](https://attack.mitre.org/techniques/T1078/003/) Local Accounts | high | any successful SSH login as `root` |

Example rule (`authlog_sentinel/rules/R001_ssh_bruteforce.sql`, header trimmed):

```sql
WITH f AS (
    SELECT src_ip, user, host, ts,
           COUNT(*) OVER (PARTITION BY src_ip ORDER BY ts
                          RANGE BETWEEN :window_sec PRECEDING AND CURRENT ROW) AS rolling,
           ts - LAG(ts) OVER (PARTITION BY src_ip ORDER BY ts) AS gap
    FROM events
    WHERE event_type = 'auth_failure' AND src_ip IS NOT NULL
),
bursts AS (
    SELECT *,
           SUM(CASE WHEN gap IS NULL OR gap > :gap_sec THEN 1 ELSE 0 END)
               OVER (PARTITION BY src_ip ORDER BY ts ROWS UNBOUNDED PRECEDING) AS burst
    FROM f
)
SELECT src_ip, GROUP_CONCAT(DISTINCT user) AS users, GROUP_CONCAT(DISTINCT host) AS host,
       MIN(ts) AS start_ts, MAX(ts) AS end_ts, COUNT(*) AS event_count,
       COUNT(DISTINCT user) AS distinct_users, MAX(rolling) AS peak_in_window
FROM bursts
GROUP BY src_ip, burst
HAVING MAX(rolling) >= :threshold AND COUNT(DISTINCT user) <= :max_users;
```

## Quick start

```bash
git clone https://github.com/SeamusMac25/authlog-sentinel.git
cd authlog-sentinel
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -e ".[dev]"

pytest                                   # run the test suite
python -m authlog_sentinel demo          # generate -> detect -> triage -> evaluate
```

`demo` writes `output/demo/results.md`, one triage report per alert in `output/demo/reports/`, `alerts.csv`, and the SQLite database `output/demo/authlog.db`, which you can open with `sqlite3` and query yourself.

Other commands:

```bash
python -m authlog_sentinel generate --out data --seed 7 --days 14      # just the synthetic log + labels
python -m authlog_sentinel detect data/auth.log --reports out/reports  # run on any sshd auth.log
python -m authlog_sentinel evaluate data/auth.log data/labels.json     # score against labels
python -m authlog_sentinel sweep --seeds 1-20                          # robustness across seeds
python -m authlog_sentinel tune --rule R001 --param threshold --values 3,5,10,20,40
python -m authlog_sentinel detect data/auth.log --set R001.threshold=20  # override any rule parameter
```

`detect` works on a real `/var/log/auth.log` (or `journalctl -u ssh -o short-iso` output) from a machine **you own or administer**. It only reads the log file and never contacts any host.

## Results

All numbers below were produced by `python -m authlog_sentinel demo` (seed 42, 14 days) and `sweep` / `tune` on Python 3.13.5, SQLite 3.46.1, Linux x86_64. Full output is in [`examples/`](examples/). `tests/test_end_to_end.py` pins the headline numbers, so they can't drift from the code without a test failing.

**Dataset:** 7,878 log lines → 5,323 parsed sshd events, 19 injected attacks.

### Detection vs ground truth (seed 42)

- Alerts raised: **38** (28 true positive, 10 false positive, alert precision **73.7%**)
- Injected attacks detected by at least one rule: **18 / 19** (94.7%)

| Rule | Name | ATT&CK | Alerts | TP | FP | Precision | Recall (expected attacks caught) |
|---|---|---|---:|---:|---:|---:|---:|
| R001 | SSH brute force from a single source | T1110.001 | 10 | 9 | 1 | 90.0% | 100.0% (9/9) |
| R002 | Password spray from a single source | T1110.003 | 4 | 4 | 0 | 100.0% | 100.0% (4/4) |
| R003 | Successful login after repeated failures | T1110.001 | 5 | 3 | 2 | 60.0% | 100.0% (3/3) |
| R004 | Login from a new external source for this user | T1078 | 11 | 6 | 5 | 54.5% | 100.0% (6/6) |
| R005 | Off-hours login unusual for this user | T1078 | 5 | 3 | 2 | 60.0% | 100.0% (2/2) |
| R006 | Low-and-slow brute force | T1110.001 | 2 | 2 | 0 | 100.0% | 100.0% (2/2) |
| R007 | Direct remote login as root | T1078.003 | 1 | 1 | 0 | 100.0% | 100.0% (1/1) |

What the 10 false positives were (from [`examples/alerts-seed42.csv`](examples/alerts-seed42.csv)):

| Rule | FPs | Cause (benign activity in the generated data) | Triage gave |
|---|---:|---|---|
| R004 | 5 | 3 staff logging in from hotels; 2 users' second home IP first used after the learning week | VERIFY WITH USER (all 5) |
| R001 + R003 | 2 | `monitor` service with a broken key retrying 14 times from its usual internal IP | INVESTIGATE (both) |
| R003 | 1 | user who forgot a freshly reset password and got it right on the 7th try | ESCALATE |
| R005 | 2 | one late-night worker; one on-call admin whose night-time baseline was still thin | VERIFY WITH USER (both) |

### Triage decisions vs ground truth (seed 42)

The triage step never sees `labels.json`. This table compares its decisions with the truth afterwards:

| Disposition | Alerts | On a real attack (TP) | Benign (FP) |
|---|---:|---:|---:|
| ESCALATE | 17 | 16 | 1 |
| VERIFY WITH USER | 7 | 0 | 7 |
| INVESTIGATE | 2 | 0 | 2 |
| CLOSE | 12 | 12 | 0 |

- Attacks where the attacker actually logged in: 6. Escalated by triage: **6 / 6**
- Alerts closed by triage that belonged to a successful attack: **0**
- The 12 CLOSE alerts were all real attacks that failed (no successful login from that source), which is the normal "blocked attempt" close-out.

### Robustness: 20 different seeds

`python -m authlog_sentinel sweep --seeds 1-20` ([full table](examples/sweep-seeds-1-20.md)):

> 20 seeds: alert precision mean 72.2% (min 64.3%, max 79.4%); expected-rule recall mean 99.3% (min 96.3%, max 100.0%)

| Rule | Alerts | TP | FP | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| R001 | 200 | 180 | 20 | 90.0% | 100.0% (180/180) |
| R002 | 80 | 80 | 0 | 100.0% | 100.0% (80/80) |
| R003 | 101 | 60 | 41 | 59.4% | 100.0% (60/60) |
| R004 | 244 | 120 | 124 | 49.2% | 100.0% (120/120) |
| R005 | 74 | 47 | 27 | 63.5% | 90.0% (36/40) |
| R006 | 40 | 40 | 0 | 100.0% | 100.0% (40/40) |
| R007 | 20 | 20 | 0 | 100.0% | 100.0% (20/20) |

R005 missed 4 of 40 night-time logins with stolen credentials. Looking at those 4 runs, 3 targeted accounts had only 8-9 earlier logins (under the `min_history = 10` requirement). In the fourth, an earlier attacker login on the same account had already pushed its night ratio to 5.9%, which is baseline poisoning. R004 still caught all 4, so none of those attacks went undetected.

### Tuning: R001 threshold (20 seeds)

[`examples/tuning.md`](examples/tuning.md)

| threshold | Alerts | TP | FP | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 3 | 2556 | 215 | 2341 | 8.4% | 100.0% (180/180) |
| 5 | 220 | 180 | 40 | 81.8% | 100.0% (180/180) |
| **10 (default)** | 200 | 180 | 20 | 90.0% | 100.0% (180/180) |
| 20 | 180 | 180 | 0 | 100.0% | 100.0% (180/180) |
| 40 | 166 | 166 | 0 | 100.0% | 92.2% (166/180) |

At 3, normal typos and scanner noise flood the queue. At 40, smaller attacks slip through. Threshold 20 looks perfect here, but only because the generator's brute-force attacks always make 30+ attempts and the noisy service made 14. The default stays at 10 because a real attacker could stop at 15. Tuning against your own synthetic data can overfit.

### Run time (seed 42 demo)

| Step | Seconds |
|---|---:|
| generate synthetic log | 0.058 |
| parse and load | 0.102 |
| detect all rules | 0.025 |
| triage reports | 0.027 |
| **total** | **0.212** |

### Test suite

```text
$ pytest -q
..................................................                       [100%]
50 passed in 0.74s
```

Tests cover the parser (both timestamp formats, year rollover, invalid users), generator determinism and **privacy guards** (every IP in the output must be in a private/reserved range, every username must be fictional, no `@` anywhere), positive and negative cases for every rule, rule-engine metadata checks (every `:param` used in SQL is declared), evaluation math, triage dispositions, and the end-to-end headline numbers.

## Sample triage report

From [`examples/triage-reports/ALERT-0013.md`](examples/triage-reports/ALERT-0013.md), a brute force that worked:

~~~markdown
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
   ...  (57 more evidence lines)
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
~~~

(Rule notes and some evidence lines trimmed for the README; everything else is verbatim. The full report is in `examples/`, and the triage queue index is [`examples/triage-reports/README.md`](examples/triage-reports/README.md).)

## What it misses (on purpose, and honestly)

- **Distributed spraying (ATK-018, missed).** 30 IPs making 1-2 guesses each slip under every per-IP rule. Catching it needs a per-account view, such as failures against one account from many IPs, or a site-wide failure-rate baseline. That's the next rule to write.
- **Synthetic data.** The generator was written alongside the rules, so the numbers show the rules work as designed on realistic-looking traffic. They don't show how the rules would do on a real network. Running on a real server's logs would add noise the generator doesn't model.
- **SSH only.** No sudo, PAM-only, VPN or Windows logon events yet.
- **Batch, not streaming.** Rules run over the whole file. A SIEM would run them on a schedule over a sliding time range.
- **Time zone.** Timestamps are used as the log's local wall-clock time. Off-hours logic assumes the server's zone matches the users'.

## Project layout

```text
authlog_sentinel/
  generator.py      seeded synthetic auth.log + labels.json
  parser.py         sshd line parser (classic syslog + ISO-8601)
  schema.sql        SQLite tables: raw_lines, events, alerts
  db.py             load parsed lines into SQLite
  engine.py         load .sql rules, bind parameters, store alerts
  rules/R00*.sql    the seven detection rules
  triage.py         enrichment, disposition, Markdown triage reports
  evaluate.py       precision/recall vs ground truth
  cli.py            generate | detect | evaluate | demo | sweep | tune
tests/              pytest suite (50 tests)
examples/           real output from the commands above
```

## Data and privacy

- All data is **synthetic** and generated with a fixed seed, so the same seed always gives the same log.
- Usernames are fictional. Internal addresses are in `10.0.0.0/8`, "home" addresses in `100.64.0.0/10` ([RFC 6598](https://www.rfc-editor.org/rfc/rfc6598) shared space), and attacker, scanner and hotel addresses in the [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) documentation ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`. None of these route to a real person or system, and a test enforces this.
- No real log data is included. Public research datasets such as [Loghub](https://github.com/logpai/loghub)'s OpenSSH log were deliberately not used, because they are unsanitized real traffic.
- This is a **defensive, read-only analysis tool**. The "attacks" are text lines written to a file. Nothing in this repo connects to or attempts to log in to any system.

## References and credits

- [MITRE ATT&CK®](https://attack.mitre.org/): technique IDs T1110.001, T1110.003, T1078, T1078.003. ATT&CK is a registered trademark of The MITRE Corporation.
- [OpenSSH](https://www.openssh.com/) sshd log message formats, as seen in `auth.log` on Debian/Ubuntu.
- [SQLite](https://www.sqlite.org/) and its [window functions](https://www.sqlite.org/windowfunctions.html), via Python's built-in `sqlite3` module.
- [pytest](https://docs.pytest.org/) for the test suite.
- RFC 5737 and RFC 6598 for safe example IP ranges.

## License

MIT, see [LICENSE](LICENSE).
