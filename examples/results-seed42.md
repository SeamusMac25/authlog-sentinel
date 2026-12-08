# AuthLog Sentinel demo results (seed 42, 14 days)

- Log lines: 7878, parsed sshd events: 5323, injected attacks: 19
- Environment: Python 3.13.5, SQLite 3.46.1, Linux x86_64

## Detection results vs injected ground truth

- Alerts raised: **38** (28 true positive, 10 false positive, alert precision 73.7%)
- Injected attacks detected by at least one rule: **18 / 19** (94.7%)

### Per rule

| Rule | Name | ATT&CK | Alerts | TP | FP | Precision | Recall (expected attacks caught) |
|---|---|---|---:|---:|---:|---:|---:|
| R001 | SSH brute force from a single source | T1110.001 | 10 | 9 | 1 | 90.0% | 100.0% (9/9) |
| R002 | Password spray from a single source | T1110.003 | 4 | 4 | 0 | 100.0% | 100.0% (4/4) |
| R003 | Successful login after repeated failures | T1110.001 | 5 | 3 | 2 | 60.0% | 100.0% (3/3) |
| R004 | Login from a new external source for this user | T1078 | 11 | 6 | 5 | 54.5% | 100.0% (6/6) |
| R005 | Off-hours login unusual for this user | T1078 | 5 | 3 | 2 | 60.0% | 100.0% (2/2) |
| R006 | Low-and-slow brute force | T1110.001 | 2 | 2 | 0 | 100.0% | 100.0% (2/2) |
| R007 | Direct remote login as root | T1078.003 | 1 | 1 | 0 | 100.0% | 100.0% (1/1) |

### Per injected attack

| Attack | Type | ATT&CK | Expected rules | Rules that fired | Detected |
|---|---|---|---|---|---|
| ATK-001 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-002 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-003 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-004 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-005 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-006 | brute_force | T1110.001 | R001 | R001 | yes |
| ATK-007 | password_spray | T1110.003 | R002 | R002 | yes |
| ATK-008 | password_spray | T1110.003 | R002 | R002 | yes |
| ATK-009 | password_spray | T1110.003 | R002 | R002 | yes |
| ATK-010 | password_spray | T1110.003 | R002 | R002 | yes |
| ATK-011 | brute_force_success | T1110.001 | R001, R003, R004 | R001, R003, R004 | yes |
| ATK-012 | brute_force_success | T1110.001 | R001, R003, R004 | R001, R003, R004 | yes |
| ATK-013 | brute_force_success | T1110.001 | R001, R003, R004 | R001, R003, R004, R005 | yes |
| ATK-014 | slow_brute_force | T1110.001 | R006 | R006 | yes |
| ATK-015 | slow_brute_force | T1110.001 | R006 | R006 | yes |
| ATK-016 | valid_account_offhours | T1078 | R004, R005 | R004, R005 | yes |
| ATK-017 | valid_account_offhours | T1078 | R004, R005 | R004, R005 | yes |
| ATK-018 | distributed_spray | T1110.003 | (none) | - | **MISSED** |
| ATK-019 | root_login | T1078.003 | R004, R007 | R004, R007 | yes |

### Triage dispositions vs ground truth

| Disposition | Alerts | On a real attack (TP) | Benign (FP) |
|---|---:|---:|---:|
| ESCALATE | 17 | 16 | 1 |
| VERIFY WITH USER | 7 | 0 | 7 |
| INVESTIGATE | 2 | 0 | 2 |
| CLOSE | 12 | 12 | 0 |

- Attacks where the attacker actually logged in: 6; escalated by triage: **6 / 6**
- Alerts closed by triage that belonged to a successful attack: **0**

### Run time (seconds, this run)

| Step | Seconds |
|---|---:|
| generate synthetic log | 0.058 |
| parse and load | 0.102 |
| detect all rules | 0.025 |
| triage reports | 0.027 |
| evaluate | 0.000 |
| **total** | **0.212** |

| Rule | Seconds |
|---|---:|
| R001 | 0.0064 |
| R002 | 0.0042 |
| R003 | 0.0005 |
| R004 | 0.0004 |
| R005 | 0.0036 |
| R006 | 0.0075 |
| R007 | 0.0001 |
