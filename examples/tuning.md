# Tuning R001 threshold over seeds 1-20

Command: `python -m authlog_sentinel tune --rule R001 --param threshold --values 3,5,10,20,40`

Tuning R001.threshold over seeds 1-20

| threshold | Alerts | TP | FP | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 3 | 2556 | 215 | 2341 | 8.4% | 100.0% (180/180) |
| 5 | 220 | 180 | 40 | 81.8% | 100.0% (180/180) |
| 10 | 200 | 180 | 20 | 90.0% | 100.0% (180/180) |
| 20 | 180 | 180 | 0 | 100.0% | 100.0% (180/180) |
| 40 | 166 | 166 | 0 | 100.0% | 92.2% (166/180) |

# Tuning R003 min_failures over seeds 1-20

Command: `python -m authlog_sentinel tune --rule R003 --param min_failures --values 3,5,8,10`

Tuning R003.min_failures over seeds 1-20

| min_failures | Alerts | TP | FP | Precision | Recall |
|---:|---:|---:|---:|---:|---:|
| 3 | 105 | 60 | 45 | 57.1% | 100.0% (60/60) |
| 5 | 101 | 60 | 41 | 59.4% | 100.0% (60/60) |
| 8 | 79 | 60 | 19 | 75.9% | 100.0% (60/60) |
| 10 | 78 | 60 | 18 | 76.9% | 100.0% (60/60) |
