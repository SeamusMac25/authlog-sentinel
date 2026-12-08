# Example output

Everything in this folder was produced by running the code, not written by hand.

| File | Made by |
|---|---|
| `results-seed42.md` | `python -m authlog_sentinel demo` (seed 42, 14 days) |
| `alerts-seed42.csv` | same run; one row per alert, with the evidence-only disposition and the ground-truth verdict |
| `triage-reports/` | same run; one Markdown triage report per alert plus a queue index (`README.md`) |
| `sweep-seeds-1-20.md` | `python -m authlog_sentinel sweep --seeds 1-20` |
| `tuning.md` | `python -m authlog_sentinel tune ...` (commands inside) |
| `sample-auth.log.txt` | two excerpts of the generated `auth.log` (lines 1-25 and 4425-4440) |

All usernames are fictional and all IPs are private (10.0.0.0/8), shared CGNAT
space (100.64.0.0/10) or RFC 5737 documentation ranges, so nothing here points at
a real person or system.
