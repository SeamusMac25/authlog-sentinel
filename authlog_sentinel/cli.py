"""Command-line interface.

    python -m authlog_sentinel demo                 # full pipeline on synthetic data
    python -m authlog_sentinel generate --out data
    python -m authlog_sentinel detect data/auth.log --reports output/reports
    python -m authlog_sentinel evaluate data/auth.log data/labels.json
    python -m authlog_sentinel sweep --seeds 1-20   # robustness over many seeds
    python -m authlog_sentinel tune --rule R001 --param threshold --values 3,5,10,20,40
"""

from __future__ import annotations

import argparse
import csv
import json
import platform
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

from . import __version__, db, engine, triage
from . import evaluate as ev
from .generator import generate

SUCCESS_TYPES = {"brute_force_success", "valid_account_offhours", "root_login"}


def _overrides(pairs: list[str] | None) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for p in pairs or []:
        key, _, val = p.partition("=")
        rid, _, param = key.partition(".")
        if not (rid and param and val):
            raise SystemExit(f"bad --set value {p!r}; use RULE.param=value, e.g. R001.threshold=5")
        out.setdefault(rid, {})[param] = engine._num(val)
    return out


def _pipeline(log: Path, year: int, overrides=None, db_path=":memory:"):
    t = {}
    s = time.perf_counter()
    con = db.connect(db_path)
    stats = db.load_file(con, log, year=year)
    t["parse_and_load"] = time.perf_counter() - s
    rules = engine.load_rules()
    rule_t: dict[str, float] = {}
    s = time.perf_counter()
    alerts = engine.run_all(con, rules, overrides, timings=rule_t)
    t["detect_all_rules"] = time.perf_counter() - s
    s = time.perf_counter()
    triage.build_reports(con, alerts, rules)
    t["triage_reports"] = time.perf_counter() - s
    return con, rules, alerts, stats, t, rule_t


def _write_alerts_csv(alerts, path: Path):
    cols = ["alert_id", "rule_id", "technique", "severity", "src_ip", "users", "host",
            "start", "end", "event_count", "distinct_users", "disposition"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols + (["verdict"] if alerts and "verdict" in alerts[0] else []))
        for a in alerts:
            row = [a["alert_id"], a["rule_id"], a["technique"], a["severity"], a["src_ip"],
                   a["users"], a["host"], triage.fmt_ts(a["start_ts"]), triage.fmt_ts(a["end_ts"]),
                   a["event_count"], a["distinct_users"], a["disposition"]]
            if "verdict" in a:
                row.append(a["verdict"])
            w.writerow(row)


def _triage_check(alerts, attacks) -> list[str]:
    """How did evidence-only triage line up with the hidden ground truth?"""
    lines = ["### Triage dispositions vs ground truth", "",
             "| Disposition | Alerts | On a real attack (TP) | Benign (FP) |",
             "|---|---:|---:|---:|"]
    for d in (triage.ESCALATE, triage.VERIFY, triage.INVESTIGATE, triage.CLOSE):
        group = [a for a in alerts if a["disposition"] == d]
        tp = sum(a["verdict"] == "TP" for a in group)
        lines.append(f"| {d} | {len(group)} | {tp} | {len(group) - tp} |")
    succ = [a for a in attacks if a["type"] in SUCCESS_TYPES]
    escalated = [a for a in succ if any(
        al["disposition"] == triage.ESCALATE and a["attack_id"] in al["matched_attacks"]
        for al in alerts)]
    lines += ["", f"- Attacks where the attacker actually logged in: {len(succ)}; "
              f"escalated by triage: **{len(escalated)} / {len(succ)}**"]
    succ_ids = {x["attack_id"] for x in succ}
    closed_bad = [al for al in alerts if al["disposition"] == triage.CLOSE
                  and set(al["matched_attacks"]) & succ_ids]
    lines.append(f"- Alerts closed by triage that belonged to a successful attack: "
                 f"**{len(closed_bad)}**")
    return lines


def cmd_generate(a):
    log, labels = generate(a.out, seed=a.seed, days=a.days)
    n = sum(1 for _ in open(log, encoding="utf-8"))
    print(f"wrote {log} ({n} lines) and {labels}")


def cmd_detect(a):
    con, rules, alerts, stats, t, _ = _pipeline(Path(a.log), a.year, _overrides(a.set),
                                               a.db or ":memory:")
    print(f"parsed {stats['lines']} lines -> {stats['events']} sshd events; "
          f"{len(alerts)} alerts")
    for al in alerts:
        print(f"  {al['alert_id']}  {al['rule_id']}  {al['severity']:<6}  "
              f"{al['src_ip']:<16} {(al['users'] or '')[:30]:<30} {al['disposition']}")
    if a.reports:
        idx = triage.write_reports(alerts, a.reports)
        _write_alerts_csv(alerts, Path(a.reports) / "alerts.csv")
        print(f"triage reports: {idx}")


def cmd_evaluate(a):
    con, rules, alerts, *_ = _pipeline(Path(a.log), a.year, _overrides(a.set))
    attacks = ev.load_labels(a.labels)
    print(ev.to_markdown(ev.evaluate(alerts, attacks, rules)))


def cmd_demo(a):
    out = Path(a.out)
    s = time.perf_counter()
    log, labels = generate(out / "data", seed=a.seed, days=a.days)
    t_gen = time.perf_counter() - s
    con, rules, alerts, stats, t, rule_t = _pipeline(log, 2026, _overrides(a.set),
                                                     out / "authlog.db")
    attacks = ev.load_labels(labels)
    s = time.perf_counter()
    result = ev.evaluate(alerts, attacks, rules)
    t["evaluate"] = time.perf_counter() - s
    report_dir = out / "reports"
    triage.write_reports(alerts, report_dir)
    _write_alerts_csv(alerts, report_dir / "alerts.csv")

    total = t_gen + sum(t.values())
    md = [f"# AuthLog Sentinel demo results (seed {a.seed}, {a.days} days)", "",
          f"- Log lines: {stats['lines']}, parsed sshd events: {stats['events']}, "
          f"injected attacks: {len(attacks)}",
          f"- Environment: Python {platform.python_version()}, SQLite {sqlite3.sqlite_version}, "
          f"{platform.system()} {platform.machine()}", "",
          ev.to_markdown(result), *_triage_check(alerts, attacks), "",
          "### Run time (seconds, this run)", "", "| Step | Seconds |", "|---|---:|",
          f"| generate synthetic log | {t_gen:.3f} |",
          *[f"| {k.replace('_', ' ')} | {v:.3f} |" for k, v in t.items()],
          f"| **total** | **{total:.3f}** |", "",
          "| Rule | Seconds |", "|---|---:|",
          *[f"| {k} | {v:.4f} |" for k, v in rule_t.items()], ""]
    (out / "results.md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))
    print(f"\nwrote {out / 'results.md'}, {report_dir}/ ({len(alerts)} triage reports), "
          f"{out / 'authlog.db'}")


def _parse_seeds(spec: str) -> list[int]:
    seeds: list[int] = []
    for part in spec.split(","):
        if "-" in part:
            lo, hi = part.split("-")
            seeds += list(range(int(lo), int(hi) + 1))
        else:
            seeds.append(int(part))
    return seeds


def _score_seed(seed: int, days: int, overrides=None) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        log, labels = generate(tmp, seed=seed, days=days)
        con, rules, alerts, *_ = _pipeline(log, 2026, overrides)
        r = ev.evaluate(alerts, ev.load_labels(labels), rules)
    s = r["summary"]
    expected = sum(x.expected for x in r["rules"])
    caught = sum(x.caught for x in r["rules"])
    return {"seed": seed, "alerts": s["alerts"], "tp": s["tp_alerts"], "fp": s["fp_alerts"],
            "precision": s["alert_precision"], "attacks": s["attacks"],
            "detected": s["attacks_detected"],
            "expected_recall": caught / expected if expected else None, "rules": r["rules"]}


def cmd_sweep(a):
    rows = [_score_seed(sd, a.days, _overrides(a.set)) for sd in _parse_seeds(a.seeds)]
    print("| Seed | Alerts | TP | FP | Alert precision | Attacks detected | Expected-rule recall |")
    print("|---:|---:|---:|---:|---:|---:|---:|")
    for r in rows:
        print(f"| {r['seed']} | {r['alerts']} | {r['tp']} | {r['fp']} | {r['precision']*100:.1f}% | "
              f"{r['detected']}/{r['attacks']} | {r['expected_recall']*100:.1f}% |")
    prec = [r["precision"] for r in rows]
    rec = [r["expected_recall"] for r in rows]
    print(f"\n{len(rows)} seeds: alert precision mean {statistics.mean(prec)*100:.1f}% "
          f"(min {min(prec)*100:.1f}%, max {max(prec)*100:.1f}%); expected-rule recall mean "
          f"{statistics.mean(rec)*100:.1f}% (min {min(rec)*100:.1f}%, max {max(rec)*100:.1f}%)")
    print("\nPer rule, summed over all seeds:\n")
    print("| Rule | Alerts | TP | FP | Precision | Recall |")
    print("|---|---:|---:|---:|---:|---:|")
    agg: dict[str, list[int]] = {}
    for r in rows:
        for x in r["rules"]:
            v = agg.setdefault(x.rule_id, [0, 0, 0, 0, 0])
            for i, n in enumerate((x.alerts, x.tp, x.fp, x.caught, x.expected)):
                v[i] += n
    for rid, (al, tp, fp, c, e) in agg.items():
        p = f"{tp / al * 100:.1f}%" if al else "n/a"
        rc = f"{c / e * 100:.1f}% ({c}/{e})" if e else "n/a"
        print(f"| {rid} | {al} | {tp} | {fp} | {p} | {rc} |")


def cmd_tune(a):
    print(f"Tuning {a.rule}.{a.param} over seeds {a.seeds}\n")
    print(f"| {a.param} | Alerts | TP | FP | Precision | Recall |")
    print("|---:|---:|---:|---:|---:|---:|")
    for val in a.values.split(","):
        ov = {a.rule: {a.param: engine._num(val)}}
        al = tp = fp = c = e = 0
        for sd in _parse_seeds(a.seeds):
            x = next(r for r in _score_seed(sd, a.days, ov)["rules"] if r.rule_id == a.rule)
            al, tp, fp, c, e = al + x.alerts, tp + x.tp, fp + x.fp, c + x.caught, e + x.expected
        p = f"{tp / al * 100:.1f}%" if al else "n/a"
        rc = f"{c / e * 100:.1f}% ({c}/{e})" if e else "n/a"
        print(f"| {val} | {al} | {tp} | {fp} | {p} | {rc} |")


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="authlog-sentinel", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def add_set(sp):
        sp.add_argument("--set", action="append", metavar="RULE.param=value",
                        help="override a rule parameter, e.g. R001.threshold=5")

    g = sub.add_parser("generate", help="write a synthetic auth.log + labels.json")
    g.add_argument("--out", default="output/data")
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--days", type=int, default=14)
    g.set_defaults(func=cmd_generate)

    d = sub.add_parser("detect", help="run all rules on an auth.log and write triage reports")
    d.add_argument("log")
    d.add_argument("--year", type=int, default=2026, help="year for classic syslog timestamps")
    d.add_argument("--db", help="save the SQLite database here (default: in memory)")
    d.add_argument("--reports", help="directory for Markdown triage reports")
    add_set(d)
    d.set_defaults(func=cmd_detect)

    e = sub.add_parser("evaluate", help="score alerts against labels.json")
    e.add_argument("log")
    e.add_argument("labels")
    e.add_argument("--year", type=int, default=2026)
    add_set(e)
    e.set_defaults(func=cmd_evaluate)

    m = sub.add_parser("demo", help="generate, detect, triage and evaluate in one go")
    m.add_argument("--out", default="output/demo")
    m.add_argument("--seed", type=int, default=42)
    m.add_argument("--days", type=int, default=14)
    add_set(m)
    m.set_defaults(func=cmd_demo)

    s = sub.add_parser("sweep", help="evaluate over many generator seeds")
    s.add_argument("--seeds", default="1-20")
    s.add_argument("--days", type=int, default=14)
    add_set(s)
    s.set_defaults(func=cmd_sweep)

    t = sub.add_parser("tune", help="precision/recall for different values of one rule parameter")
    t.add_argument("--rule", required=True)
    t.add_argument("--param", required=True)
    t.add_argument("--values", required=True)
    t.add_argument("--seeds", default="1-20")
    t.add_argument("--days", type=int, default=14)
    t.set_defaults(func=cmd_tune)

    args = p.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
