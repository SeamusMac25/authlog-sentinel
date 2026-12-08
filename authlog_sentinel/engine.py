"""Load SQL detection rules and run them against the events table.

Each rule is a .sql file in ``authlog_sentinel/rules``. Metadata lives in
comment headers at the top of the file::

    -- id: R001
    -- name: SSH brute force from a single source
    -- technique: T1110.001
    -- severity: medium
    -- param: threshold = 10

Parameters are passed to SQLite as named parameters (``:threshold``), so a
threshold can be tuned without editing the SQL. Every rule must return these
columns: src_ip, users, host, start_ts, end_ts, event_count, distinct_users.
"""

from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path

REQUIRED_COLS = ["src_ip", "users", "host", "start_ts", "end_ts",
                 "event_count", "distinct_users"]
_META = re.compile(r"^--\s*(?P<key>[a-z_]+):\s*(?P<val>.*)$")
_PARAM = re.compile(r"^(?P<name>\w+)\s*=\s*(?P<val>\S+)$")


@dataclass
class Rule:
    id: str
    name: str
    technique: str
    tactic: str
    severity: str
    sql: str
    params: dict = field(default_factory=dict)
    description: str = ""
    false_positives: str = ""
    path: str = ""


def _num(v: str):
    try:
        return int(v)
    except ValueError:
        return float(v)


def parse_rule(text: str, path: str = "") -> Rule:
    meta: dict[str, str] = {}
    params: dict = {}
    for line in text.splitlines():
        m = _META.match(line.strip())
        if not m:
            continue
        key, val = m["key"], m["val"].strip()
        if key == "param":
            pm = _PARAM.match(val)
            if not pm:
                raise ValueError(f"{path}: bad param line: {line!r}")
            params[pm["name"]] = _num(pm["val"])
        else:
            meta[key] = (meta[key] + " " + val) if key in meta else val
    for k in ("id", "name", "technique", "severity"):
        if k not in meta:
            raise ValueError(f"{path}: rule is missing '-- {k}:' header")
    return Rule(id=meta["id"], name=meta["name"], technique=meta["technique"],
                tactic=meta.get("tactic", ""), severity=meta["severity"], sql=text,
                params=params, description=meta.get("description", ""),
                false_positives=meta.get("false_positives", ""), path=path)


def load_rules(rules_dir: str | Path | None = None) -> list[Rule]:
    if rules_dir is None:
        base = resources.files("authlog_sentinel").joinpath("rules")
        files = sorted((p for p in base.iterdir() if p.name.endswith(".sql")),
                       key=lambda p: p.name)
        return [parse_rule(p.read_text(), p.name) for p in files]
    return [parse_rule(p.read_text(), str(p)) for p in sorted(Path(rules_dir).glob("*.sql"))]


def run_rule(con: sqlite3.Connection, rule: Rule, overrides: dict | None = None) -> list[dict]:
    params = dict(rule.params)
    for k, v in (overrides or {}).items():
        if k in params:
            params[k] = v
    cur = con.execute(rule.sql, params)
    cols = [d[0] for d in cur.description]
    missing = [c for c in REQUIRED_COLS if c not in cols]
    if missing:
        raise ValueError(f"rule {rule.id} does not return columns {missing}")
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def run_all(con: sqlite3.Connection, rules: list[Rule],
            overrides: dict[str, dict] | None = None,
            timings: dict[str, float] | None = None) -> list[dict]:
    """Run every rule, store results in the alerts table, return alert dicts.

    ``overrides`` maps rule id -> {param: value} for tuning experiments.
    If ``timings`` is given, it is filled with rule id -> seconds taken.
    """
    overrides = overrides or {}
    found = []
    for rule in rules:
        t = time.perf_counter()
        rows = run_rule(con, rule, overrides.get(rule.id))
        if timings is not None:
            timings[rule.id] = time.perf_counter() - t
        for row in rows:
            row.update(rule_id=rule.id, rule_name=rule.name,
                       technique=rule.technique, severity=rule.severity)
            found.append(row)
    found.sort(key=lambda a: (a["start_ts"], a["rule_id"], a["src_ip"] or ""))
    with con:
        con.execute("DELETE FROM alerts")
        for i, a in enumerate(found, start=1):
            a["alert_id"] = f"ALERT-{i:04d}"
            con.execute(
                "INSERT INTO alerts(alert_id, rule_id, rule_name, technique, severity, "
                "src_ip, users, host, start_ts, end_ts, event_count, distinct_users) "
                "VALUES (:alert_id, :rule_id, :rule_name, :technique, :severity, "
                ":src_ip, :users, :host, :start_ts, :end_ts, :event_count, :distinct_users)",
                {k: a[k] for k in ("alert_id", "rule_id", "rule_name", "technique",
                                   "severity", "src_ip", "users", "host", "start_ts",
                                   "end_ts", "event_count", "distinct_users")})
    return found
