import re

import pytest

from authlog_sentinel import engine

MINI = """-- id: X001
-- name: test rule
-- technique: T1110
-- severity: low
-- param: limit = 3
-- param: ratio = 0.5
-- description: line one
-- description: line two
SELECT 1;
"""


def test_parse_rule_header():
    r = engine.parse_rule(MINI)
    assert (r.id, r.technique, r.severity) == ("X001", "T1110", "low")
    assert r.params == {"limit": 3, "ratio": 0.5}
    assert r.description == "line one line two"


def test_missing_header_raises():
    with pytest.raises(ValueError):
        engine.parse_rule("-- id: X\nSELECT 1;")


def test_bundled_rules_are_complete():
    rules = engine.load_rules()
    assert [r.id for r in rules] == ["R001", "R002", "R003", "R004", "R005", "R006", "R007"]
    for r in rules:
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", r.technique), r.id
        assert r.severity in {"low", "medium", "high"}
        assert r.description and r.false_positives, r.id
        # every :param used in SQL is declared in the header
        body = "\n".join(l for l in r.sql.splitlines() if not l.strip().startswith("--"))
        used = set(re.findall(r":([a-z_]+)", body))
        assert used <= set(r.params), (r.id, used - set(r.params))


def test_rules_return_required_columns_on_empty_db():
    from authlog_sentinel import db
    con = db.connect()
    for r in engine.load_rules():
        assert engine.run_rule(con, r) == []


def test_alert_ids_are_sequential(run):
    from conftest import T0, fail
    from datetime import timedelta
    lines = [fail(T0 + timedelta(days=9, seconds=i * 3), "root", "192.0.2.9") for i in range(12)]
    alerts = run(lines)
    assert [a["alert_id"] for a in alerts] == [f"ALERT-{i:04d}" for i in range(1, len(alerts) + 1)]
