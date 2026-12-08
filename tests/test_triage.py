from datetime import timedelta

from authlog_sentinel import db, engine, triage
from conftest import T0, baseline, fail, ok

EXT = "203.0.113.50"
DAY9 = T0 + timedelta(days=9, hours=11)


def _triage(lines):
    con = db.connect()
    db.load_lines(con, lines)
    rules = engine.load_rules()
    alerts = engine.run_all(con, rules)
    return triage.build_reports(con, alerts, rules)


def _burst(n, user="root", ip=EXT):
    return [fail(DAY9 + timedelta(seconds=i * 4), user, ip) for i in range(n)]


def test_failed_external_bruteforce_is_closed():
    alerts = _triage(_burst(30))
    assert [a["rule_id"] for a in alerts] == ["R001"]
    assert alerts[0]["disposition"] == triage.CLOSE


def test_bruteforce_with_success_is_escalated():
    alerts = _triage(baseline("erin") + _burst(30, "erin") +
                     [ok(DAY9 + timedelta(seconds=130), "erin", EXT)])
    by_rule = {a["rule_id"]: a for a in alerts}
    assert {"R001", "R003", "R004"} <= set(by_rule)
    assert all(a["disposition"] == triage.ESCALATE for a in alerts)


def test_new_source_alone_asks_user_to_verify():
    alerts = _triage(baseline("grace", "100.64.2.2") + [ok(DAY9, "grace", EXT, "publickey")])
    assert [(a["rule_id"], a["disposition"]) for a in alerts] == [("R004", triage.VERIFY)]


def test_internal_service_retry_is_investigated_not_escalated():
    svc = [ok(T0 + timedelta(days=d, hours=h), "monitor", "10.0.5.11", "publickey")
           for d in range(10) for h in (9, 12)]
    lines = svc + _burst(14, "monitor", "10.0.5.11") + \
        [ok(DAY9 + timedelta(minutes=5), "monitor", "10.0.5.11", "publickey")]
    alerts = _triage(lines)
    assert alerts and all(a["disposition"] == triage.INVESTIGATE for a in alerts)


def test_report_has_analyst_sections_and_evidence():
    alerts = _triage(_burst(30))
    md = alerts[0]["markdown"]
    for section in ("## What happened", "## Enrichment", "## Timeline", "## Disposition",
                    "## Recommended next steps", "## Rule notes"):
        assert section in md
    assert "https://attack.mitre.org/techniques/T1110/001/" in md
    assert "Failed password for root from 203.0.113.50" in md
    assert ":threshold" not in md  # placeholders replaced with real values


def test_write_reports(tmp_path):
    alerts = _triage(_burst(30))
    idx = triage.write_reports(alerts, tmp_path)
    assert idx.exists() and (tmp_path / "ALERT-0001.md").exists()
    assert "ALERT-0001" in idx.read_text()
