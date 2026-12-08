from authlog_sentinel import engine
from authlog_sentinel import evaluate as ev


def _attack(aid, ip, start, end, rules):
    return {"attack_id": aid, "type": "t", "technique": "T1110", "src_ips": [ip],
            "start_ts": start, "end_ts": end, "expected_rules": rules}


def _alert(rule, ip, start, end):
    return {"rule_id": rule, "src_ip": ip, "start_ts": start, "end_ts": end}


def test_match_needs_same_ip_and_overlap():
    atk = [_attack("A", "192.0.2.1", 1000, 2000, ["R001"])]
    assert ev.match(_alert("R001", "192.0.2.1", 1500, 1600), atk) == ["A"]
    assert ev.match(_alert("R001", "192.0.2.2", 1500, 1600), atk) == []
    assert ev.match(_alert("R001", "192.0.2.1", 5000, 6000), atk) == []
    # within the 60 s slack still counts
    assert ev.match(_alert("R001", "192.0.2.1", 2050, 2100), atk) == ["A"]


def test_precision_and_recall():
    rules = [r for r in engine.load_rules() if r.id in ("R001", "R002")]
    attacks = [_attack("A", "192.0.2.1", 0, 100, ["R001"]),
               _attack("B", "192.0.2.2", 0, 100, ["R001"]),
               _attack("C", "192.0.2.3", 0, 100, ["R002"])]
    alerts = [_alert("R001", "192.0.2.1", 10, 50),     # TP, catches A
              _alert("R001", "10.0.0.9", 10, 50),      # FP
              _alert("R002", "192.0.2.3", 10, 50)]     # TP, catches C
    res = ev.evaluate(alerts, attacks, rules)
    r1, r2 = res["rules"]
    assert (r1.alerts, r1.tp, r1.fp, r1.expected, r1.caught) == (2, 1, 1, 2, 1)
    assert r1.precision == 0.5 and r1.recall == 0.5
    assert r2.precision == 1.0 and r2.recall == 1.0
    assert res["summary"]["attacks_detected"] == 2
    assert [a["verdict"] for a in alerts] == ["TP", "FP", "TP"]
    md = ev.to_markdown(res)
    assert "| R001 |" in md and "**MISSED**" in md


def test_load_labels_converts_times(tmp_path):
    p = tmp_path / "labels.json"
    p.write_text('{"attacks": [{"attack_id": "A", "start": "2026-11-02T00:00:10", '
                 '"end": "2026-11-02T00:01:10", "src_ips": [], "expected_rules": []}]}')
    a = ev.load_labels(p)[0]
    assert a["end_ts"] - a["start_ts"] == 60
