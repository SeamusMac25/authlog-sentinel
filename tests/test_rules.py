"""Positive and negative cases for every detection rule, on tiny hand-made logs."""

from datetime import timedelta

from conftest import T0, baseline, fail, ok

EXT = "203.0.113.50"
DAY9 = T0 + timedelta(days=9, hours=11)


def _burst(n, ip=EXT, user="root", start=DAY9, step=5, invalid=False):
    return [fail(start + timedelta(seconds=i * step), user, ip, invalid) for i in range(n)]


# ---- R001 brute force
def test_r001_fires_at_threshold(run):
    alerts = run(_burst(10), "R001")
    assert len(alerts) == 1
    a = alerts[0]
    assert a["src_ip"] == EXT and a["event_count"] == 10 and a["technique"] == "T1110.001"


def test_r001_quiet_below_threshold(run):
    assert run(_burst(9), "R001") == []


def test_r001_quiet_when_spread_out(run):
    # 20 failures, one every 2 minutes: never 10 inside 5 minutes
    assert run(_burst(20, step=120), "R001") == []


def test_r001_one_alert_per_burst_and_new_burst_after_gap(run):
    lines = _burst(50) + _burst(15, start=DAY9 + timedelta(hours=2))
    assert len(run(lines, "R001")) == 2


def test_r001_threshold_override(run):
    assert len(run(_burst(6), "R001", {"R001": {"threshold": 5}})) == 1


def test_r001_ignores_many_usernames(run):
    lines = [fail(DAY9 + timedelta(seconds=i * 5), f"u{i}", EXT) for i in range(12)]
    assert run(lines, "R001") == []


# ---- R002 password spray
def _spray(n_users, ip=EXT):
    return [fail(DAY9 + timedelta(seconds=i * 40), f"user{i}", ip, invalid=True) for i in range(n_users)]


def test_r002_fires_for_many_usernames(run):
    alerts = run(_spray(6), "R002")
    assert len(alerts) == 1 and alerts[0]["distinct_users"] == 6
    assert alerts[0]["technique"] == "T1110.003"


def test_r002_quiet_for_few_usernames(run):
    assert run(_spray(5), "R002") == []


# ---- R003 success after failures
def test_r003_success_after_failures(run):
    lines = _burst(5, user="erin") + [ok(DAY9 + timedelta(seconds=40), "erin", EXT)]
    alerts = run(lines, "R003")
    assert len(alerts) == 1 and alerts[0]["users"] == "erin" and alerts[0]["event_count"] == 5


def test_r003_quiet_for_a_typo(run):
    lines = _burst(2, user="erin") + [ok(DAY9 + timedelta(seconds=20), "erin", EXT)]
    assert run(lines, "R003") == []


def test_r003_quiet_when_failures_are_old(run):
    lines = _burst(8, user="erin") + [ok(DAY9 + timedelta(hours=2), "erin", EXT)]
    assert run(lines, "R003") == []


# ---- R004 new source
def test_r004_new_external_source_after_learning(run):
    lines = baseline("alice", "100.64.1.5") + [ok(DAY9, "alice", EXT)]
    alerts = run(lines, "R004")
    assert [a["src_ip"] for a in alerts] == [EXT]


def test_r004_known_source_is_quiet(run):
    lines = baseline("alice", "100.64.1.5", days=10)
    # only the first login from 100.64.1.5 (day 0) is "new", and it is inside learning
    assert run(lines, "R004") == []


def test_r004_internal_source_is_quiet(run):
    lines = baseline("alice") + [ok(DAY9, "alice", "10.99.0.1")]
    assert run(lines, "R004") == []


# ---- R005 off-hours
def test_r005_night_login_for_day_worker(run):
    lines = baseline("bob", days=12) + [ok(T0 + timedelta(days=12, hours=3), "bob", "10.10.1.11")]
    alerts = run(lines, "R005")
    assert len(alerts) == 1 and alerts[0]["users"] == "bob"


def test_r005_on_call_admin_with_night_baseline_is_quiet(run):
    lines = []
    for d in range(12):
        lines.append(ok(T0 + timedelta(days=d, hours=10), "raj", "10.10.1.12"))
        if d % 2 == 0:
            lines.append(ok(T0 + timedelta(days=d, hours=23), "raj", "10.10.1.12"))
    lines.append(ok(T0 + timedelta(days=12, hours=2), "raj", "10.10.1.12"))
    assert run(lines, "R005") == []


def test_r005_needs_history(run):
    lines = baseline("bob", days=3) + [ok(T0 + timedelta(days=8, hours=3), "bob", "10.10.1.11")]
    assert run(lines, "R005") == []


# ---- R006 low and slow
def test_r006_slow_guessing(run):
    alerts = run(_burst(40, step=180), "R006")
    assert len(alerts) == 1 and alerts[0]["event_count"] == 40


def test_r006_does_not_duplicate_fast_bruteforce(run):
    assert run(_burst(100, step=3), "R006") == []


# ---- R007 root
def test_r007_root_login(run):
    alerts = run([ok(DAY9, "root", EXT)], "R007")
    assert len(alerts) == 1 and alerts[0]["severity"] == "high"
    assert run([ok(DAY9, "alice", EXT)], "R007") == []
