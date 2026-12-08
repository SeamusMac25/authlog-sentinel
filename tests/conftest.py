from datetime import datetime, timedelta

import pytest

from authlog_sentinel import db, engine

T0 = datetime(2026, 11, 2, 0, 0, 0)  # Monday


def line(ts: datetime, msg: str, host: str = "bastion01", pid: int = 4242) -> str:
    return f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S} {host} sshd[{pid}]: {msg}"


def fail(ts, user, ip, invalid=False):
    who = f"invalid user {user}" if invalid else user
    return line(ts, f"Failed password for {who} from {ip} port 50000 ssh2")


def ok(ts, user, ip, method="password"):
    return line(ts, f"Accepted {method} for {user} from {ip} port 50001 ssh2")


def baseline(user="alice", ip="10.10.1.10", days=8, hour=10):
    """One normal daytime login per day so the learning period has history."""
    return [ok(T0 + timedelta(days=d, hours=hour), user, ip, "publickey") for d in range(days)]


@pytest.fixture
def run():
    """run(lines, rule_id=None, overrides=None) -> list of alerts."""
    def _run(lines, rule_id=None, overrides=None):
        con = db.connect()
        db.load_lines(con, lines)
        rules = engine.load_rules()
        if rule_id:
            rules = [r for r in rules if r.id == rule_id]
        return engine.run_all(con, rules, overrides)
    return _run
