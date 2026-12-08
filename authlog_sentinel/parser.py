"""Parse OpenSSH sshd syslog lines into structured events.

Supports the two common formats:
  * classic BSD syslog: ``Nov  2 08:15:02 host sshd[123]: message``
    (no year, so the caller supplies one and month rollover is handled), and
  * ISO-8601 / RFC 5424-style: ``2026-11-02T08:15:02.123456-05:00 host sshd[123]: message``

Only sshd lines are turned into events; anything else is kept as a raw line
but ignored for detection.
"""

from __future__ import annotations

import calendar
import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator

INTERNAL_NETS = [ipaddress.ip_network(n) for n in
                 ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]

MONTHS = {m: i for i, m in enumerate(calendar.month_abbr) if m}

CLASSIC = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<prog>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
ISO = re.compile(
    r"^(?P<iso>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})? "
    r"(?P<host>\S+) (?P<prog>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")

_ADDR = r"(?P<ip>[0-9A-Fa-f:.]+) port (?P<port>\d+)"
MESSAGES = [
    ("auth_failure", re.compile(
        r"^Failed (?P<method>password|publickey|keyboard-interactive/pam|none) for "
        r"(?P<invalid>invalid user )?(?P<user>\S*) from " + _ADDR)),
    ("auth_success", re.compile(
        r"^Accepted (?P<method>password|publickey|keyboard-interactive/pam|gssapi-with-mic) "
        r"for (?P<user>\S+) from " + _ADDR)),
    ("invalid_user", re.compile(
        r"^Invalid user (?P<user>\S*) from (?P<ip>[0-9A-Fa-f:.]+)(?: port (?P<port>\d+))?")),
    ("session_open", re.compile(
        r"^pam_unix\(sshd:session\): session opened for user (?P<user>[^\s(]+)")),
    ("session_close", re.compile(
        r"^pam_unix\(sshd:session\): session closed for user (?P<user>\S+)")),
]


@dataclass
class Event:
    line_no: int
    ts: int
    ts_text: str
    hour: int
    dow: int
    host: str
    pid: int | None
    event_type: str
    user: str | None
    src_ip: str | None
    port: int | None
    method: str | None
    invalid_user: int
    is_internal: int | None


def is_internal(ip: str | None) -> int | None:
    if not ip:
        return None
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return int(any(addr in net for net in INTERNAL_NETS))


def _wallclock_seconds(dt: datetime) -> int:
    return calendar.timegm(dt.replace(tzinfo=None).timetuple())


def parse_message(msg: str) -> tuple[str, dict] | None:
    """Return (event_type, fields) for a recognised sshd message, else None."""
    for etype, rx in MESSAGES:
        m = rx.match(msg)
        if m:
            return etype, m.groupdict()
    return None


def parse_lines(lines: Iterable[str], year: int = 2026) -> Iterator[tuple[int, str, Event | None]]:
    """Yield (line_no, raw_text, Event-or-None) for each input line.

    For classic syslog lines (no year) the given ``year`` is used and is
    bumped by one whenever the month goes backwards (e.g. Dec -> Jan).
    """
    last_month = None
    for line_no, raw in enumerate(lines, start=1):
        text = raw.rstrip("\n")
        ev = None
        dt = None
        m = CLASSIC.match(text)
        if m:
            month = MONTHS[m["mon"]]
            if last_month is not None and month < last_month:
                year += 1
            last_month = month
            hh, mm, ss = (int(x) for x in m["time"].split(":"))
            dt = datetime(year, month, int(m["day"]), hh, mm, ss)
        else:
            m = ISO.match(text)
            if m:
                dt = datetime.fromisoformat(m["iso"])
        if m and dt and m["prog"] == "sshd":
            parsed = parse_message(m["msg"])
            if parsed:
                etype, f = parsed
                ip = f.get("ip")
                ev = Event(
                    line_no=line_no, ts=_wallclock_seconds(dt),
                    ts_text=dt.strftime("%Y-%m-%d %H:%M:%S"), hour=dt.hour,
                    dow=dt.weekday(), host=m["host"],
                    pid=int(m["pid"]) if m["pid"] else None, event_type=etype,
                    user=f.get("user"), src_ip=ip,
                    port=int(f["port"]) if f.get("port") else None,
                    method=f.get("method"), invalid_user=int(bool(f.get("invalid"))),
                    is_internal=is_internal(ip),
                )
        yield line_no, text, ev
