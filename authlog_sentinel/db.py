"""Load parsed events into SQLite."""

from __future__ import annotations

import sqlite3
from dataclasses import astuple, fields
from importlib import resources
from pathlib import Path

from .parser import Event, parse_lines

EVENT_COLS = [f.name for f in fields(Event)]


def connect(path: str | Path = ":memory:") -> sqlite3.Connection:
    con = sqlite3.connect(str(path))
    con.row_factory = sqlite3.Row
    schema = resources.files("authlog_sentinel").joinpath("schema.sql").read_text()
    con.executescript(schema)
    return con


def load_lines(con: sqlite3.Connection, lines, year: int = 2026) -> dict:
    """Parse lines and insert them. Returns simple load statistics."""
    raw_rows, ev_rows = [], []
    for line_no, text, ev in parse_lines(lines, year=year):
        raw_rows.append((line_no, text))
        if ev is not None:
            ev_rows.append(astuple(ev))
    placeholders = ",".join("?" * len(EVENT_COLS))
    with con:
        con.executemany("INSERT INTO raw_lines(line_no, text) VALUES (?, ?)", raw_rows)
        con.executemany(
            f"INSERT INTO events({','.join(EVENT_COLS)}) VALUES ({placeholders})", ev_rows)
    return {"lines": len(raw_rows), "events": len(ev_rows)}


def load_file(con: sqlite3.Connection, path: str | Path, year: int = 2026) -> dict:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return load_lines(con, fh, year=year)
