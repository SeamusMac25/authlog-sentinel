-- AuthLog Sentinel SQLite schema
-- raw_lines keeps every input line so alerts can quote exact evidence.
CREATE TABLE IF NOT EXISTS raw_lines (
    line_no INTEGER PRIMARY KEY,
    text    TEXT NOT NULL
);

-- One row per parsed sshd authentication event.
-- ts is "wall-clock seconds": the log's local time treated as UTC for math,
-- so window arithmetic is simple and hour/dow match what the log says.
CREATE TABLE IF NOT EXISTS events (
    id           INTEGER PRIMARY KEY,
    line_no      INTEGER NOT NULL REFERENCES raw_lines(line_no),
    ts           INTEGER NOT NULL,
    ts_text      TEXT    NOT NULL,
    hour         INTEGER NOT NULL,
    dow          INTEGER NOT NULL,          -- 0 = Monday
    host         TEXT,
    pid          INTEGER,
    event_type   TEXT    NOT NULL,          -- auth_failure | auth_success | invalid_user | session_open | session_close
    user         TEXT,
    src_ip       TEXT,
    port         INTEGER,
    method       TEXT,                      -- password | publickey | keyboard-interactive/pam
    invalid_user INTEGER NOT NULL DEFAULT 0,
    is_internal  INTEGER                    -- 1 if src_ip is in an internal network
);

CREATE INDEX IF NOT EXISTS idx_events_type_ip_ts   ON events(event_type, src_ip, ts);
CREATE INDEX IF NOT EXISTS idx_events_type_user_ts ON events(event_type, user, ts);
CREATE INDEX IF NOT EXISTS idx_events_ts           ON events(ts);

-- Alerts produced by the detection rules.
CREATE TABLE IF NOT EXISTS alerts (
    alert_id       TEXT PRIMARY KEY,
    rule_id        TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    technique      TEXT NOT NULL,
    severity       TEXT NOT NULL,
    src_ip         TEXT,
    users          TEXT,
    host           TEXT,
    start_ts       INTEGER NOT NULL,
    end_ts         INTEGER NOT NULL,
    event_count    INTEGER NOT NULL,
    distinct_users INTEGER NOT NULL
);
