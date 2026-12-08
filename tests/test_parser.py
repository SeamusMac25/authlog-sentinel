from authlog_sentinel.parser import is_internal, parse_lines, parse_message


def _one(text, year=2026):
    return list(parse_lines([text], year=year))[0][2]


def test_failed_password_valid_user():
    ev = _one("Nov  2 08:15:02 bastion01 sshd[123]: Failed password for alice from 192.0.2.7 port 51234 ssh2")
    assert ev.event_type == "auth_failure"
    assert (ev.user, ev.src_ip, ev.port, ev.method) == ("alice", "192.0.2.7", 51234, "password")
    assert ev.invalid_user == 0
    assert ev.ts_text == "2026-11-02 08:15:02" and ev.hour == 8 and ev.dow == 0
    assert ev.host == "bastion01" and ev.pid == 123


def test_failed_password_invalid_user():
    ev = _one("Nov  2 08:15:02 h sshd[1]: Failed password for invalid user oracle from 203.0.113.9 port 22 ssh2")
    assert ev.event_type == "auth_failure" and ev.user == "oracle" and ev.invalid_user == 1


def test_accepted_publickey_with_fingerprint():
    ev = _one("Nov 12 23:59:59 app01 sshd[77]: Accepted publickey for bob from 10.10.1.11 port 4000 ssh2: ED25519 SHA256:abc")
    assert ev.event_type == "auth_success" and ev.method == "publickey" and ev.is_internal == 1


def test_invalid_user_line_and_sessions():
    assert parse_message("Invalid user test from 198.51.100.4 port 1")[0] == "invalid_user"
    assert parse_message("pam_unix(sshd:session): session opened for user kim(uid=1011) by (uid=0)")[1]["user"] == "kim"
    assert parse_message("pam_unix(sshd:session): session closed for user kim")[0] == "session_close"
    assert parse_message("Received disconnect from 1.2.3.4 port 5:11: bye") is None


def test_iso_timestamp_format():
    ev = _one("2026-11-02T08:15:02.123456-05:00 bastion01 sshd[9]: Failed password for root from 192.0.2.1 port 2 ssh2")
    assert ev.ts_text == "2026-11-02 08:15:02" and ev.user == "root"


def test_non_sshd_lines_are_kept_but_not_events():
    rows = list(parse_lines(["Nov  2 08:15:02 h CRON[5]: pam_unix(cron:session): session opened for user root",
                             "garbage line"]))
    assert [r[0] for r in rows] == [1, 2]
    assert all(r[2] is None for r in rows)


def test_year_rollover_dec_to_jan():
    rows = list(parse_lines([
        "Dec 31 23:59:58 h sshd[1]: Failed password for root from 192.0.2.1 port 2 ssh2",
        "Jan  1 00:00:03 h sshd[1]: Failed password for root from 192.0.2.1 port 3 ssh2",
    ], year=2026))
    assert rows[0][2].ts_text.startswith("2026-12-31")
    assert rows[1][2].ts_text.startswith("2027-01-01")
    assert rows[1][2].ts - rows[0][2].ts == 5


def test_internal_networks():
    assert is_internal("10.0.5.11") == 1
    assert is_internal("192.168.1.5") == 1
    assert is_internal("172.20.0.1") == 1
    # documentation and CGNAT ranges count as external for this tool
    assert is_internal("192.0.2.10") == 0
    assert is_internal("100.64.3.4") == 0
    assert is_internal("not-an-ip") is None and is_internal(None) is None
