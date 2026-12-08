"""Turn alerts into analyst-style triage reports (Markdown).

The triage step only looks at the log data in SQLite. It never reads the
ground-truth labels, so its dispositions are what an analyst could decide
from the evidence alone.
"""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

ATTACK_NAMES = {
    "T1110": "Brute Force",
    "T1110.001": "Brute Force: Password Guessing",
    "T1110.003": "Brute Force: Password Spraying",
    "T1078": "Valid Accounts",
    "T1078.003": "Valid Accounts: Local Accounts",
}

ESCALATE = "ESCALATE"
VERIFY = "VERIFY WITH USER"
INVESTIGATE = "INVESTIGATE"
CLOSE = "CLOSE"


def attack_url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def fmt_ts(ts: int) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def fmt_dur(sec: int) -> str:
    if sec < 60:
        return f"{sec}s"
    if sec < 3600:
        return f"{sec // 60}m {sec % 60}s"
    return f"{sec // 3600}h {(sec % 3600) // 60}m"


def enrich(con: sqlite3.Connection, alert: dict, related: list[str]) -> dict:
    ip = alert["src_ip"]
    q = con.execute
    ip_stats = q("""SELECT MIN(ts) AS first_seen, MAX(ts) AS last_seen,
                           SUM(event_type='auth_failure') AS failures,
                           SUM(event_type='auth_success') AS successes,
                           MAX(is_internal) AS internal
                    FROM events WHERE src_ip = ?""", (ip,)).fetchone()
    succ = q("""SELECT s.user, s.host, s.ts, s.method,
                       EXISTS(SELECT 1 FROM events p WHERE p.event_type='auth_success'
                              AND p.user=s.user AND p.src_ip=s.src_ip
                              AND p.ts < ?) AS known_pair
                FROM events s
                WHERE s.event_type='auth_success' AND s.src_ip=? AND s.ts BETWEEN ? AND ?
                ORDER BY s.ts""",
             (alert["start_ts"], ip, alert["start_ts"], alert["end_ts"] + 86400)).fetchall()
    fails_in_window = q("""SELECT COUNT(*) AS n, SUM(invalid_user) AS invalid,
                                  COUNT(DISTINCT user) AS users
                           FROM events WHERE event_type='auth_failure' AND src_ip=?
                             AND ts BETWEEN ? AND ?""",
                        (ip, alert["start_ts"] - 3600, alert["end_ts"])).fetchone()
    user_ctx = {}
    users = (alert.get("users") or "").split(",")
    if alert["distinct_users"] == 1 and users[0]:
        u = users[0]
        row = q("""SELECT COUNT(*) AS logins, COUNT(DISTINCT src_ip) AS sources,
                          AVG(CASE WHEN hour >= 22 OR hour < 6 THEN 1.0 ELSE 0.0 END) AS night
                   FROM events WHERE event_type='auth_success' AND user=? AND ts < ?""",
                (u, alert["start_ts"])).fetchone()
        user_ctx = {"user": u, "prior_logins": row["logins"],
                    "prior_sources": row["sources"],
                    "prior_night_ratio": row["night"]}
    return {
        "internal": bool(ip_stats["internal"]),
        "first_seen": ip_stats["first_seen"], "last_seen": ip_stats["last_seen"],
        "ip_failures": ip_stats["failures"] or 0, "ip_successes": ip_stats["successes"] or 0,
        "successes": [dict(r) for r in succ],
        "window_failures": fails_in_window["n"] or 0,
        "window_invalid": fails_in_window["invalid"] or 0,
        "window_users": fails_in_window["users"] or 0,
        "user": user_ctx, "related": related,
    }


def decide(alert: dict, ctx: dict, related_rules: set[str]) -> tuple[str, str]:
    """Return (disposition, reason) from evidence only."""
    rid = alert["rule_id"]
    if rid == "R007":
        return ESCALATE, "Remote root login succeeded; root should never log in over SSH."
    known_internal = (ctx["internal"] and ctx["successes"]
                      and all(x["known_pair"] for x in ctx["successes"]))
    if rid == "R003" and known_internal:
        return INVESTIGATE, ("Failures then success, but from an internal address this "
                             "account has always used: looks like a service retrying after a "
                             "config or key problem. Confirm with the owner before closing.")
    if rid == "R003":
        return ESCALATE, ("A login succeeded from the same source right after repeated "
                          "failures, so the guessing may have worked.")
    if rid in ("R004", "R005"):
        if {"R004", "R005"} <= related_rules or related_rules & {"R003", "R007"}:
            return ESCALATE, ("Several independent anomalies point at the same login "
                              f"(rules {', '.join(sorted(related_rules))}).")
        return VERIFY, ("Valid credentials were used in an unusual way, but nothing else "
                        "is suspicious yet. Confirm with the account owner.")
    # failure-based rules: R001, R002, R006
    if known_internal:
        return INVESTIGATE, ("Internal source; the only successful logins from it are by "
                             "accounts that normally use it. Likely a misconfigured service.")
    if ctx["successes"]:
        names = sorted({s["user"] for s in ctx["successes"]})
        return ESCALATE, (f"The same source later logged in successfully as {', '.join(names)}.")
    if ctx["internal"]:
        return INVESTIGATE, ("Failures come from an internal address with no successful "
                             "login; most likely a misconfigured service or script.")
    return CLOSE, ("External source, no successful login from it anywhere in the log. "
                   "The attempt failed; block the source and close.")


NEXT_STEPS = {
    ESCALATE: [
        "Hand off to Tier 2 / incident response with this report attached.",
        "Disable or lock the affected account(s) and force a password reset; revoke SSH keys.",
        "Review the session: commands run (shell history, auditd), sudo use, new files, cron jobs, new authorized_keys.",
        "Block the source IP at the firewall and search other hosts' logs for it.",
    ],
    VERIFY: [
        "Contact the user through a known channel (not email from the session) and ask whether this login was them.",
        "If yes: note the reason (travel, new ISP) and close as benign.",
        "If no or no answer: treat as compromised and escalate.",
    ],
    INVESTIGATE: [
        "Identify the system that owns the internal IP (asset inventory / DHCP logs).",
        "Contact the service owner; check for an expired key, rotated password or broken config.",
        "If nobody owns the activity, escalate as possible lateral movement.",
    ],
    CLOSE: [
        "Block the source IP (firewall / fail2ban) if not already done.",
        "Confirm PasswordAuthentication is off on exposed hosts, or that MFA is enforced.",
        "Close as 'attempted, unsuccessful' and keep the source on a watch list.",
    ],
}


def what_happened(alert: dict, ctx: dict) -> str:
    rid, ip = alert["rule_id"], alert["src_ip"]
    where = "an internal" if ctx["internal"] else "an external"
    dur = fmt_dur(alert["end_ts"] - alert["start_ts"])
    users = alert.get("users") or ""
    if rid in ("R001", "R002", "R006"):
        return (f"{where.capitalize()} source {ip} failed to log in {alert['event_count']} times "
                f"over {dur} against {alert['distinct_users']} username(s) "
                f"({ctx['window_invalid']} attempts used usernames that do not exist on the host).")
    if rid == "R003":
        return (f"{ip} ({where[3:]}) failed {alert['event_count']} times, then logged in "
                f"successfully as '{users}' on {alert['host']}.")
    if rid == "R004":
        return (f"'{users}' logged in to {alert['host']} from {ip}, an external address this "
                f"account had never used before.")
    if rid == "R005":
        return (f"'{users}' logged in to {alert['host']} from {ip} at {fmt_ts(alert['start_ts'])[11:16]}, "
                f"outside the hours this account normally works.")
    if rid == "R007":
        return f"Someone logged in to {alert['host']} as root from {ip}."
    return f"Rule {rid} fired for {ip}."


def evidence_lines(con, alert: dict, head: int = 6, tail: int = 4) -> list[str]:
    rows = con.execute(
        """SELECT e.line_no, r.text, e.host, e.pid, e.event_type FROM events e
           JOIN raw_lines r USING(line_no)
           WHERE e.src_ip = ? AND e.ts BETWEEN ? AND ? ORDER BY e.line_no""",
        (alert["src_ip"], alert["start_ts"], alert["end_ts"])).fetchall()
    lines = [(r["line_no"], r["text"]) for r in rows]
    # add the session-open line for any successful login in the evidence
    for r in rows:
        if r["event_type"] == "auth_success":
            s = con.execute(
                """SELECT e.line_no, r.text FROM events e JOIN raw_lines r USING(line_no)
                   WHERE e.event_type='session_open' AND e.host=? AND e.pid=?
                     AND e.line_no > ? ORDER BY e.line_no LIMIT 1""",
                (r["host"], r["pid"], r["line_no"])).fetchone()
            if s:
                lines.append((s["line_no"], s["text"]))
    lines.sort()
    fmt = [f"{n:>6}: {t}" for n, t in lines]
    if len(fmt) > head + tail:
        skipped = len(fmt) - head - tail
        fmt = fmt[:head] + [f"   ...  ({skipped} more evidence lines)"] + fmt[-tail:]
    return fmt


def build_reports(con: sqlite3.Connection, alerts: list[dict], rules) -> list[dict]:
    """Attach enrichment, disposition and Markdown to each alert (in place)."""
    by_rule = {r.id: r for r in rules}
    by_ip: dict[str, list[dict]] = defaultdict(list)
    for a in alerts:
        by_ip[a["src_ip"]].append(a)
    for a in alerts:
        peers = [p for p in by_ip[a["src_ip"]] if p is not a and
                 p["start_ts"] <= a["end_ts"] + 3600 and p["end_ts"] >= a["start_ts"] - 3600]
        related_ids = [p["alert_id"] for p in peers]
        related_rules = {p["rule_id"] for p in peers} | {a["rule_id"]}
        ctx = enrich(con, a, related_ids)
        disp, reason = decide(a, ctx, related_rules)
        a["disposition"], a["reason"] = disp, reason
        a["markdown"] = render(con, a, ctx, by_rule[a["rule_id"]])
    return alerts


def fill_params(text: str, params: dict) -> str:
    """Replace :name placeholders in rule notes with the actual values."""
    for k in sorted(params, key=len, reverse=True):
        text = text.replace(":" + k, str(params[k]))
    return text


def render(con, a: dict, ctx: dict, rule) -> str:
    tname = ATTACK_NAMES.get(a["technique"], a["technique"])
    lines = [
        f"# {a['alert_id']}: {a['rule_name']} ({a['rule_id']})", "",
        "| Field | Value |", "|---|---|",
        f"| Severity | **{a['severity'].upper()}** |",
        f"| Disposition | **{a['disposition']}** |",
        f"| MITRE ATT&CK | [{a['technique']} {tname}]({attack_url(a['technique'])}) ({rule.tactic}) |",
        f"| Source IP | `{a['src_ip']}` ({'internal' if ctx['internal'] else 'external'}) |",
        f"| User(s) | {a['users']} |",
        f"| Host(s) | {a['host']} |",
        f"| Window | {fmt_ts(a['start_ts'])} to {fmt_ts(a['end_ts'])} ({fmt_dur(a['end_ts'] - a['start_ts'])}) |",
        f"| Events in alert | {a['event_count']} |",
        "", "## What happened", "", what_happened(a, ctx), "",
        "## Enrichment", "",
        f"- Source seen in this log from {fmt_ts(ctx['first_seen'])} to {fmt_ts(ctx['last_seen'])}: "
        f"{ctx['ip_failures']} failed and {ctx['ip_successes']} successful logins in total.",
    ]
    if ctx["successes"]:
        s = ", ".join(f"{x['user']} on {x['host']} at {fmt_ts(x['ts'])} ({x['method']})"
                      for x in ctx["successes"][:5])
        lines.append(f"- **Successful logins from this source (during or within 24h after):** {s}")
    else:
        lines.append("- No successful login from this source during or within 24h after the alert.")
    if ctx["window_failures"]:
        lines.append(f"- Failures from this source in the alert window (+1h before): "
                     f"{ctx['window_failures']} against {ctx['window_users']} username(s), "
                     f"{ctx['window_invalid']} for usernames that do not exist.")
    u = ctx["user"]
    if u and not u["prior_logins"]:
        lines.append(f"- Account `{u['user']}` has no successful login in this log before the alert "
                     f"(it may not exist, or is never used remotely).")
    elif u:
        ratio = "n/a" if u["prior_night_ratio"] is None else f"{u['prior_night_ratio'] * 100:.0f}%"
        lines.append(f"- Account `{u['user']}` before this alert: {u['prior_logins']} successful "
                     f"logins from {u['prior_sources']} source(s); {ratio} of them at night (22:00-06:00).")
    lines.append(f"- Related alerts on the same source (within 1h): "
                 f"{', '.join(ctx['related']) if ctx['related'] else 'none'}.")
    lines += ["", "## Timeline (evidence from the log, with line numbers)", "", "```text",
              *evidence_lines(con, a), "```", "",
              "## Disposition", "", f"**{a['disposition']}**: {a['reason']}", "",
              "## Recommended next steps", ""]
    lines += [f"{i}. {s}" for i, s in enumerate(NEXT_STEPS[a["disposition"]], start=1)]
    lines += ["", "## Rule notes", "", f"- What it detects: {fill_params(rule.description, rule.params)}",
              f"- Known false positives: {fill_params(rule.false_positives, rule.params)}",
              f"- Parameters used: " + ", ".join(f"`{k}={v}`" for k, v in rule.params.items())
              if rule.params else "- Parameters used: none", ""]
    return "\n".join(lines)


def summary_markdown(alerts: list[dict]) -> str:
    counts: dict[str, int] = defaultdict(int)
    for a in alerts:
        counts[a["disposition"]] += 1
    out = ["# Triage queue", "",
           "Dispositions: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())), "",
           "| Alert | Start | Rule | Severity | Source | User(s) | Disposition |",
           "|---|---|---|---|---|---|---|"]
    for a in alerts:
        users = a["users"] or ""
        if len(users) > 30:
            users = users[:27] + "..."
        out.append(f"| [{a['alert_id']}]({a['alert_id']}.md) | {fmt_ts(a['start_ts'])} | "
                   f"{a['rule_id']} | {a['severity']} | `{a['src_ip']}` | {users} | {a['disposition']} |")
    return "\n".join(out) + "\n"


def write_reports(alerts: list[dict], out_dir: str | Path) -> Path:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for a in alerts:
        (out / f"{a['alert_id']}.md").write_text(a["markdown"], encoding="utf-8")
    index = out / "README.md"
    index.write_text(summary_markdown(alerts), encoding="utf-8")
    return index
