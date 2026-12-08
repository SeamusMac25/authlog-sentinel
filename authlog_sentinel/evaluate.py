"""Score alerts against the generator's ground-truth labels.

An alert is a true positive (TP) when its source IP belongs to an injected
attack and its time span overlaps the attack's time span (with a small
slack). Anything else is a false positive (FP).

Recall is measured per rule over the attacks that rule is *expected* to
catch (``expected_rules`` in labels.json), and overall as "attacks caught by
at least one rule".
"""

from __future__ import annotations

import calendar
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

SLACK_SEC = 60


def _wall(iso: str) -> int:
    return calendar.timegm(datetime.fromisoformat(iso).timetuple())


def load_labels(path: str | Path) -> list[dict]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    attacks = data["attacks"]
    for a in attacks:
        a["start_ts"], a["end_ts"] = _wall(a["start"]), _wall(a["end"])
    return attacks


def match(alert: dict, attacks: list[dict]) -> list[str]:
    """Return ids of attacks this alert overlaps."""
    hits = []
    for a in attacks:
        if alert["src_ip"] in a["src_ips"] and \
                alert["start_ts"] <= a["end_ts"] + SLACK_SEC and \
                alert["end_ts"] >= a["start_ts"] - SLACK_SEC:
            hits.append(a["attack_id"])
    return hits


@dataclass
class RuleScore:
    rule_id: str
    name: str
    technique: str
    alerts: int = 0
    tp: int = 0
    fp: int = 0
    expected: int = 0
    caught: int = 0

    @property
    def precision(self) -> float | None:
        return self.tp / self.alerts if self.alerts else None

    @property
    def recall(self) -> float | None:
        return self.caught / self.expected if self.expected else None


def evaluate(alerts: list[dict], attacks: list[dict], rules) -> dict:
    scores = {r.id: RuleScore(r.id, r.name, r.technique) for r in rules}
    fired: dict[str, set[str]] = {a["attack_id"]: set() for a in attacks}
    for al in alerts:
        s = scores[al["rule_id"]]
        s.alerts += 1
        hits = match(al, attacks)
        al["matched_attacks"] = hits
        al["verdict"] = "TP" if hits else "FP"
        if hits:
            s.tp += 1
            for h in hits:
                fired[h].add(al["rule_id"])
        else:
            s.fp += 1
    per_attack = []
    for a in attacks:
        for rid in a["expected_rules"]:
            scores[rid].expected += 1
            if rid in fired[a["attack_id"]]:
                scores[rid].caught += 1
        per_attack.append({
            "attack_id": a["attack_id"], "type": a["type"], "technique": a["technique"],
            "expected_rules": a["expected_rules"],
            "fired_rules": sorted(fired[a["attack_id"]]),
            "detected": bool(fired[a["attack_id"]]),
        })
    total_tp = sum(s.tp for s in scores.values())
    return {
        "rules": list(scores.values()),
        "attacks": per_attack,
        "summary": {
            "alerts": len(alerts),
            "tp_alerts": total_tp,
            "fp_alerts": len(alerts) - total_tp,
            "alert_precision": total_tp / len(alerts) if alerts else None,
            "attacks": len(attacks),
            "attacks_detected": sum(p["detected"] for p in per_attack),
        },
    }


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def to_markdown(result: dict) -> str:
    s = result["summary"]
    out = ["## Detection results vs injected ground truth", "",
           f"- Alerts raised: **{s['alerts']}** "
           f"({s['tp_alerts']} true positive, {s['fp_alerts']} false positive, "
           f"alert precision {_pct(s['alert_precision'])})",
           f"- Injected attacks detected by at least one rule: "
           f"**{s['attacks_detected']} / {s['attacks']}** "
           f"({_pct(s['attacks_detected'] / s['attacks'] if s['attacks'] else None)})",
           "", "### Per rule", "",
           "| Rule | Name | ATT&CK | Alerts | TP | FP | Precision | Recall (expected attacks caught) |",
           "|---|---|---|---:|---:|---:|---:|---:|"]
    for r in result["rules"]:
        rec = f"{_pct(r.recall)} ({r.caught}/{r.expected})" if r.expected else "n/a"
        out.append(f"| {r.rule_id} | {r.name} | {r.technique} | {r.alerts} | {r.tp} | "
                   f"{r.fp} | {_pct(r.precision)} | {rec} |")
    out += ["", "### Per injected attack", "",
            "| Attack | Type | ATT&CK | Expected rules | Rules that fired | Detected |",
            "|---|---|---|---|---|---|"]
    for a in result["attacks"]:
        out.append(f"| {a['attack_id']} | {a['type']} | {a['technique']} | "
                   f"{', '.join(a['expected_rules']) or '(none)'} | "
                   f"{', '.join(a['fired_rules']) or '-'} | "
                   f"{'yes' if a['detected'] else '**MISSED**'} |")
    return "\n".join(out) + "\n"
