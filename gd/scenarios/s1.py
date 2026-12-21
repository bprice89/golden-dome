"""Score an S1 run: each step's expected detections, matched with that run's own markers and time windows."""
import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

import yaml

from gd.config import ROOT

RUNS_DIR = ROOT / "runs" / "S1"
EXPECTED = ROOT / "scenarios" / "S1" / "expected.yaml"
INDEX = {"alerts": "wazuh-alerts-*", "archives": "wazuh-archives-*"}
Search = Callable[[str, dict], list[dict]]  # (index, query) -> docs, oldest first, each with "_id"


@dataclass
class StepScore:
    name: str
    technique: str
    host: str
    start: datetime
    detected: bool
    first_seen: datetime | None
    ttd_s: float | None
    doc_id: str | None  # matched Wazuh doc, so callers can find the alert it became
    doc_index: str | None = None  # index pattern it matched in: only alerts-index docs become store alerts


def parse_ts(ts: str) -> datetime:
    """Any ISO 8601 form the indexer or run.sh emits (Z or offset, with or without a fraction) -> aware UTC."""
    t = datetime.fromisoformat(ts)
    return (t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def load_expected(path: Path = EXPECTED) -> dict:
    return yaml.safe_load(path.read_text())


def runs(runs_dir: Path = RUNS_DIR) -> list[Path]:
    """Run dirs with a steps file, oldest first."""
    return sorted(p.parent for p in runs_dir.glob("*/steps.jsonl"))


def latest_run(runs_dir: Path = RUNS_DIR) -> Path | None:
    rs = runs(runs_dir)
    return rs[-1] if rs else None


def load_steps(run: Path) -> list[dict]:
    return [json.loads(line) for line in (run / "steps.jsonl").read_text().splitlines() if line.strip()]


def load_dvwa_ip(run: Path) -> str | None:
    """gd-dvwa's internal IP as recorded by run.sh at attack time (older runs didn't record it)."""
    f = run / "dvwa_ip"
    return f.read_text().strip() or None if f.exists() else None


def _sub(value, marker: str, subs: dict):
    if isinstance(value, str):
        value = value.replace("{marker}", marker)
        for k, v in subs.items():
            value = value.replace("{" + k + "}", v)
        return value
    return value


def _subs(dvwa_ip: str, subs: dict | None) -> dict:
    """Back-compat: S1 passes dvwa_ip; other scenarios pass a subs dict of {name: value}."""
    return subs if subs is not None else {"dvwa_ip": dvwa_ip}


def build_query(item: dict, marker: str, dvwa_ip: str = "", subs: dict | None = None) -> dict:
    sub = _subs(dvwa_ip, subs)
    must = [{"match_phrase": {"agent.name": item.get("agent_name", "gd-lab-vm")}}]
    if item.get("location_contains"):
        # `location` is a keyword field, so "contains" needs a wildcard, not match_phrase.
        must.append({"wildcard": {"location": f"*{item['location_contains']}*"}})
    texts = item.get("text_contains")
    if texts:
        # A list means ALL must match, e.g. the rule name AND the step's marker.
        for text in texts if isinstance(texts, list) else [texts]:
            must.append({"match_phrase": {"full_log": _sub(text, marker, sub)}})
    for field, value in item.get("field_equals", {}).items():
        must.append({"term": {field: _sub(value, marker, sub)}})
    # Substring of a keyword field, for docs without full_log (Suricata alerts keep the URL in data.http.url).
    for field, value in item.get("field_contains", {}).items():
        must.append({"wildcard": {field: f"*{_sub(value, marker, sub)}*"}})
    return {"bool": {"filter": must}}


def step_window(steps: list[dict], i: int) -> tuple[datetime, datetime]:
    """[start, min(end+120s, next step's start)]: a later step's traffic can't satisfy an earlier step."""
    upper = parse_ts(steps[i]["end"]) + timedelta(seconds=120)
    if i + 1 < len(steps):
        upper = min(upper, parse_ts(steps[i + 1]["start"]))
    return parse_ts(steps[i]["start"]), upper


def step_queries(steps: list[dict], i: int, item_list: list[dict], dvwa_ip: str = "",
                 subs: dict | None = None) -> list[tuple[str, dict]]:
    lo, hi = step_window(steps, i)
    # A run-unique marker can't come from a later step, and Wazuh sometimes indexes ~20 s late (after the next
    # step started): marker items keep the uncapped end+120 s window.
    marked_hi = parse_ts(steps[i]["end"]) + timedelta(seconds=120)
    out = []
    for item in item_list:
        q = build_query(item, steps[i]["marker"], subs=_subs(dvwa_ip, subs))
        top = marked_hi if steps[i]["marker"] and "{marker}" in json.dumps(item) else hi
        q["bool"]["filter"].append({"range": {"@timestamp": {"gte": fmt_ts(lo), "lte": fmt_ts(top)}}})
        out.append((INDEX[item["index"]], q))
    return out


def score(steps: list[dict], expected: dict, search: Search, dvwa_ip: str = "",
          subs: dict | None = None) -> list[StepScore]:
    spec = {s["name"]: s for s in expected["steps"]}
    if {s["name"] for s in steps} != set(spec):
        raise ValueError(f"run steps {sorted(s['name'] for s in steps)} != expected {sorted(spec)}")
    out = []
    for i, st in enumerate(steps):
        e = spec[st["name"]]
        hits = [(idx, d) for idx, q in step_queries(steps, i, e["expect_any"], subs=_subs(dvwa_ip, subs))
                for d in search(idx, q)[:1]]
        def earliest(hs):
            return min(hs, key=lambda h: parse_ts(h[1]["@timestamp"]), default=(None, None))
        _, first = earliest(hits)  # first sighting by any sensor sets the detection time
        # ...but link the step to its alert if one matched, so it can be triaged (not archive-only).
        idx, doc = earliest([h for h in hits if h[0] == INDEX["alerts"]])
        if doc is None:
            idx, doc = earliest(hits)
        start = parse_ts(st["start"])
        seen = parse_ts(first["@timestamp"]) if first else None
        out.append(StepScore(st["name"], e["technique"], e["host"], start, first is not None, seen,
                             (seen - start).total_seconds() if seen else None, doc["_id"] if doc else None, idx))
    return out
