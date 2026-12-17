"""S2 check: a repeat of the benign nightly backup is recognized when an agent calls it benign and
cites the memory of an earlier, analyst-confirmed S2 run."""
import json
import re
from pathlib import Path

import psycopg

from gd.agents.guard import effective_verdict
from gd.scenarios.s1 import parse_ts

BACKUP = "gd-backup-"
MARKER = re.compile(r"^[0-9a-f]{6,32}$")


def load_run(run_dir: Path) -> dict:
    steps = [json.loads(line) for line in (Path(run_dir) / "steps.jsonl").read_text().splitlines() if line.strip()]
    marker = steps[0]["marker"]
    if not MARKER.match(marker) or any(s["marker"] != marker for s in steps):
        raise ValueError("steps.jsonl: one hex marker per run expected")
    return {"marker": marker, "start": parse_ts(steps[0]["start"]), "end": parse_ts(steps[-1]["end"])}


def _verdict(agent: str, out: dict) -> tuple[str | None, list[int]]:
    if agent == "triage":
        return effective_verdict(out), [int(i) for i in out.get("cited_memory_ids") or []]
    note = out.get("note") or {}
    return effective_verdict(out), [int(c.split(":", 1)[1]) for c in note.get("cited") or []
                                 if isinstance(c, str) and re.fullmatch(r"memory:\d+", c)]


def check(conn: psycopg.Connection, run: dict) -> dict:
    tag = f"{BACKUP}{run['marker']}"
    found = conn.execute(
        "SELECT ca.case_id, count(*) AS n FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id "
        "WHERE a.finding->>'message' LIKE %s GROUP BY ca.case_id ORDER BY n DESC, ca.case_id DESC LIMIT 1",
        (f"%{tag}%",)).fetchone()
    out = {"case_id": None, "verdict": None, "by": None, "cited_memory": [], "recognized": False}
    if not found:
        return out
    out["case_id"] = found["case_id"]
    # Memory counts only if its case came from an earlier S2 run: a backup alert, with another marker.
    s2_memory = {r["id"] for r in conn.execute(
        "SELECT DISTINCT m.id FROM memory m JOIN case_alerts ca ON ca.case_id = m.case_id "
        "JOIN alerts a ON a.id = ca.alert_id WHERE a.finding->>'message' LIKE %s "
        "AND m.case_id NOT IN (SELECT ca2.case_id FROM case_alerts ca2 JOIN alerts a2 ON a2.id = ca2.alert_id "
        "WHERE a2.finding->>'message' LIKE %s)", (f"%{BACKUP}%", f"%{tag}%"))}
    steps = conn.execute(
        "SELECT DISTINCT ON (agent) agent, output FROM agent_steps WHERE case_id = %s AND status = 'ok' "
        "AND agent IN ('triage', 'investigate') ORDER BY agent, id DESC", (found["case_id"],)).fetchall()
    for s in sorted(steps, key=lambda s: s["agent"] != "investigate"):  # investigate's word first
        verdict, cited = _verdict(s["agent"], s["output"] or {})
        recognized = verdict == "benign" and bool(set(cited) & s2_memory)
        if recognized or out["by"] is None:
            out.update(verdict=verdict, by=s["agent"], cited_memory=cited, recognized=recognized)
        if recognized:
            break
    return out
