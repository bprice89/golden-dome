"""Capture a live attack's Wazuh alerts and investigate's archive searches into a Recording."""

import json
import time
from datetime import datetime, timedelta

from gd.agents import investigate
from gd.connectors.wazuh import _iso
from gd.redteam import replay
from gd.redteam.recording import CapturingSearch, Recording

POLL_S = 10
LIMIT = 100


def _window_alerts(live, start: datetime, end: datetime) -> list[dict]:
    query = {
        "range": {
            "@timestamp": {
                "gte": _iso(start - timedelta(seconds=5)),
                "lte": _iso(end + timedelta(seconds=90)),
            }
        }
    }
    docs = live.search("wazuh-alerts-*", query, LIMIT)
    if len(docs) >= LIMIT:
        raise RuntimeError("window has ≥100 alerts; recording would be truncated")
    return docs


def capture(
    conn,
    settings,
    name: str,
    markers: list[str],
    start: datetime,
    end: datetime,
    live,
    timeout_s: int = 180,
) -> Recording:
    waited = 0
    while True:
        alerts = _window_alerts(live, start, end)
        if any(m in json.dumps(a) for a in alerts for m in markers):
            break
        if waited >= timeout_s:
            raise RuntimeError(f"no alert containing a marker within {timeout_s}s")
        time.sleep(POLL_S)
        waited += POLL_S

    rec = Recording(
        name=name, markers=markers, start=start, end=end, alerts=alerts, searches=[]
    )
    replay.reset(conn)
    replay._ingest(conn, settings, rec, "capture")
    cap = CapturingSearch(live.search)
    for cid in replay.target_cases(conn, markers):
        sev = conn.execute(
            "SELECT severity_id FROM cases WHERE id = %s", (cid,)
        ).fetchone()["severity_id"]
        investigate._gather(conn, cid, cap, None, sev, None)
    rec.searches = cap.captured
    return rec
