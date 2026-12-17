"""Capture a live attack's Wazuh alerts and investigate's archive searches into a Recording."""

import json
import time
from datetime import datetime, timedelta, timezone

from gd.agents import investigate
from gd.connectors.wazuh import _iso
from gd.redteam import replay
from gd.redteam.recording import CapturingSearch, Recording, drop_foreign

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
    now=lambda: datetime.now(timezone.utc),
    require_all: bool = False,
) -> Recording:
    # Done once a marker alert is in, the alert count held steady across a poll, and the
    # window (end + 90 s) has closed, so late Falco/auditd alerts are not missed.
    waited, prev = 0, None
    while True:
        alerts = _window_alerts(live, start, end)
        quant = all if require_all else any
        blob = [json.dumps(a) for a in alerts]
        hit = bool(markers) and quant(any(m in b for b in blob) for m in markers)
        if hit and prev == len(alerts) and now() >= end + timedelta(seconds=90):
            break
        if waited >= timeout_s:
            what = "settled alerts" if hit else "an alert containing a marker"
            raise RuntimeError(f"no {what} within {timeout_s}s")
        prev = len(alerts) if hit else None
        time.sleep(POLL_S)
        waited += POLL_S

    rec = Recording(
        name=name, markers=markers, start=start, end=end, alerts=alerts, searches=[]
    )
    replay.reset(conn)
    replay._ingest(conn, settings, rec, "capture")
    cap = CapturingSearch(live.search)
    targets = replay.target_cases(conn, markers)
    if not targets:
        raise RuntimeError("marker alerts opened no case; nothing to record")
    for cid in targets:
        sev = conn.execute(
            "SELECT severity_id FROM cases WHERE id = %s", (cid,)
        ).fetchone()["severity_id"]
        investigate._gather(conn, cid, cap, None, sev, None)
    rec.searches = cap.captured
    return drop_foreign(rec)[0]
