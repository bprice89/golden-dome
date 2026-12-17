"""Attach an alert to an open case sharing a subject entity within the window, or open a new one."""
from datetime import timedelta

import psycopg

from gd import queue
from gd.config import Settings
from gd.store import audit

LOCK = 4243  # one grouping decision at a time, so two alerts can't open twin cases


def assign_case(conn: psycopg.Connection, alert_id: int, settings: Settings) -> int:
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (LOCK,))
    a = conn.execute("SELECT time, severity_id, title, finding->>'observer' AS observer FROM alerts WHERE id = %s",
                     (alert_id,)).fetchone()
    entity_ids = [r["entity_id"] for r in conn.execute(
        "SELECT entity_id FROM alert_entities WHERE alert_id = %s", (alert_id,))]
    since = a["time"] - timedelta(seconds=settings.group_window_s)
    if entity_ids:
        group_key = None
        row = conn.execute(
            "SELECT c.id FROM cases c JOIN case_alerts ca ON ca.case_id = c.id "
            "JOIN alert_entities ae ON ae.alert_id = ca.alert_id "
            "WHERE c.status = 'open' AND c.group_key IS NULL AND ae.entity_id = ANY(%s) AND c.last_seen >= %s "
            "ORDER BY c.last_seen DESC LIMIT 1", (entity_ids, since)).fetchone()
    else:
        group_key = f"unattributed:{a['observer']}"
        row = conn.execute("SELECT id FROM cases WHERE status = 'open' AND group_key = %s AND last_seen >= %s "
                           "ORDER BY last_seen DESC LIMIT 1", (group_key, since)).fetchone()

    if row:
        case_id = row["id"]
        conn.execute("UPDATE cases SET last_seen = greatest(last_seen, %s), "
                     "severity_id = greatest(severity_id, %s) WHERE id = %s",
                     (a["time"], a["severity_id"], case_id))
        action = "case.alert_added"
        # Re-triage, but not more often than the cooldown.
        nb = conn.execute("SELECT greatest(now(), triage_at + make_interval(secs => %s)) AS t FROM cases "
                          "WHERE id = %s", (settings.retriage_cooldown_s, case_id)).fetchone()["t"]
    else:
        title = f"Unattributed: {a['observer']}" if group_key else a["title"]
        case_id = conn.execute(
            "INSERT INTO cases (last_seen, severity_id, title, group_key) VALUES (%s, %s, %s, %s) RETURNING id",
            (a["time"], a["severity_id"], title, group_key)).fetchone()["id"]
        action, nb = "case.opened", None
    conn.execute("INSERT INTO case_alerts (case_id, alert_id) VALUES (%s, %s)", (case_id, alert_id))
    audit.append(conn, "pipeline", action, {"case_id": case_id, "alert_id": alert_id})
    queue.enqueue(conn, "triage", case_id, not_before=nb)
    if row:
        _guard_benign(conn, case_id, alert_id, settings)
    return case_id


def _guard_benign(conn: psycopg.Connection, case_id: int, alert_id: int, settings: Settings) -> None:
    """A flagged alert joining a case already stored as benign must not leave it benign."""
    flagged = conn.execute("SELECT cardinality(injection_flags) > 0 AS f FROM alerts WHERE id = %s",
                           (alert_id,)).fetchone()["f"]
    prior = conn.execute("SELECT triage_verdict FROM cases WHERE id = %s", (case_id,)).fetchone()["triage_verdict"]
    if flagged and prior in ("benign", "unknown"):
        conn.execute("UPDATE cases SET triage_verdict = 'suspicious' WHERE id = %s", (case_id,))
        from gd.agents.triage import _enqueue_investigate  # late: triage imports the pipeline
        audit.append(conn, "triage", "triage.guarded",
                     {"case_id": case_id, "model_verdict": prior, "verdict": "suspicious",
                      "reason": "flagged alert joined a benign case"})
        _enqueue_investigate(conn, case_id, settings)
