"""Case queries shared by the CLI and mission control, and closing a case."""
import psycopg

from gd.actions import store
from gd.pipeline.grouping import LOCK as GROUPING_LOCK
from gd.store import audit

# Case alerts the latest ok triage didn't see and that are newer than its oldest shown alert:
# its verdict doesn't cover them. (Older unseen ones were dropped by the prompt cap on purpose.)
FRESH_SQL = """(SELECT count(*) FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id,
             (SELECT input_alert_ids AS ids FROM agent_steps WHERE case_id = c.id AND agent = 'triage'
               AND status = 'ok' ORDER BY id DESC LIMIT 1) s
           WHERE ca.case_id = c.id AND NOT a.id = ANY(s.ids)
             AND a.time > (SELECT min(time) FROM alerts WHERE id = ANY(s.ids)))"""


def close_case(conn: psycopg.Connection, case_id: int, reason: str, actor: str = "operator") -> bool:
    """Closes an open case, drops its queued triage and rejects its undecided proposals; audited. New alerts then open a fresh case."""
    if not reason.strip():
        raise ValueError("closing a case needs a reason")
    with conn.transaction():
        # Same lock as grouping, so an alert can't be added to a case while it closes.
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (GROUPING_LOCK,))
        if not conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s AND status = 'open' RETURNING id",
                            (case_id,)).fetchone():
            return False
        conn.execute("DELETE FROM jobs WHERE case_id = %s AND status = 'pending'", (case_id,))
        # Undecided proposals die with the case; left open they'd block the same action on a new case.
        for r in conn.execute("SELECT id FROM actions WHERE case_id = %s AND status = 'proposed'", (case_id,)).fetchall():
            store.reject(conn, r["id"], "case closed before a decision", actor=actor)
        audit.append(conn, actor, "case.close", {"case_id": case_id, "reason": reason.strip()})
    return True
