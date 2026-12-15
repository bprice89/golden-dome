"""Action rows and their allowed transitions. Every transition is audited in the caller's transaction."""
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field

from gd.store import audit

Kind = Literal["isolate_container", "pause_container", "block_ip", "kill_process"]
KINDS = ("isolate_container", "pause_container", "block_ip", "kill_process")
REVERSIBLE = ("isolate_container", "pause_container", "block_ip")


class Proposal(BaseModel):
    kind: Kind
    target: str = Field(max_length=100)
    ip: str | None = Field(None, max_length=45)
    pid: int | None = None
    rationale: str = Field(min_length=1, max_length=500)
    cited_ids: list[str] = Field(default_factory=list, max_length=5)


def add(conn: psycopg.Connection, case_id: int, p: Proposal, proposed_by: str, policy_reason: str | None,
        actor: str) -> int:
    """Stores a proposal: `proposed`, or `rejected_by_policy` with the gate's reason (never sent)."""
    params = {k: v for k, v in (("ip", p.ip), ("pid", p.pid)) if v is not None}
    status = "rejected_by_policy" if policy_reason else "proposed"
    aid = conn.execute(
        "INSERT INTO actions (case_id, kind, target, params, rationale, cited, proposed_by, status, policy_reason) "
        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
        (case_id, p.kind, p.target, Jsonb(params), p.rationale, p.cited_ids, proposed_by, status, policy_reason),
    ).fetchone()["id"]
    audit.append(conn, actor, "action.policy_rejected" if policy_reason else "action.proposed",
                 {"action_id": aid, "case_id": case_id, "kind": p.kind, "target": p.target, **params,
                  "proposed_by": proposed_by, **({"reason": policy_reason} if policy_reason else {})})
    return aid


def approve(conn: psycopg.Connection, action_id: int, actor: str) -> dict | None:
    """proposed/failed -> approved on an open case, atomically: a second click finds nothing to approve."""
    row = conn.execute(
        "UPDATE actions a SET status = 'approved', decided_by = %s, decided_at = now() FROM cases c "
        "WHERE a.id = %s AND a.status IN ('proposed', 'failed') AND c.id = a.case_id AND c.status = 'open' "
        "RETURNING a.*", (actor, action_id)).fetchone()
    if row:
        audit.append(conn, actor, "action.approved", {"action_id": action_id, "kind": row["kind"],
                                                       "target": row["target"]})
    return row


def reject(conn: psycopg.Connection, action_id: int, note: str, actor: str) -> bool:
    row = conn.execute(
        "UPDATE actions SET status = 'rejected', decided_by = %s, decided_at = now(), decision_note = %s "
        "WHERE id = %s AND status = 'proposed' RETURNING id", (actor, note, action_id)).fetchone()
    if row:
        audit.append(conn, actor, "action.rejected", {"action_id": action_id, "note": note})
    return row is not None


def record(conn: psycopg.Connection, action_id: int, ok: bool, result: dict, actor: str) -> bool:
    """approved -> executed / failed, with the executor's result or error. False if it wasn't approved."""
    if conn.execute(
            "UPDATE actions SET status = %s, result = %s, executed_at = CASE WHEN %s THEN now() END "
            "WHERE id = %s AND status = 'approved'",
            ("executed" if ok else "failed", Jsonb(result), ok, action_id)).rowcount == 0:
        return False
    audit.append(conn, actor, "action.executed" if ok else "action.failed", {"action_id": action_id, **result})
    return True


def begin_undo(conn: psycopg.Connection, action_id: int, actor: str) -> dict | None:
    """The reversible action to undo; None otherwise. A failed one may have changed part of the lab."""
    return conn.execute(
        "SELECT * FROM actions WHERE id = %s AND status IN ('executed', 'failed') AND kind = ANY(%s) FOR UPDATE",
        (action_id, list(REVERSIBLE))).fetchone()


def record_undo(conn: psycopg.Connection, action_id: int, ok: bool, result: dict, actor: str) -> None:
    """executed/failed -> undone on success (undo result under result.undo). A failed undo keeps the status and
    stores its error as result.undo_error, so the drawer can show why."""
    if ok:
        conn.execute("UPDATE actions SET status = 'undone', result = (coalesce(result, '{}') - 'undo_error') || %s "
                     "WHERE id = %s AND status IN ('executed', 'failed')", (Jsonb({"undo": result}), action_id))
    else:
        conn.execute("UPDATE actions SET result = coalesce(result, '{}') || %s WHERE id = %s",
                     (Jsonb({"undo_error": result.get("error", "undo failed")}), action_id))
    audit.append(conn, actor, "action.undone" if ok else "action.undo_failed", {"action_id": action_id, **result})


def for_case(conn: psycopg.Connection, case_id: int) -> list[dict]:
    return list(conn.execute("SELECT * FROM actions WHERE case_id = %s ORDER BY id", (case_id,)))


def contained(conn: psycopg.Connection) -> dict[str, str]:
    """Machines currently isolated or paused by an action not undone (newest wins). A failed isolate that cut
    some networks counts."""
    return {r["target"]: r["state"] for r in conn.execute(
        "SELECT DISTINCT ON (target) target, CASE kind WHEN 'isolate_container' THEN 'isolated' ELSE 'paused' END "
        "AS state FROM actions WHERE kind IN ('isolate_container', 'pause_container') AND (status = 'executed' "
        "OR (status = 'failed' AND jsonb_array_length(coalesce(result->'networks', '[]')) > 0)) "
        "ORDER BY target, executed_at DESC, id DESC")}
