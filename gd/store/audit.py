"""Append-only, hash-chained audit log. Any edited or deleted row breaks the chain."""
import hashlib
import json
from datetime import datetime, timezone

import psycopg

GENESIS = "0" * 64
_LOCK = 4242  # serializes appends so prev_hash is always the true tail


def _canonical(ts: datetime, actor: str, action: str, payload: dict) -> str:
    # UTC so the hash doesn't depend on the session TimeZone that read the row.
    return json.dumps({"ts": ts.astimezone(timezone.utc).isoformat(), "actor": actor, "action": action, "payload": payload},
                      sort_keys=True, separators=(",", ":"), default=str)


def _hash(prev: str, ts: datetime, actor: str, action: str, payload: dict) -> str:
    return hashlib.sha256((prev + _canonical(ts, actor, action, payload)).encode()).hexdigest()


def append(conn: psycopg.Connection, actor: str, action: str, payload: dict) -> int:
    """Adds one row in the caller's transaction; returns its id."""
    conn.execute("SELECT pg_advisory_xact_lock(%s)", (_LOCK,))
    tail = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev = tail["hash"] if tail else GENESIS
    ts = conn.execute("SELECT date_trunc('milliseconds', now()) AS ts").fetchone()["ts"]
    payload = json.loads(json.dumps(payload, default=str))  # store exactly what was hashed
    h = _hash(prev, ts, actor, action, payload)
    return conn.execute(
        "INSERT INTO audit_log (ts, actor, action, payload, prev_hash, hash) VALUES (%s,%s,%s,%s,%s,%s) RETURNING id",
        (ts, actor, action, psycopg.types.json.Jsonb(payload), prev, h)).fetchone()["id"]


def verify_chain(conn: psycopg.Connection) -> tuple[bool, int | None]:
    """(True, None) if intact, else (False, id of the first row that doesn't chain)."""
    prev = GENESIS
    for r in conn.execute("SELECT id, ts, actor, action, payload, prev_hash, hash FROM audit_log ORDER BY id"):
        if r["prev_hash"] != prev or r["hash"] != _hash(prev, r["ts"], r["actor"], r["action"], r["payload"]):
            return False, r["id"]
        prev = r["hash"]
    return True, None
