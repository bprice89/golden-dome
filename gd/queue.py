"""Postgres job queue. Leases make work survive a crashed worker; SKIP LOCKED keeps workers apart."""
from dataclasses import dataclass
from datetime import datetime

import psycopg


@dataclass
class Job:
    id: int
    kind: str
    case_id: int | None
    attempts: int


def enqueue(conn: psycopg.Connection, kind: str, case_id: int, not_before: datetime | None = None) -> int | None:
    """New pending job, or None if one is already pending for (kind, case_id)."""
    row = conn.execute(
        "INSERT INTO jobs (kind, case_id, not_before) VALUES (%s, %s, coalesce(%s, now())) "
        "ON CONFLICT (kind, case_id) WHERE status = 'pending' DO NOTHING RETURNING id",
        (kind, case_id, not_before)).fetchone()
    return row["id"] if row else None


def claim(conn: psycopg.Connection, kinds: list[str], lease_s: int = 300, max_attempts: int = 3) -> Job | None:
    """Take one due job (pending, or running with an expired lease). A job whose lease keeps
    expiring (it kills its worker) goes dead after max_attempts instead of looping forever."""
    conn.execute("UPDATE jobs SET status = 'dead', locked_until = NULL, last_error = 'lease expired' "
                 "WHERE kind = ANY(%s) AND status = 'running' AND locked_until < now() AND attempts >= %s",
                 (kinds, max_attempts))
    row = conn.execute(
        """
        UPDATE jobs SET status = 'running', attempts = attempts + 1,
                        locked_until = now() + make_interval(secs => %s)
        WHERE id = (
            SELECT id FROM jobs
            WHERE kind = ANY(%s)
              AND ((status = 'pending' AND not_before <= now())
                   OR (status = 'running' AND locked_until < now()))
            ORDER BY not_before, id
            LIMIT 1 FOR UPDATE SKIP LOCKED)
        RETURNING id, kind, case_id, attempts
        """, (lease_s, kinds)).fetchone()
    return Job(**row) if row else None


def complete(conn: psycopg.Connection, job_id: int) -> None:
    conn.execute("UPDATE jobs SET status = 'done', locked_until = NULL WHERE id = %s", (job_id,))


def fail(conn: psycopg.Connection, job_id: int, err: str, max_attempts: int = 3) -> None:
    """Retry with linear backoff, or mark dead after max_attempts. A newer pending job for the same
    case supersedes this one (it will see the same case anyway)."""
    j = conn.execute("SELECT kind, case_id, attempts FROM jobs WHERE id = %s", (job_id,)).fetchone()
    pending = conn.execute("SELECT 1 FROM jobs WHERE kind = %s AND case_id = %s AND status = 'pending'",
                           (j["kind"], j["case_id"])).fetchone()
    status = "dead" if j["attempts"] >= max_attempts else ("done" if pending else "pending")
    sql = ("UPDATE jobs SET status = %s, last_error = %s, locked_until = NULL, "
           "not_before = now() + make_interval(secs => 30 * attempts) WHERE id = %s")
    try:
        with conn.transaction():  # savepoint
            conn.execute(sql, (status, err[:2000], job_id))
    except psycopg.errors.UniqueViolation:
        # A pending sibling committed after our check: it supersedes this retry.
        conn.execute(sql, ("done", err[:2000], job_id))
