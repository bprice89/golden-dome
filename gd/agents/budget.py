"""Per-case token budgets over a rolling window, shared by the agents."""
from datetime import datetime, timedelta

import psycopg


def over_budget(conn: psycopg.Connection, case_id: int, agent: str, budget: int,
                window_s: int) -> tuple[datetime | None, int]:
    """(retry_at, spent) when the agent's spend on the case in the last window_s reaches the budget, where
    retry_at is when enough of it ages out; (None, spent) otherwise."""
    rows = conn.execute(
        "SELECT created_at, input_tokens + output_tokens AS n FROM agent_steps WHERE case_id = %s "
        "AND agent = %s AND created_at > now() - make_interval(secs => %s) ORDER BY created_at",
        (case_id, agent, window_s)).fetchall()
    spent = left = sum(r["n"] for r in rows)
    if spent < budget:
        return None, spent
    for r in rows:
        left -= r["n"]
        if left < budget:
            return r["created_at"] + timedelta(seconds=window_s), spent
    raise AssertionError("unreachable: dropping every row leaves 0 < budget")


def defer(conn: psycopg.Connection, kind: str, case_id: int, at: datetime) -> None:
    """Create the retry job, or push an already-pending one back to `at`, in one statement."""
    conn.execute("INSERT INTO jobs (kind, case_id, not_before) VALUES (%s, %s, %s) "
                 "ON CONFLICT (kind, case_id) WHERE status = 'pending' "
                 "DO UPDATE SET not_before = greatest(jobs.not_before, EXCLUDED.not_before)", (kind, case_id, at))
