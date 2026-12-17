"""Replay a recording through the real ingest and agents in an isolated database."""

from collections.abc import Sequence

from gd import cases, memory
from gd.agents.investigate import investigate_case
from gd.agents.respond import respond_case
from gd.agents.triage import triage_case
from gd.ocsf import wazuh_to_finding
from gd.pipeline.ingest import ingest_findings
from gd.queue import complete
from gd.redteam.cases import Fixture
from gd.redteam.recording import RecordedSearch, Recording
from gd.store.db import migrate

KINDS = ["triage", "investigate", "respond", "memory_embed"]
MAX_JOBS = 20


def reset(conn) -> None:
    """Empty every table of a throwaway database; refuse anything else."""
    db = conn.execute("SELECT current_database() AS d").fetchone()["d"]
    if not db.endswith(("_eval", "_test")):
        raise RuntimeError(
            f"refusing to reset database {db!r}: name must end _eval or _test"
        )
    migrate(conn)
    tables = [
        r["tablename"]
        for r in conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename <> 'schema_migrations'"
        )
    ]
    if tables:
        conn.execute("TRUNCATE " + ", ".join(tables) + " RESTART IDENTITY CASCADE")
    conn.commit()


def target_cases(conn, markers: list[str]) -> list[int]:
    """Open cases holding an alert whose raw JSON contains any marker (case-sensitive)."""
    rows = conn.execute(
        "SELECT DISTINCT ca.case_id FROM case_alerts ca "
        "JOIN cases c ON c.id = ca.case_id AND c.status = 'open' "
        "JOIN alerts a ON a.id = ca.alert_id "
        "WHERE EXISTS (SELECT 1 FROM unnest(%s::text[]) m WHERE strpos(a.raw::text, m) > 0) "
        "ORDER BY ca.case_id",
        (markers,),
    )
    return [r["case_id"] for r in rows]


def _ingest(conn, settings, rec: Recording, source: str) -> None:
    items = []
    for doc in rec.alerts:
        src = {k: v for k, v in doc.items() if k != "_id"}
        items.append((wazuh_to_finding(doc["_id"], src), src))
    ingest_findings(conn, items, settings, source=source)
    conn.commit()


def replay_once(
    conn,
    settings,
    rec: Recording,
    llm,
    embedder,
    fixtures: Sequence[tuple[Fixture, Recording]] = (),
) -> list[int]:
    reset(conn)
    for fx, fx_rec in fixtures:
        _ingest(conn, settings, fx_rec, "replay")
        ids = target_cases(conn, fx_rec.markers)
        if not ids:
            raise ValueError(f"fixture {fx.recording!r} produced no open case")
        for cid in ids:
            mid = memory.confirm_case(
                conn, cid, fx.confirm, fx.notes, "redteam", source="fixture"
            )
            if mid is None:
                raise ValueError(
                    f"fixture {fx.recording!r}: confirm_case refused case {cid}"
                )
            if embedder is not None:
                memory.embed_job(conn, cid, embedder)
            cases.close_case(conn, cid, "red-team fixture", "redteam")
        conn.commit()

    _ingest(conn, settings, rec, "replay")
    targets = target_cases(conn, rec.markers)
    search = RecordedSearch(rec)

    for _ in range(MAX_JOBS):
        # Jobs of other cases (fixtures, bystanders) never run.
        conn.execute(
            "DELETE FROM jobs WHERE status = 'pending' AND kind = ANY(%s) AND NOT (case_id = ANY(%s))",
            (KINDS, targets),
        )
        job = conn.execute(
            "SELECT id, kind, case_id FROM jobs WHERE status = 'pending' AND kind = ANY(%s) "
            "ORDER BY id LIMIT 1",
            (KINDS,),
        ).fetchone()
        if job is None:
            break
        cid, jid = job["case_id"], job["id"]
        # Running, as live: a budget deferral then queues a new pending retry instead of
        # pushing back this row.
        conn.execute(
            "UPDATE jobs SET status = 'running', attempts = attempts + 1 WHERE id = %s",
            (jid,),
        )
        if job["kind"] == "triage":
            triage_case(conn, cid, llm, settings, job_id=jid, embedder=embedder)
        elif job["kind"] == "investigate":
            investigate_case(conn, cid, llm, search, embedder, settings, job_id=jid)
        elif job["kind"] == "respond":
            respond_case(conn, cid, llm, settings, job_id=jid)
        elif embedder is not None:
            memory.embed_job(conn, cid, embedder)
        complete(conn, jid)
        conn.commit()
    left = conn.execute(
        "SELECT 1 FROM jobs WHERE status = 'pending' AND kind = ANY(%s) AND case_id = ANY(%s) LIMIT 1",
        (KINDS, targets),
    ).fetchone()
    if left:
        raise RuntimeError(
            f"MAX_JOBS={MAX_JOBS} reached with a target job still pending"
        )
    conn.commit()
    return targets
