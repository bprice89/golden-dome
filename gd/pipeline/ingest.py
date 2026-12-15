"""Store findings idempotently, record their entities, and group them into cases."""
import logging
from datetime import datetime
from typing import Iterable

import psycopg
from psycopg.types.json import Jsonb

from gd.agents.untrusted import flag_instructions
from gd.config import Settings
from gd.graph import record_edges
from gd.ocsf import Finding, subject_entities
from gd.pipeline.grouping import assign_case
from gd.store import audit

log = logging.getLogger("gd")


def _store(conn: psycopg.Connection, f: Finding, raw: dict, settings: Settings, source: str) -> int | None:
    row = conn.execute(
        "INSERT INTO alerts (uid, source, time, severity_id, title, rule_id, attacks, finding, raw, injection_flags) "
        "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (uid) DO NOTHING RETURNING id",
        (f.uid, source, f.time, f.severity_id, f.title, f.rule_uid, f.attacks,
         Jsonb(f.model_dump(mode="json")), Jsonb(raw), flag_instructions(f.message))).fetchone()
    if not row:
        return None
    for etype, value in subject_entities(f, settings):
        eid = conn.execute("INSERT INTO entities (type, value) VALUES (%s, %s) ON CONFLICT (type, value) "
                           "DO UPDATE SET type = EXCLUDED.type RETURNING id", (etype, value)).fetchone()["id"]
        conn.execute("INSERT INTO alert_entities VALUES (%s, %s) ON CONFLICT DO NOTHING", (row["id"], eid))
    record_edges(conn, row["id"], f)
    assign_case(conn, row["id"], settings)
    return row["id"]


def _clean(s) -> str:
    return str(s)[:300].replace("\x00", "")


def _advance(conn: psycopg.Connection, source: str, t: datetime) -> None:
    conn.execute("INSERT INTO connector_state (name, cursor_ts) VALUES (%s, %s) ON CONFLICT (name) "
                 "DO UPDATE SET cursor_ts = greatest(connector_state.cursor_ts, EXCLUDED.cursor_ts)", (source, t))


def ingest_findings(conn: psycopg.Connection, items: Iterable[tuple[Finding, dict]], settings: Settings,
                    source: str = "wazuh") -> list[int]:
    """One transaction per alert: a failure mid-poll keeps what was stored, and no global lock is held
    while the connector fetches the next page. Returns ids of newly stored alerts (dupes skipped)."""
    new_ids = []
    for f, raw in items:
        try:
            with conn.transaction():
                aid = _store(conn, f, raw, settings, source)
        except psycopg.DataError as e:  # e.g. \u0000 in jsonb: skip the doc, don't stall the pipeline
            # Error class only: the message can quote the (attacker-controlled) document.
            err = f"{type(e).__name__} {e.sqlstate or ''}".strip()
            log.warning("skipping alert %s: %s", _clean(f.uid), err)
            audit.append(conn, "pipeline", "ingest.skipped", {"uid": _clean(f.uid), "error": err})
            aid = None
        _advance(conn, source, f.time)
        conn.commit()
        if aid is not None:
            new_ids.append(aid)
    return new_ids
