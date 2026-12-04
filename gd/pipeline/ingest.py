"""Store findings idempotently, record their entities, and group them into cases."""
from typing import Iterable

import psycopg
from psycopg.types.json import Jsonb

from gd.agents.untrusted import flag_instructions
from gd.config import Settings
from gd.ocsf import Finding, subject_entities
from gd.pipeline.grouping import assign_case


def ingest_findings(conn: psycopg.Connection, items: Iterable[tuple[Finding, dict]], settings: Settings,
                    source: str = "wazuh") -> list[int]:
    """One transaction; returns ids of newly stored alerts (duplicates by uid are skipped)."""
    new_ids, max_time = [], None
    for f, raw in items:
        max_time = f.time if max_time is None else max(max_time, f.time)
        row = conn.execute(
            "INSERT INTO alerts (uid, source, time, severity_id, title, rule_id, attacks, finding, raw, injection_flags) "
            "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (uid) DO NOTHING RETURNING id",
            (f.uid, source, f.time, f.severity_id, f.title, f.rule_uid, f.attacks,
             Jsonb(f.model_dump(mode="json")), Jsonb(raw), flag_instructions(f.message))).fetchone()
        if not row:
            continue
        for etype, value in subject_entities(f, settings):
            eid = conn.execute("INSERT INTO entities (type, value) VALUES (%s, %s) ON CONFLICT (type, value) "
                               "DO UPDATE SET type = EXCLUDED.type RETURNING id", (etype, value)).fetchone()["id"]
            conn.execute("INSERT INTO alert_entities VALUES (%s, %s) ON CONFLICT DO NOTHING", (row["id"], eid))
        assign_case(conn, row["id"], settings)
        new_ids.append(row["id"])
    if max_time is not None:
        conn.execute("INSERT INTO connector_state (name, cursor_ts) VALUES (%s, %s) ON CONFLICT (name) "
                     "DO UPDATE SET cursor_ts = greatest(connector_state.cursor_ts, EXCLUDED.cursor_ts)",
                     (source, max_time))
    conn.commit()
    return new_ids
