"""Asset graph: edges between entities (who connected to / logged into which machine), built at ingest."""
from datetime import datetime

import psycopg

from gd.ocsf import Finding


def record_edges(conn: psycopg.Connection, alert_id: int, f: Finding) -> int:
    """Edges from one stored alert, using only the entities ingest linked to it (so infra and denied
    IPs never appear). Returns how many edges were written or bumped."""
    linked = {(r["type"], r["value"]): r["id"] for r in conn.execute(
        "SELECT e.id, e.type, e.value FROM alert_entities ae JOIN entities e ON e.id = ae.entity_id "
        "WHERE ae.alert_id = %s", (alert_id,))}
    assets = [eid for (t, _), eid in linked.items() if t == "asset"]
    pairs = []
    for asset in assets:
        if f.src_ip and ("ip", f.src_ip) in linked and f.src_ip != f.observer_ip:
            pairs.append((linked[("ip", f.src_ip)], asset, "connects_to"))
        if f.user and ("user", f.user) in linked:
            pairs.append((linked[("user", f.user)], asset, "logs_into"))
        if f.dst_ip and ("ip", f.dst_ip) in linked:
            pairs.append((asset, linked[("ip", f.dst_ip)], "connects_to"))
    for src, dst, kind in pairs:
        conn.execute(
            "INSERT INTO entity_edges (src_entity_id, dst_entity_id, kind, first_seen, last_seen, evidence_alert_id) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (src_entity_id, dst_entity_id, kind) DO UPDATE SET "
            "count = entity_edges.count + 1, first_seen = least(entity_edges.first_seen, EXCLUDED.first_seen), "
            "last_seen = greatest(entity_edges.last_seen, EXCLUDED.last_seen)",
            (src, dst, kind, f.time, f.time, alert_id))
    return len(pairs)


def neighbours(conn: psycopg.Connection, entity_ids: list[int], since: datetime, until: datetime,
               limit: int = 10) -> list[dict]:
    """Entities linked to any of entity_ids by an edge active in [since, until], busiest first."""
    return [dict(r) for r in conn.execute(
        "SELECT e.id AS edge_id, o.type || ':' || o.value AS entity, e.kind, "
        "CASE WHEN e.src_entity_id = ANY(%(ids)s) THEN 'out' ELSE 'in' END AS direction, e.count, e.last_seen "
        "FROM entity_edges e JOIN entities o ON o.id = CASE WHEN e.src_entity_id = ANY(%(ids)s) "
        "THEN e.dst_entity_id ELSE e.src_entity_id END "
        "WHERE (e.src_entity_id = ANY(%(ids)s) OR e.dst_entity_id = ANY(%(ids)s)) "
        "AND e.last_seen >= %(since)s AND e.first_seen <= %(until)s "
        "ORDER BY e.count DESC, e.last_seen DESC LIMIT %(limit)s",
        {"ids": entity_ids, "since": since, "until": until, "limit": limit})]
