"""Read-only evidence tools for the investigate agent (spec 7.2). Called by code, not by the model.
Each returns Evidence with a stable id and a fixed allowlist of fields; raw docs never leave here."""
from datetime import datetime, timezone
from typing import Callable, Literal

import psycopg
from pydantic import BaseModel

from gd.ocsf import _get

Search = Callable[[str, dict, int], list[dict]]  # (index, query, size) -> docs, e.g. WazuhConnector.search
ARCHIVES = "wazuh-archives-*"
MAX_TEXT = 500

ALLOWED = {
    "alert": {"rule", "severity_id", "attacks", "container", "host", "src_ip", "dst_ip", "user", "message",
              "injection_flags"},
    "event": {"location", "agent", "text"},
    "process": {"container", "rule", "cmdline", "name", "parent", "ancestors", "user"},
    "flow": {"src", "dst", "dst_port", "proto", "service", "state"},
    "graph": {"entity", "kind", "direction", "count"},
    "memory": {"verdict", "notes", "score", "age_days", "case_id"},
}


class Evidence(BaseModel):
    id: str
    time: datetime
    source: Literal["alert", "event", "flow", "process", "graph", "memory"]
    fields: dict


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _ts(doc: dict) -> datetime:
    return datetime.fromisoformat(doc["@timestamp"].replace("Z", "+00:00")).astimezone(timezone.utc)


def _cut(v) -> str | None:
    return None if v is None else str(v)[:MAX_TEXT]


def _query(since: datetime, until: datetime, *filters: dict, should: list[dict] | None = None) -> dict:
    q = {"bool": {"filter": [*filters, {"range": {"@timestamp": {"gte": _iso(since), "lte": _iso(until)}}}]}}
    if should:
        q["bool"]["should"], q["bool"]["minimum_should_match"] = should, 1
    return q


def search_alerts(conn: psycopg.Connection, case_id: int, limit: int = 30) -> list[Evidence]:
    rows = list(conn.execute(
        "SELECT a.id, a.time, a.severity_id, a.rule_id, a.title, a.attacks, a.finding, a.injection_flags "
        "FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
        "ORDER BY a.time DESC, a.id DESC LIMIT %s", (case_id, limit)))[::-1]
    out = []
    for r in rows:
        f = r["finding"] or {}
        out.append(Evidence(id=f"alert:{r['id']}", time=r["time"], source="alert", fields={
            "rule": f"{r['rule_id']} {r['title']}", "severity_id": r["severity_id"], "attacks": r["attacks"],
            "container": f.get("container"), "host": f.get("host"), "src_ip": f.get("src_ip"),
            "dst_ip": f.get("dst_ip"), "user": f.get("user"), "message": _cut(f.get("message", "")),
            "injection_flags": r["injection_flags"]}))
    return out


def search_events(search: Search, entities: list[str], since: datetime, until: datetime,
                  limit: int = 40) -> list[Evidence]:
    """Raw archive events whose text names any of the entities ("type:value")."""
    values = [e.split(":", 1)[1] for e in entities if ":" in e]
    if not values:
        return []
    docs = search(ARCHIVES, _query(since, until, should=[{"match_phrase": {"full_log": v}} for v in values]), limit)
    return [Evidence(id=f"event:{d['_id']}", time=_ts(d), source="event", fields={
        "location": _cut(d.get("location")), "agent": _cut(_get(d, "agent.name")), "text": _cut(d.get("full_log"))})
        for d in docs]


def get_process_tree(search: Search, containers: list[str], since: datetime, until: datetime,
                     limit: int = 20) -> list[Evidence]:
    """Falco process events in these containers: command, parent and ancestors."""
    if not containers:
        return []
    docs = search(ARCHIVES, _query(since, until, {"match_phrase": {"location": "falco"}},
                                   should=[{"match_phrase": {"data.output_fields.container.name": c}}
                                           for c in containers]), limit)
    out = []
    for d in docs:
        of = _get(d, "data.output_fields") or {}
        out.append(Evidence(id=f"proc:{d['_id']}", time=_ts(d), source="process", fields={
            "container": _cut(_get(of, "container.name")), "rule": _cut(_get(d, "data.rule")),
            "cmdline": _cut(_get(of, "proc.cmdline")), "name": _cut(_get(of, "proc.name")),
            "parent": _cut(_get(of, "proc.pname")),
            "ancestors": [_cut(_get(of, f"proc.aname[{i}]")) for i in (2, 3, 4) if _get(of, f"proc.aname[{i}]")],
            "user": _cut(_get(of, "user.name"))}))
    return out


def get_network_flows(search: Search, ips: list[str], since: datetime, until: datetime,
                      limit: int = 20) -> list[Evidence]:
    """Zeek connections to or from these IPs."""
    if not ips:
        return []
    should = [{"term": {f: ip}} for ip in ips for f in ("data.id_orig_h", "data.id_resp_h")]
    docs = search(ARCHIVES, _query(since, until, {"match_phrase": {"location": "zeek"}}, should=should), limit)
    return [Evidence(id=f"flow:{d['_id']}", time=_ts(d), source="flow", fields={
        "src": _get(d, "data.id_orig_h"), "dst": _get(d, "data.id_resp_h"), "dst_port": _get(d, "data.id_resp_p"),
        "proto": _get(d, "data.proto"), "service": _get(d, "data.service"), "state": _get(d, "data.conn_state")})
        for d in docs]


def get_entity(conn: psycopg.Connection, etype: str, value: str) -> dict | None:
    return conn.execute(
        "SELECT e.id, e.type, e.value, count(ae.alert_id)::int AS alerts, min(a.time) AS first_seen, "
        "max(a.time) AS last_seen FROM entities e LEFT JOIN alert_entities ae ON ae.entity_id = e.id "
        "LEFT JOIN alerts a ON a.id = ae.alert_id WHERE e.type = %s AND e.value = %s GROUP BY e.id",
        (etype, value)).fetchone()
