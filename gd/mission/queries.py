"""Read-only queries behind the mission control API. Every function takes a gd_mission connection."""
from datetime import datetime, timedelta

import psycopg

from gd import memory
from gd.agents.guard import effective_verdict

from gd.cases import FRESH_SQL
from gd.store import audit

ENTITIES = """(SELECT coalesce(array_agg(DISTINCT e.type || ':' || e.value), '{}')
                 FROM case_alerts ca JOIN alert_entities ae ON ae.alert_id = ca.alert_id
                 JOIN entities e ON e.id = ae.entity_id WHERE ca.case_id = c.id)"""


def scoreboard_db(conn: psycopg.Connection, chain: tuple[bool, int | None] | None = None) -> dict:
    row = conn.execute(
        "SELECT (SELECT count(*) FROM alerts WHERE time > now() - interval '1 hour') AS alerts_1h, "
        "(SELECT count(*) FROM cases WHERE status = 'open') AS open_cases").fetchone()
    queue = {s: 0 for s in ("pending", "running", "dead")}
    for r in conn.execute("SELECT status, count(*) AS n FROM jobs WHERE status IN ('pending', 'running', 'dead') "
                          "GROUP BY status"):
        queue[r["status"]] = r["n"]
    ok, broken = chain if chain is not None else audit.verify_chain(conn)
    ttc = conn.execute(
        "SELECT percentile_cont(0.5) WITHIN GROUP (ORDER BY s) AS m FROM (SELECT extract(epoch FROM "
        "min(a.executed_at) - c.opened_at) AS s FROM actions a JOIN cases c ON c.id = a.case_id "
        "WHERE a.executed_at IS NOT NULL GROUP BY c.id, c.opened_at) t").fetchone()["m"]
    return {**row, "queue": queue, "audit_ok": ok, "audit_broken_at": broken,
            "time_to_contain_s": round(ttc, 1) if ttc is not None else None}


def stream(conn: psycopg.Connection, after: int | None = None, limit: int = 50) -> list[dict]:
    """Newest first. With `after`, the oldest `limit` alerts past it, so a client paging forward skips none."""
    cols = ("SELECT id, time, severity_id, title, finding->>'observer' AS observer, "
            "finding->>'container' AS container, injection_flags FROM alerts ")
    if after is None:
        return conn.execute(cols + "ORDER BY id DESC LIMIT %s", (limit,)).fetchall()
    rows = conn.execute(cols + "WHERE id > %s ORDER BY id ASC LIMIT %s", (after, limit)).fetchall()
    return rows[::-1]


def cases(conn: psycopg.Connection) -> list[dict]:
    return conn.execute(
        f"SELECT c.id, c.title, c.severity_id, c.triage_verdict AS verdict, c.triage_summary AS summary, "
        f"c.last_seen, (SELECT count(*) FROM case_alerts ca WHERE ca.case_id = c.id) AS n, "
        f"{FRESH_SQL} AS fresh, {ENTITIES} AS entities "
        f"FROM cases c WHERE c.status = 'open' ORDER BY c.last_seen DESC").fetchall()


def case(conn: psycopg.Connection, case_id: int, max_alerts: int = 200) -> dict | None:
    c = conn.execute(
        f"SELECT c.id, c.title, c.status, c.severity_id, c.opened_at, c.last_seen, c.triage_verdict AS verdict, "
        f"c.triage_severity AS triage_severity, c.triage_summary AS summary, c.confirmed_verdict, {FRESH_SQL} AS fresh, "
        f"{ENTITIES} AS entities, (SELECT count(*) FROM case_alerts ca WHERE ca.case_id = c.id) AS total "
        f"FROM cases c WHERE c.id = %s", (case_id,)).fetchone()
    if not c:
        return None
    c["alerts"] = conn.execute(
        "SELECT a.id, a.time, a.severity_id, a.title, a.injection_flags, a.finding->>'observer' AS observer "
        "FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
        "ORDER BY a.time DESC, a.id DESC LIMIT %s", (case_id, max_alerts)).fetchall()
    ok = conn.execute("SELECT output, model FROM agent_steps WHERE case_id = %s AND agent = 'triage' AND status = 'ok' "
                      "ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    out = (ok or {}).get("output") or {}
    c["guard_reason"] = (out.get("guard") or {}).get("reason")
    c["cited"], c["reasons"], c["model"] = out.get("cited_alert_ids", []), out.get("reasons", []), (ok or {}).get("model")
    inv = conn.execute("SELECT output FROM agent_steps WHERE case_id = %s AND agent = 'investigate' AND status = 'ok' "
                       "ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    if inv and inv["output"]:
        n = inv["output"].get("note") or {}
        c["investigation"] = {k: n.get(k) for k in ("summary", "verdict", "techniques", "scope")}
        c["investigation"]["verdict"] = effective_verdict(inv["output"])
        c["investigation"]["guard_reason"] = (inv["output"].get("guard") or {}).get("reason")
        c["investigation"]["timeline"] = inv["output"].get("timeline", [])
    else:
        c["investigation"] = None
    c["actions"] = conn.execute(
        "SELECT id, kind, target, params, rationale, cited, proposed_by, status, policy_reason, decided_by, "
        "decided_at, decision_note, executed_at, result, created_at FROM actions WHERE case_id = %s ORDER BY id",
        (case_id,)).fetchall()
    c["memory"] = memory.lookup(conn, case_id, None)  # entity overlap only: no model call on a page read
    c["runs"] = conn.execute(
        "SELECT id, created_at, agent, status, model, input_tokens, output_tokens, output->>'error' AS error, "
        "prompt IS NOT NULL AS has_prompt FROM agent_steps WHERE case_id = %s ORDER BY id DESC", (case_id,)).fetchall()
    return c


AGENTS = ("triage", "investigate", "respond")

_VERDICT = {"triage": "coalesce(s.output->'guard'->>'verdict', s.output->>'verdict')",
            "investigate": "coalesce(s.output->'guard'->>'verdict', s.output->'note'->>'verdict')",
            "respond": "CASE WHEN jsonb_typeof(s.output->'action_ids') = 'array' "
                       "THEN jsonb_array_length(s.output->'action_ids') || ' proposed' END"}


def agent_lanes(conn: psycopg.Connection, limit: int = 5) -> list[dict]:
    """Per agent: queue counts, tokens in the last hour, and up to `limit` items (waiting actions, running jobs,
    newest steps, in that order)."""
    lanes = []
    for agent in AGENTS:
        q = conn.execute(
            "SELECT count(*) FILTER (WHERE status = 'pending') AS pending, "
            "count(*) FILTER (WHERE status = 'running') AS running FROM jobs WHERE kind = %s", (agent,)).fetchone()
        tok = conn.execute(
            "SELECT coalesce(sum(input_tokens + output_tokens), 0) AS t FROM agent_steps "
            "WHERE agent = %s AND created_at > now() - interval '1 hour'", (agent,)).fetchone()["t"]
        items = []
        if agent == "respond":
            items += conn.execute(
                "SELECT 'action' AS kind, id, case_id, status, kind || ' ' || target AS label, created_at AS at "
                "FROM actions WHERE status = 'proposed' ORDER BY id LIMIT %s", (limit,)).fetchall()
        items += conn.execute(
            "SELECT 'job' AS kind, id, case_id, status, created_at AS at FROM jobs "
            "WHERE kind = %s AND status = 'running' ORDER BY id LIMIT %s", (agent, limit)).fetchall()
        items += conn.execute(
            f"SELECT 'step' AS kind, s.id, s.case_id, s.status, {_VERDICT[agent]} AS verdict, "
            f"s.input_tokens + s.output_tokens AS tokens, s.created_at AS at, s.output->>'error' AS error, "
            f"EXISTS (SELECT 1 FROM alerts a WHERE a.id = ANY(s.input_alert_ids) "
            f"AND cardinality(a.injection_flags) > 0) AS injected "
            f"FROM agent_steps s WHERE s.agent = %s ORDER BY s.created_at DESC, s.id DESC LIMIT %s",
            (agent, limit)).fetchall()
        lane = {"agent": agent, "pending": q["pending"], "running": q["running"], "tokens_1h": int(tok),
                "items": items[:limit]}
        if agent == "respond":  # all of them: the rows stop at `limit`
            lane["waiting_actions"] = conn.execute(
                "SELECT count(*) AS n FROM actions WHERE status = 'proposed'").fetchone()["n"]
        lanes.append(lane)
    return lanes


def step_prompt(conn: psycopg.Connection, step_id: int) -> dict | None:
    return conn.execute("SELECT id, prompt FROM agent_steps WHERE id = %s", (step_id,)).fetchone()


def attack_paths(conn: psycopg.Connection, ip_to_node: dict[str, str], now: datetime,
                 window_s: int = 900) -> list[dict]:
    """Edges src node -> dst node: alerts in the window whose src_ip is one lab node and whose subject asset is
    another."""
    nodes = set(ip_to_node.values())
    counts: dict[tuple[str, str], int] = {}
    for r in conn.execute(
            "SELECT a.finding->>'src_ip' AS src_ip, e.value AS dst FROM alerts a "
            "JOIN alert_entities ae ON ae.alert_id = a.id JOIN entities e ON e.id = ae.entity_id AND e.type = 'asset' "
            "WHERE a.time > %s AND a.time <= %s AND a.finding->>'src_ip' = ANY(%s)",
            (now - timedelta(seconds=window_s), now, list(ip_to_node))):
        src = ip_to_node[r["src_ip"]]
        if r["dst"] in nodes and r["dst"] != src:
            counts[(src, r["dst"])] = counts.get((src, r["dst"]), 0) + 1
    return [{"src": s, "dst": d, "count": n} for (s, d), n in sorted(counts.items())]


def node_alerts(conn: psycopg.Connection, window_s: int = 900) -> dict[str, int]:
    """Alerts in the window per asset (container or reporting host)."""
    return {r["value"]: r["n"] for r in conn.execute(
        "SELECT e.value, count(DISTINCT a.id) AS n FROM alerts a JOIN alert_entities ae ON ae.alert_id = a.id "
        "JOIN entities e ON e.id = ae.entity_id AND e.type = 'asset' "
        "WHERE a.time > now() - make_interval(secs => %s) GROUP BY e.value", (window_s,))}


def node_cases(conn: psycopg.Connection) -> dict[str, dict]:
    """Per asset: the open case with the worst verdict naming it (malicious, suspicious, not judged, benign;
    newest first among equals), and its triage verdict (None = not judged yet)."""
    return {r["value"]: {"case_id": r["id"], "verdict": r["verdict"]} for r in conn.execute(
        "SELECT DISTINCT ON (e.value) e.value, c.id, c.triage_verdict AS verdict FROM cases c "
        "JOIN case_alerts ca ON ca.case_id = c.id JOIN alert_entities ae ON ae.alert_id = ca.alert_id "
        "JOIN entities e ON e.id = ae.entity_id AND e.type = 'asset' "
        "WHERE c.status = 'open' ORDER BY e.value, CASE c.triage_verdict WHEN 'malicious' THEN 0 "
        "WHEN 'suspicious' THEN 1 WHEN 'benign' THEN 3 ELSE 2 END, c.last_seen DESC, c.id DESC")}


def first_ok_triage(conn: psycopg.Connection, alert_uid: str) -> datetime | None:
    """First ok triage suggestion whose input included this source doc's alert."""
    r = conn.execute(
        "SELECT min(s.created_at) AS t FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id "
        "JOIN agent_steps s ON s.case_id = ca.case_id AND s.agent = 'triage' AND s.status = 'ok' "
        "AND a.id = ANY(s.input_alert_ids) "
        "WHERE a.uid = %s", (alert_uid,)).fetchone()
    return r["t"]
