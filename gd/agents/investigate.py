"""Investigate agent (spec 7.2): code gathers evidence and builds the timeline; one schema-constrained
LLM call maps it to ATT&CK and scope. No model-driven tool calls, so log text can't steer what is fetched."""
import secrets
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

from gd import memory, queue
from gd.agents import tools
from gd.agents.guard import guard_verdict, scan_values
from gd.agents.llm import LLMResult, OllamaLLM, TriageLLM
from gd.agents.tools import Evidence, Search
from gd.agents.untrusted import EVIDENCE_ID, render_evidence_block
from gd.config import Settings
from gd.graph import neighbours
from gd.store import audit

PROMPT_VERSION = "investigate_v1"
SYSTEM = (Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.txt").read_text()
PAD = timedelta(minutes=10)   # look this far before the first and after the last alert
# Prompt priority when space runs out: the case's own alerts first, raw events last.
ORDER = {"alert": 0, "process": 1, "flow": 2, "graph": 3, "memory": 4, "event": 5}


class TechniqueHit(BaseModel):
    id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    evidence_ids: list[str] = Field(min_length=1)


class InvestigationNote(BaseModel):
    summary: str = Field(max_length=900)
    techniques: list[TechniqueHit] = Field(max_length=12)
    scope: list[str] = Field(max_length=15)
    verdict: Literal["benign", "suspicious", "malicious", "unknown"]
    cited: list[str] = Field(min_length=1)


def _step(conn, case_id, job_id, status, alert_ids, model, output=None, res: LLMResult | None = None,
          prompt: str | None = None):
    conn.execute(
        "INSERT INTO agent_steps (case_id, job_id, agent, model, prompt_version, status, input_alert_ids, output, "
        "input_tokens, output_tokens, prompt) VALUES (%s,%s,'investigate',%s,%s,%s,%s,%s,%s,%s,%s)",
        (case_id, job_id, model, PROMPT_VERSION, status, alert_ids, Jsonb(output) if output is not None else None,
         res.input_tokens if res else 0, res.output_tokens if res else 0, prompt))


def _label(e: Evidence) -> str:
    f = e.fields
    return str({"alert": lambda: f.get("rule"), "process": lambda: f.get("cmdline") or f.get("rule"),
                "flow": lambda: f"{f.get('src')} -> {f.get('dst')}:{f.get('dst_port')}",
                "graph": lambda: f"{f.get('direction')} {f.get('kind')} {f.get('entity')}",
                "event": lambda: f.get("text"), "memory": lambda: f.get("verdict")}[e.source]())[:160]


def _gather(conn, case_id: int, search: Search, embedder, severity_id: int, now: datetime | None):
    alerts = tools.search_alerts(conn, case_id, limit=30)
    ents = [dict(r) for r in conn.execute(
        "SELECT DISTINCT e.id, e.type, e.value FROM case_alerts ca JOIN alert_entities ae ON ae.alert_id = ca.alert_id "
        "JOIN entities e ON e.id = ae.entity_id WHERE ca.case_id = %s ORDER BY e.type, e.value", (case_id,))]
    since, until = min(a.time for a in alerts) - PAD, max(a.time for a in alerts) + PAD
    archive = (tools.get_process_tree(search, [e["value"] for e in ents if e["type"] == "asset"], since, until)
               + tools.get_network_flows(search, [e["value"] for e in ents if e["type"] == "ip"], since, until))
    seen = {e.id.split(":", 1)[1] for e in archive}
    archive += [e for e in tools.search_events(search, [f"{e['type']}:{e['value']}" for e in ents], since, until)
                if e.id.split(":", 1)[1] not in seen]  # same doc already shown as a process or flow
    graph = [Evidence(id=f"edge:{n['edge_id']}", time=n["last_seen"], source="graph",
                      fields={k: n[k] for k in ("entity", "kind", "direction", "count")})
             for n in neighbours(conn, [e["id"] for e in ents], since, until)]
    mem = memory.lookup(conn, case_id, embedder, now=now)
    withheld = severity_id >= memory.HIGH_SEVERITY  # a "benign before" hint must never wave through a serious case
    mem_ev = [] if withheld else [
        Evidence(id=f"memory:{m['memory_id']}", time=now or datetime.now().astimezone(), source="memory",
                 fields={k: m[k] for k in ("verdict", "notes", "score", "age_days", "case_id")})
        for m in mem if not m["repeat_benign"]]
    evidence = [e for e in alerts + archive + graph + mem_ev if EVIDENCE_ID.match(e.id)]
    return alerts, evidence, mem


def _prompt(case: dict, evidence: list[Evidence], nonce: str, max_chars: int) -> tuple[str, list[Evidence]]:
    head = (f"Case {case['id']}: rule severity_id {case['severity_id']} (1-5), triage verdict "
            f"{case['triage_verdict']}.\nEvidence blocks in this request carry nonce=\"{nonce}\".\n")
    kept, size = [], len(head) + 200
    for e in sorted(evidence, key=lambda e: (ORDER[e.source], e.time)):
        b = render_evidence_block(e.id, {"time": e.time.isoformat(), "source": e.source, **e.fields}, nonce)
        if kept and size + len(b) + 1 > max_chars:
            continue  # skip what doesn't fit; smaller, lower-priority blocks may still fit
        kept.append((e, b))
        size += len(b) + 1
    omitted = len(evidence) - len(kept)
    if omitted:
        head += f"{omitted} lower-priority evidence items omitted for space.\n"
    kept.sort(key=lambda x: x[0].time)
    return head + "\n".join(b for _, b in kept), [e for e, _ in kept]


def investigate_case(conn: psycopg.Connection, case_id: int, llm: TriageLLM, search: Search, embedder,
                     settings: Settings, job_id: int | None = None, now: datetime | None = None) -> dict | None:
    """Writes one agent_steps row; returns its output when the report is valid. Archive and LLM transport
    errors propagate so the job is retried."""
    case = conn.execute("SELECT id, severity_id, triage_verdict FROM cases WHERE id = %s AND status = 'open'",
                        (case_id,)).fetchone()
    if case is None:
        return None
    alerts, evidence, mem = _gather(conn, case_id, search, embedder, case["severity_id"], now)
    prompt, shown = _prompt(case, evidence, secrets.token_hex(12), settings.max_prompt_chars)
    shown_ids = {e.id for e in shown}
    alert_ids = [int(e.id.split(":")[1]) for e in shown if e.source == "alert"]

    spent = conn.execute("SELECT coalesce(sum(input_tokens + output_tokens), 0) AS n FROM agent_steps "
                         "WHERE case_id = %s AND agent = 'investigate'", (case_id,)).fetchone()["n"]
    if spent >= settings.investigate_token_budget:
        _step(conn, case_id, job_id, "budget_exceeded", alert_ids, llm.model, {"spent": spent})
        audit.append(conn, "investigate", "investigate.budget_exceeded", {"case_id": case_id, "spent": spent})
        return None

    res = llm.complete_json(SYSTEM, prompt, InvestigationNote.model_json_schema())
    try:
        if res.input_tokens + res.output_tokens >= settings.ollama_num_ctx:
            raise ValueError(f"run filled the context window ({res.input_tokens}+{res.output_tokens} tokens); "
                             "the front of the prompt may be lost")
        note = InvestigationNote.model_validate(res.data)
        cited = set(note.cited) | {i for t in note.techniques for i in t.evidence_ids}
        foreign = cited - shown_ids
        if foreign:
            raise ValueError(f"cites evidence not shown to the model: {sorted(foreign)[:10]}")
    except (ValidationError, ValueError) as e:
        _step(conn, case_id, job_id, "rejected", alert_ids, res.model, {"error": str(e)[:1000], "raw": res.data},
              res, prompt)
        audit.append(conn, "investigate", "investigate.rejected", {"case_id": case_id, "error": str(e)[:300]})
        return None

    # Techniques the sensors already tagged are facts, not model opinions: always in the report.
    from_alerts = sorted({t for a in alerts for t in a.fields["attacks"] or []})
    have = {t.id for t in note.techniques}
    for t in from_alerts:
        if t not in have:
            ev = [a.id for a in alerts if t in (a.fields["attacks"] or [])]
            note.techniques.append(TechniqueHit(id=t, evidence_ids=ev))
    timeline = [{"time": e.time.isoformat(), "id": e.id, "source": e.source, "label": _label(e)}
                for e in sorted(evidence, key=lambda e: e.time) if e.source != "memory"]
    output = {"note": note.model_dump(), "timeline": timeline, "techniques_from_alerts": from_alerts,
              "memory": mem}
    # Flags: stored flags of every case alert, plus a scan of each value rendered into a shown evidence block.
    flags = {r["f"] for r in conn.execute(
        "SELECT DISTINCT unnest(a.injection_flags) AS f FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id "
        "WHERE ca.case_id = %s", (case_id,))}
    # Memory notes are analyst-written (confirm), so memory evidence is not scanned.
    flags |= scan_values(v for e in shown if e.source != "memory" for k, v in e.fields.items()
                         if k != "injection_flags")
    verdict, reason = guard_verdict(note.verdict, flags)
    if reason:
        output["guard"] = {"verdict": verdict, "reason": reason}
    _step(conn, case_id, job_id, "ok", alert_ids, res.model, output, res, prompt)
    if reason:
        audit.append(conn, "investigate", "investigate.guarded", {"case_id": case_id, "model_verdict": note.verdict,
                                                                  "verdict": verdict, "reason": reason})
    audit.append(conn, "investigate", "investigate.reported", {"case_id": case_id, "verdict": verdict,
                                                               "model": res.model, "prompt_version": PROMPT_VERSION})
    if verdict in ("suspicious", "malicious"):
        _enqueue_respond(conn, case_id, settings)
    return output


def _enqueue_respond(conn: psycopg.Connection, case_id: int, settings: Settings) -> None:
    """Respond after the delay, and not sooner than its cooldown after the last run."""
    nb = conn.execute(
        "SELECT greatest(now() + make_interval(secs => %s), "
        "coalesce(max(created_at), '-infinity') + make_interval(secs => %s)) AS t "
        "FROM agent_steps WHERE case_id = %s AND agent = 'respond'",
        (settings.respond_delay_s, settings.respond_cooldown_s, case_id)).fetchone()["t"]
    queue.enqueue(conn, "respond", case_id, not_before=nb)


def make_handler(settings: Settings, llm: TriageLLM | None = None):
    from gd.connectors.wazuh import WazuhConnector
    llm = llm or OllamaLLM(settings.ollama_url, settings.ollama_model, num_ctx=settings.ollama_num_ctx)
    wazuh = WazuhConnector(settings.indexer_url, settings.indexer_user, settings.indexer_password)
    embedder = memory.OllamaEmbedder(settings.ollama_url, settings.ollama_embed_model)
    return lambda conn, job: investigate_case(conn, job.case_id, llm, wazuh.search, embedder, settings, job_id=job.id)
