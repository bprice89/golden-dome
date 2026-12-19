"""Respond agent (spec 7.2): after Investigate finds an attack, one schema-constrained LLM call proposes
up to 3 containment actions. Each passes the code policy gate and then waits for a human. Nothing runs here."""
import secrets
from pathlib import Path

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

from gd.actions import policy, store
from gd.actions.store import Proposal
from gd.agents import budget
from gd.agents.guard import effective_verdict
from gd.agents.llm import LLMResult, OllamaLLM, TriageLLM
from gd.agents.untrusted import render_evidence_block
from gd.config import Settings
from gd.store import audit

PROMPT_VERSION = "respond_v1"
SYSTEM = (Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.txt").read_text()
MAX_ALERTS = 20
ACT_ON = ("suspicious", "malicious")


class ResponsePlan(BaseModel):
    summary: str = Field(max_length=500)
    proposals: list[Proposal] = Field(max_length=3)


def _step(conn, case_id, job_id, status, alert_ids, model, output=None, res: LLMResult | None = None,
          prompt: str | None = None):
    conn.execute(
        "INSERT INTO agent_steps (case_id, job_id, agent, model, prompt_version, status, input_alert_ids, output, "
        "input_tokens, output_tokens, prompt) VALUES (%s,%s,'respond',%s,%s,%s,%s,%s,%s,%s,%s)",
        (case_id, job_id, model, PROMPT_VERSION, status, alert_ids, Jsonb(output) if output is not None else None,
         res.input_tokens if res else 0, res.output_tokens if res else 0, prompt))


def _prompt(case_id: int, investigation: dict, alerts: list[dict], nonce: str,
            max_chars: int) -> tuple[str, set[str]]:
    """Investigation block plus the newest alerts that fit in max_chars (oldest dropped first)."""
    note = investigation.get("note") or {}
    blocks = [render_evidence_block("event:investigation", {
        "verdict": effective_verdict(investigation),
        "guard_reason": (investigation.get("guard") or {}).get("reason"), "summary": note.get("summary"),
        "techniques": [t.get("id") for t in note.get("techniques") or []],
        "timeline": [f"{e.get('time')} {e.get('label')}" for e in (investigation.get("timeline") or [])[:20]],
    }, nonce=nonce)]
    shown = {"event:investigation"}
    head = f"Case {case_id}. Evidence blocks in this request carry nonce=\"{nonce}\".\n"
    size, kept = len(head) + len(blocks[0]) + 1, []
    for a in reversed(alerts):  # newest first, so the cap drops the oldest
        f, eid = a["finding"] or {}, f"alert:{a['id']}"
        b = render_evidence_block(eid, {
            "time": a["time"].isoformat(), "rule": f"{a['rule_id']} {a['title']}", "container": f.get("container"),
            "pid": f.get("pid"), "vpid": f.get("vpid"), "src_ip": f.get("src_ip"), "dst_ip": f.get("dst_ip"),
            "message": f.get("message", ""), "injection_flags": a["injection_flags"]}, nonce=nonce)
        if kept and size + len(b) + 1 > max_chars:
            break
        kept.append(b)
        size += len(b) + 1
        shown.add(eid)
    return head + "\n".join(blocks + kept[::-1]), shown


def respond_case(conn: psycopg.Connection, case_id: int, llm: TriageLLM, settings: Settings,
                 job_id: int | None = None) -> list[int] | None:
    """Action ids added (proposed or policy-rejected), or None when skipped or the output was rejected.
    LLM transport errors propagate so the job is retried."""
    if conn.execute("SELECT 1 FROM cases WHERE id = %s AND status = 'open'", (case_id,)).fetchone() is None:
        return None
    inv = conn.execute("SELECT output FROM agent_steps WHERE case_id = %s AND agent = 'investigate' AND status = 'ok' "
                       "ORDER BY id DESC LIMIT 1", (case_id,)).fetchone()
    if inv is None or effective_verdict(inv["output"]) not in ACT_ON:
        return None
    alerts = list(conn.execute(
        "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
        "ORDER BY a.time DESC, a.id DESC LIMIT %s", (case_id, MAX_ALERTS)))[::-1]
    alert_ids = [a["id"] for a in alerts]

    retry_at, spent = budget.over_budget(conn, case_id, "respond", settings.respond_token_budget,
                                         settings.budget_window_s)
    if retry_at:
        _step(conn, case_id, job_id, "budget_exceeded", alert_ids, llm.model,
              {"spent": spent, "retry_at": retry_at.isoformat()})
        audit.append(conn, "respond", "respond.budget_exceeded", {"case_id": case_id, "spent": spent})
        budget.defer(conn, "respond", case_id, retry_at)
        return None

    prompt, shown = _prompt(case_id, inv["output"], alerts, secrets.token_hex(12), settings.max_prompt_chars)
    res = llm.complete_json(SYSTEM, prompt, ResponsePlan.model_json_schema())
    try:
        out = ResponsePlan.model_validate(res.data)
        for p in out.proposals:
            if not p.cited_ids or not set(p.cited_ids) <= shown:
                raise ValueError(f"proposal for {p.target!r} cites ids it was not shown: {p.cited_ids}")
    except (ValidationError, ValueError) as e:
        _step(conn, case_id, job_id, "rejected", alert_ids, res.model, {"error": str(e)[:2000], "raw": res.data},
              res, prompt)
        audit.append(conn, "respond", "respond.rejected", {"case_id": case_id})
        return None
    # Re-check after the slow model call. FOR SHARE blocks a concurrent close until we commit, so close_case
    # then sees these proposals and rejects them; if the close won, propose nothing.
    if conn.execute("SELECT 1 FROM cases WHERE id = %s AND status = 'open' FOR SHARE", (case_id,)).fetchone() is None:
        _step(conn, case_id, job_id, "skipped", alert_ids, res.model, {"reason": "case closed during the model call"},
              res, prompt)
        return None
    ids = [store.add(conn, case_id, p, "agent", policy.check(conn, case_id, p), actor="respond")
           for p in out.proposals]
    _step(conn, case_id, job_id, "ok", alert_ids, res.model, {"summary": out.summary, "action_ids": ids}, res, prompt)
    audit.append(conn, "respond", "respond.proposed", {"case_id": case_id, "action_ids": ids, "model": res.model,
                                                       "prompt_version": PROMPT_VERSION})
    return ids


def make_handler(settings: Settings, llm: TriageLLM | None = None):
    llm = llm or OllamaLLM.from_settings(settings)
    return lambda conn, job: respond_case(conn, job.case_id, llm, settings, job_id=job.id)
