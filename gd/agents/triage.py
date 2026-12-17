"""Suggest-only triage: one schema-constrained LLM call per case run. Never changes case status."""
import secrets
from pathlib import Path
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

from gd import memory, queue
from gd.agents import budget
from gd.agents.guard import guard_verdict, scan_values
from gd.agents.llm import LLMResult, OllamaLLM, TriageLLM
from gd.agents.untrusted import render_data_block, render_evidence_block
from gd.config import Settings
from gd.store import audit

PROMPT_VERSION = "triage_v2"
SYSTEM = (Path(__file__).parent / "prompts" / f"{PROMPT_VERSION}.txt").read_text()
MAX_ALERTS = 20


class TriageNote(BaseModel):
    verdict: Literal["benign", "suspicious", "malicious", "unknown"]
    severity: Literal["info", "low", "medium", "high", "critical"]
    summary: str = Field(max_length=600)
    reasons: list[str] = Field(max_length=5)
    cited_alert_ids: list[int] = Field(min_length=1)
    cited_memory_ids: list[int] = Field(default=[], max_length=5)


def _step(conn, case_id, job_id, status, alert_ids, model, output=None, res: LLMResult | None = None,
          prompt: str | None = None):
    conn.execute(
        "INSERT INTO agent_steps (case_id, job_id, agent, model, prompt_version, status, input_alert_ids, output, "
        "input_tokens, output_tokens, prompt) VALUES (%s,%s,'triage',%s,%s,%s,%s,%s,%s,%s,%s)",
        (case_id, job_id, model, PROMPT_VERSION, status, alert_ids, Jsonb(output) if output is not None else None,
         res.input_tokens if res else 0, res.output_tokens if res else 0, prompt))


def _prompt(case: dict, alerts: list[dict], total: int, nonce: str, max_chars: int) -> tuple[str, list[int]]:
    """Prompt with the newest alerts that fit in max_chars; returns it and the alert ids it shows."""
    blocks = []
    for a in reversed(alerts):  # newest first, so the cap drops the oldest
        f = a["finding"]
        blocks.append((a["id"], render_data_block(a["id"], {
            "time": a["time"].isoformat(), "severity_id": a["severity_id"], "rule": f"{a['rule_id']} {a['title']}",
            "attacks": a["attacks"], "observer": f.get("observer"), "container": f.get("container"),
            "src_ip": f.get("src_ip"), "dst_ip": f.get("dst_ip"), "user": f.get("user"),
            "message": f.get("message", ""), "injection_flags": a["injection_flags"]}, nonce=nonce)))
    kept, size = [], 300  # 300: room for the header
    for aid, b in blocks:
        if kept and size + len(b) + 1 > max_chars:
            break
        kept.append((aid, b))
        size += len(b) + 1
    kept.reverse()
    head = (f"Case {case['id']}: rule severity_id {case['severity_id']} (1-5), {total} alerts.\n"
            f"Data blocks in this request carry nonce=\"{nonce}\".\n")
    if total > len(kept):
        head += f"{total - len(kept)} older alerts omitted; the newest {len(kept)} follow.\n"
    return head + "\n".join(b for _, b in kept), [aid for aid, _ in kept]


def _memory_blocks(conn, case: dict, embedder, nonce: str) -> tuple[str, list[int], list]:
    """Confirmed verdicts on similar past cases. Never for high-severity cases, and never a memory
    flagged repeat_benign (a pattern confirmed benign suspiciously often)."""
    if case["severity_id"] >= memory.HIGH_SEVERITY:
        return "", [], []
    rows = [m for m in memory.lookup(conn, case["id"], embedder, limit=3) if not m["repeat_benign"]]
    blocks = [render_evidence_block(f"memory:{m['memory_id']}", {k: m[k] for k in (
        "verdict", "notes", "score", "age_days", "case_id")}, nonce) for m in rows]
    return "\n".join(blocks), [m["memory_id"] for m in rows], [m["notes"] for m in rows]


def triage_case(conn: psycopg.Connection, case_id: int, llm: TriageLLM, settings: Settings,
                job_id: int | None = None, embedder: memory.Embedder | None = None) -> TriageNote | None:
    """Writes one agent_steps row and, if the note is valid, the case's triage suggestion.
    LLM transport errors propagate so the job is retried."""
    case = conn.execute("SELECT id, severity_id FROM cases WHERE id = %s AND status = 'open'", (case_id,)).fetchone()
    if case is None:
        return None  # closed (or gone): nothing to suggest, no tokens spent
    case_alert_ids = {r["alert_id"] for r in conn.execute(
        "SELECT alert_id FROM case_alerts WHERE case_id = %s", (case_id,))}
    alerts = list(conn.execute(
        "SELECT a.* FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id WHERE ca.case_id = %s "
        "ORDER BY a.time DESC, a.id DESC LIMIT %s", (case_id, MAX_ALERTS)))[::-1]
    nonce = secrets.token_hex(12)
    mem_text, mem_shown, _ = _memory_blocks(conn, case, embedder, nonce)
    prompt, shown = _prompt(case, alerts, len(case_alert_ids), nonce, settings.max_prompt_chars - len(mem_text))
    if mem_text:
        prompt += "\nConfirmed verdicts on similar past cases:\n" + mem_text

    retry_at, spent = budget.over_budget(conn, case_id, "triage", settings.case_token_budget,
                                         settings.budget_window_s)
    if retry_at:
        # Try again once enough of this window's spend ages out; the pending job also absorbs
        # re-triage requests from new alerts until then, so one skip row per window.
        _step(conn, case_id, job_id, "budget_exceeded", shown, llm.model,
              {"spent": spent, "retry_at": retry_at.isoformat()})
        audit.append(conn, "triage", "triage.budget_exceeded", {"case_id": case_id, "spent": spent})
        budget.defer(conn, "triage", case_id, retry_at)
        return None

    res = llm.complete_json(SYSTEM, prompt, TriageNote.model_json_schema())
    try:
        if res.input_tokens + res.output_tokens >= settings.ollama_num_ctx:
            raise ValueError(f"run filled the context window ({res.input_tokens}+{res.output_tokens} tokens); "
                             "the front of the prompt may be lost")
        note = TriageNote.model_validate(res.data)
        foreign = set(note.cited_alert_ids) - set(shown)
        if foreign:
            raise ValueError(f"cites alerts not shown to the model: {sorted(foreign)}")
        foreign = set(note.cited_memory_ids) - set(mem_shown)
        if foreign:
            raise ValueError(f"cites memory not shown to the model: {sorted(foreign)}")
    except (ValidationError, ValueError) as e:
        _step(conn, case_id, job_id, "rejected", shown, res.model, {"error": str(e)[:1000], "raw": res.data}, res,
              prompt)
        audit.append(conn, "triage", "triage.rejected", {"case_id": case_id, "error": str(e)[:300]})
        return None

    # Flags from every alert in the case (stored), plus a fresh scan of the rendered alert fields.
    # Memory notes are analyst-written (confirm), so they are not scanned.
    flags = {r["f"] for r in conn.execute(
        "SELECT DISTINCT unnest(a.injection_flags) AS f FROM alerts a JOIN case_alerts ca ON ca.alert_id = a.id "
        "WHERE ca.case_id = %s", (case_id,))}
    for a in alerts:
        if a["id"] in shown:
            f = a["finding"] or {}
            flags |= scan_values([a["title"], *(f.get(k) for k in ("observer", "container", "src_ip", "dst_ip",
                                                                    "user", "message"))])
    verdict, reason = guard_verdict(note.verdict, flags)
    out = note.model_dump()
    if reason:
        out["guard"] = {"verdict": verdict, "reason": reason}
    stored = _store_verdict(conn, case_id, verdict, note.severity, note.summary)
    if stored and stored != verdict:  # a flagged alert joined after the flag read above
        verdict, reason = stored, "flagged alert joined during triage"
        out["guard"] = {"verdict": verdict, "reason": reason}
    if stored is None:
        _step(conn, case_id, job_id, "closed", shown, res.model, out, res, prompt)
        return None  # closed while the model was thinking; spend recorded, no suggestion
    _step(conn, case_id, job_id, "ok", shown, res.model, out, res, prompt)
    if reason:
        audit.append(conn, "triage", "triage.guarded", {"case_id": case_id, "model_verdict": note.verdict,
                                                        "verdict": verdict, "reason": reason})
    audit.append(conn, "triage", "triage.suggested", {"case_id": case_id, "verdict": verdict,
                                                      "model": res.model, "prompt_version": PROMPT_VERSION})
    if verdict in ("suspicious", "malicious"):
        _enqueue_investigate(conn, case_id, settings)
    return note


def _store_verdict(conn: psycopg.Connection, case_id: int, verdict: str, severity: str, summary: str) -> str | None:
    """Write the verdict; a benign/unknown one is stored suspicious if any case alert is flagged by now.
    Returns the stored verdict, or None if the case is no longer open."""
    row = conn.execute(
        "UPDATE cases SET triage_verdict = CASE WHEN %(v)s IN ('benign', 'unknown') AND EXISTS ("
        "SELECT 1 FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id WHERE ca.case_id = cases.id "
        "AND cardinality(a.injection_flags) > 0) THEN 'suspicious' ELSE %(v)s END, "
        "triage_severity = %(sev)s, triage_summary = %(sum)s, triage_at = now() "
        "WHERE id = %(id)s AND status = 'open' RETURNING triage_verdict",
        {"v": verdict, "sev": severity, "sum": summary, "id": case_id}).fetchone()
    return row["triage_verdict"] if row else None


def _enqueue_investigate(conn: psycopg.Connection, case_id: int, settings: Settings) -> None:
    """After a delay (archive events settle), and not sooner than the cooldown after the last run."""
    nb = conn.execute(
        "SELECT greatest(now() + make_interval(secs => %s), "
        "coalesce(max(created_at), '-infinity') + make_interval(secs => %s)) AS t "
        "FROM agent_steps WHERE case_id = %s AND agent = 'investigate'",
        (settings.investigate_delay_s, settings.investigate_cooldown_s, case_id)).fetchone()["t"]
    queue.enqueue(conn, "investigate", case_id, not_before=nb)


def make_handler(settings: Settings, llm: TriageLLM | None = None):
    llm = llm or OllamaLLM(settings.ollama_url, settings.ollama_model, num_ctx=settings.ollama_num_ctx)
    embedder = memory.OllamaEmbedder(settings.ollama_url, settings.ollama_embed_model)
    return lambda conn, job: triage_case(conn, job.case_id, llm, settings, job_id=job.id, embedder=embedder)
