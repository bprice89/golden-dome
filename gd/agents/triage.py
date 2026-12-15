"""Suggest-only triage: one schema-constrained LLM call per case run. Never changes case status."""
import secrets
from datetime import timedelta
from pathlib import Path
from typing import Literal

import psycopg
from psycopg.types.json import Jsonb
from pydantic import BaseModel, Field, ValidationError

from gd import memory, queue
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


def _over_budget(conn, case_id: int, settings: Settings):
    """(retry_at, spent) when the case's triage spend in the last budget_window_s reaches the budget, where
    retry_at is when enough of it ages out; (None, spent) otherwise."""
    rows = conn.execute(
        "SELECT created_at, input_tokens + output_tokens AS n FROM agent_steps WHERE case_id = %s "
        "AND agent = 'triage' AND created_at > now() - make_interval(secs => %s) ORDER BY created_at",
        (case_id, settings.budget_window_s)).fetchall()
    spent = left = sum(r["n"] for r in rows)
    if spent < settings.case_token_budget:
        return None, spent
    for r in rows:
        left -= r["n"]
        if left < settings.case_token_budget:
            return r["created_at"] + timedelta(seconds=settings.budget_window_s), spent
    raise AssertionError("unreachable: dropping every row leaves 0 < budget")


def _memory_blocks(conn, case: dict, embedder, nonce: str) -> tuple[str, list[int]]:
    """Confirmed verdicts on similar past cases. Never for high-severity cases, and never a memory
    flagged repeat_benign (a pattern confirmed benign suspiciously often)."""
    if case["severity_id"] >= memory.HIGH_SEVERITY:
        return "", []
    rows = [m for m in memory.lookup(conn, case["id"], embedder, limit=3) if not m["repeat_benign"]]
    blocks = [render_evidence_block(f"memory:{m['memory_id']}", {k: m[k] for k in (
        "verdict", "notes", "score", "age_days", "case_id")}, nonce) for m in rows]
    return "\n".join(blocks), [m["memory_id"] for m in rows]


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
    mem_text, mem_shown = _memory_blocks(conn, case, embedder, nonce)
    prompt, shown = _prompt(case, alerts, len(case_alert_ids), nonce, settings.max_prompt_chars - len(mem_text))
    if mem_text:
        prompt += "\nConfirmed verdicts on similar past cases:\n" + mem_text

    retry_at, spent = _over_budget(conn, case_id, settings)
    if retry_at:
        # Try again once enough of this window's spend ages out; the pending job also absorbs
        # re-triage requests from new alerts until then, so one skip row per window.
        _step(conn, case_id, job_id, "budget_exceeded", shown, llm.model,
              {"spent": spent, "retry_at": retry_at.isoformat()})
        audit.append(conn, "triage", "triage.budget_exceeded", {"case_id": case_id, "spent": spent})
        # One statement: create the retry, or push an already-pending triage job back to it.
        conn.execute("INSERT INTO jobs (kind, case_id, not_before) VALUES ('triage', %s, %s) "
                     "ON CONFLICT (kind, case_id) WHERE status = 'pending' "
                     "DO UPDATE SET not_before = greatest(jobs.not_before, EXCLUDED.not_before)", (case_id, retry_at))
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

    if conn.execute("UPDATE cases SET triage_verdict = %s, triage_severity = %s, triage_summary = %s, "
                    "triage_at = now() WHERE id = %s AND status = 'open'",
                    (note.verdict, note.severity, note.summary, case_id)).rowcount == 0:
        _step(conn, case_id, job_id, "closed", shown, res.model, note.model_dump(), res, prompt)
        return None  # closed while the model was thinking; spend recorded, no suggestion
    _step(conn, case_id, job_id, "ok", shown, res.model, note.model_dump(), res, prompt)
    audit.append(conn, "triage", "triage.suggested", {"case_id": case_id, "verdict": note.verdict,
                                                      "model": res.model, "prompt_version": PROMPT_VERSION})
    if note.verdict in ("suspicious", "malicious"):
        _enqueue_investigate(conn, case_id, settings)
    return note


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
