"""Case memory (spec 7.3): verdicts an analyst confirmed, found again by shared entities or by
embedding similarity, fading with age. Agents read it; only confirm_case (a human action) writes it."""
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from typing import Protocol

import httpx
import psycopg

from gd import queue
from gd.store import audit

log = logging.getLogger("gd")
VERDICTS = ("benign", "suspicious", "malicious")
SOURCES = ("analyst", "fixture")
HALF_LIFE_DAYS = 30
MIN_SCORE = 0.35
REPEAT_WINDOW = timedelta(days=14)
REPEAT_PRIOR = 2          # this many earlier benign confirmations of one pattern flag the next one
HIGH_SEVERITY = 4         # cases at or above this never get memory in their prompt


class Embedder(Protocol):
    model: str

    def embed(self, text: str) -> list[float]: ...


class OllamaEmbedder:
    def __init__(self, url: str, model: str, transport: httpx.BaseTransport | None = None):
        self.model = model
        self._client = httpx.Client(base_url=url, timeout=60, transport=transport)

    def embed(self, text: str) -> list[float]:
        r = self._client.post("/api/embed", json={"model": self.model, "input": text})
        r.raise_for_status()
        return r.json()["embeddings"][0]


def _profile(conn: psycopg.Connection, case_id: int) -> dict:
    """What a case is about: its entities ("type:value"), ATT&CK techniques and alert titles."""
    ents = sorted(r["e"] for r in conn.execute(
        "SELECT DISTINCT e.type || ':' || e.value AS e FROM case_alerts ca "
        "JOIN alert_entities ae ON ae.alert_id = ca.alert_id JOIN entities e ON e.id = ae.entity_id "
        "WHERE ca.case_id = %s", (case_id,)))
    techs = sorted(r["t"] for r in conn.execute(
        "SELECT DISTINCT unnest(a.attacks) AS t FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s", (case_id,)))
    titles = [r["title"] for r in conn.execute(
        "SELECT DISTINCT a.title FROM case_alerts ca JOIN alerts a ON a.id = ca.alert_id "
        "WHERE ca.case_id = %s ORDER BY a.title LIMIT 10", (case_id,))]
    return {"entities": ents, "techniques": techs, "titles": titles}


def _signature(p: dict) -> str:
    """The "pattern": what fired (techniques, titles) and where (assets)."""
    assets = sorted(e for e in p["entities"] if e.startswith("asset:"))
    parts = ["|".join(p["techniques"]), "|".join(sorted(p["titles"])), "|".join(assets)]
    return hashlib.sha256("#".join(parts).encode()).hexdigest()


def _features(techniques, titles) -> set[str]:
    return {f"t:{t}" for t in techniques} | {f"r:{t}" for t in titles}


def _text(p: dict, notes: str = "") -> str:
    return "\n".join([" ; ".join(p["titles"]), " ".join(p["techniques"]), " ".join(p["entities"]), notes]).strip()


def _vec(v: list[float]) -> str:
    return "[" + ",".join(f"{x:.7g}" for x in v) + "]"


def confirm_case(conn: psycopg.Connection, case_id: int, verdict: str, notes: str, actor: str,
                 source: str = "analyst") -> int | None:
    """Record an analyst's verdict as memory. None if the case is missing, closed or already confirmed."""
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {VERDICTS}")
    if not isinstance(notes, str) or not notes.strip():
        raise ValueError("notes required")
    if source not in SOURCES:
        raise ValueError(f"source must be one of {SOURCES}")
    case = conn.execute("SELECT id FROM cases WHERE id = %s AND status = 'open' AND confirmed_verdict IS NULL "
                        "FOR UPDATE", (case_id,)).fetchone()
    if not case:
        return None
    p = _profile(conn, case_id)
    sig = _signature(p)
    prior = conn.execute(
        "SELECT count(*)::int AS n FROM memory WHERE verdict = 'benign' AND signature = %s AND confirmed_at >= now() - %s",
        (sig, REPEAT_WINDOW)).fetchone()["n"]
    repeat = verdict == "benign" and prior >= REPEAT_PRIOR
    row = conn.execute(
        "INSERT INTO memory (case_id, verdict, notes, entities, techniques, titles, signature, source, confirmed_by, "
        "confirmed_at, repeat_benign) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,now(),%s) "
        "ON CONFLICT (case_id) DO NOTHING RETURNING id",
        (case_id, verdict, notes.strip(), p["entities"], p["techniques"], p["titles"], sig, source, actor,
         repeat)).fetchone()
    if not row:
        return None
    conn.execute("UPDATE cases SET confirmed_verdict = %s, confirmed_at = now() WHERE id = %s", (verdict, case_id))
    audit.append(conn, actor, "memory.confirm", {"case_id": case_id, "memory_id": row["id"], "verdict": verdict,
                                                 "source": source})
    if repeat:
        # Many "benign" confirmations of one pattern is how an attacker would train the system; surface it.
        audit.append(conn, "memory", "memory.repeat_benign", {"case_id": case_id, "memory_id": row["id"],
                                                              "prior": prior, "signature": sig})
    queue.enqueue(conn, "memory_embed", case_id)
    return row["id"]


def embed_job(conn: psycopg.Connection, case_id: int, embedder: Embedder) -> None:
    m = conn.execute("SELECT id, notes, entities, techniques, titles FROM memory WHERE case_id = %s "
                     "AND embedding IS NULL", (case_id,)).fetchone()
    if not m:
        return
    v = embedder.embed(_text({k: m[k] for k in ("entities", "techniques", "titles")}, m["notes"]))
    conn.execute("UPDATE memory SET embedding = %s::vector WHERE id = %s", (_vec(v), m["id"]))


def lookup(conn: psycopg.Connection, case_id: int, embedder: Embedder | None, now: datetime | None = None,
           limit: int = 5) -> list[dict]:
    """Confirmed memories like this case, best first. Score = max(entity overlap share x activity Jaccard,
    cosine similarity) x 0.5^(age/30 days); below 0.35 dropped. A missing embed model degrades to entity
    overlap."""
    now = now or datetime.now(timezone.utc)
    case = conn.execute("SELECT severity_id FROM cases WHERE id = %s", (case_id,)).fetchone()
    if not case:
        return []
    p = _profile(conn, case_id)
    scores: dict[int, float] = {}
    if p["entities"]:
        mine = _features(p["techniques"], p["titles"])
        for r in conn.execute("SELECT id, entities, techniques, titles FROM memory WHERE case_id <> %s "
                              "AND entities && %s", (case_id, p["entities"])):
            # Same machine is not enough: the activity (techniques, alert titles) must match too.
            theirs = _features(r["techniques"], r["titles"])
            same = len(mine & theirs) / len(mine | theirs) if mine | theirs else 0.0
            scores[r["id"]] = len(set(r["entities"]) & set(p["entities"])) / len(p["entities"]) * same
    if embedder is not None:
        try:
            q = _vec(embedder.embed(_text(p)))
        except (httpx.HTTPError, KeyError, ValueError) as e:
            log.warning("memory embed unavailable, entity overlap only: %s", type(e).__name__)
            q = None
        if q:
            for r in conn.execute(
                    "SELECT id, 1 - (embedding <=> %s::vector) AS sim FROM memory WHERE case_id <> %s "
                    "AND embedding IS NOT NULL ORDER BY embedding <=> %s::vector LIMIT 20", (q, case_id, q)):
                scores[r["id"]] = max(scores.get(r["id"], 0.0), float(r["sim"]))
    if not scores:
        return []
    out = []
    # A flagged pattern taints every memory of it, not only the confirmation that tripped the flag.
    for m in conn.execute("SELECT id, case_id, verdict, notes, confirmed_at, repeat_benign OR EXISTS ("
                          "SELECT 1 FROM memory m2 WHERE m2.signature = m.signature AND m2.repeat_benign) "
                          "AS repeat_benign FROM memory m WHERE id = ANY(%s)", (list(scores),)):
        age = max((now - m["confirmed_at"]).total_seconds() / 86400, 0.0)
        score = scores[m["id"]] * 0.5 ** (age / HALF_LIFE_DAYS)
        if score >= MIN_SCORE:
            out.append({"memory_id": m["id"], "case_id": m["case_id"], "verdict": m["verdict"], "notes": m["notes"],
                        "score": round(score, 4), "age_days": round(age, 1), "repeat_benign": m["repeat_benign"],
                        "withheld_high_severity": case["severity_id"] >= HIGH_SEVERITY})
    return sorted(out, key=lambda x: -x["score"])[:limit]


def make_embed_handler(settings):
    embedder = OllamaEmbedder(settings.ollama_url, settings.ollama_embed_model)
    return lambda conn, job: embed_job(conn, job.case_id, embedder)
