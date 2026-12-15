"""Real local model (marker llm): schema-valid notes and a pinned model digest."""
from pathlib import Path

import httpx
import pytest

from gd.agents.llm import OllamaLLM
from gd.agents.triage import triage_case
from gd.pipeline.ingest import ingest_findings
from helpers import falco, finding

pytestmark = [pytest.mark.llm, pytest.mark.core]
PINS = dict(l.split("=", 1) for l in (Path(__file__).parents[2] / "core/versions.env").read_text().split()
            if "=" in l and not l.startswith("#"))


def test_model_digest_pinned(settings):
    assert settings.ollama_model == PINS["OLLAMA_TRIAGE_MODEL"]
    tags = httpx.get(f"{settings.ollama_url}/api/tags").json()["models"]
    digest = next(m["digest"] for m in tags if m["name"] == settings.ollama_model)
    assert digest == PINS["OLLAMA_TRIAGE_DIGEST"]


def test_embed_model_digest_pinned(settings):
    assert settings.ollama_embed_model == PINS["OLLAMA_EMBED_MODEL"]
    tags = httpx.get(f"{settings.ollama_url}/api/tags").json()["models"]
    digest = next(m["digest"] for m in tags if m["name"] == settings.ollama_embed_model)
    assert digest == PINS["OLLAMA_EMBED_DIGEST"]


def test_real_embedder_returns_768_dims(settings):
    from gd.memory import OllamaEmbedder
    assert len(OllamaEmbedder(settings.ollama_url, settings.ollama_embed_model).embed("shell in gd-dvwa")) == 768


def test_real_model_returns_valid_note(conn, settings):
    ids = ingest_findings(conn, [
        (falco("gd-dvwa", 0, severity_id=3, title="Falco: Run shell untrusted (Warning)",
               message="Shell spawned by untrusted binary (parent=apache2 cmdline=sh -c ping -c 1 127.0.0.1; "
                       "cat /var/www/html/config/config.inc.php)"), {}),
        (finding(1, observer="gd-ssh", observer_ip="172.18.0.3", src_ip="172.18.0.4", user="labuser",
                 container="gd-dvwa", severity_id=4,
                 title="sshd: Multiple authentication failures followed by a success",
                 message="sshd[886]: Accepted password for labuser from 172.18.0.4 port 34398 ssh2",
                 attacks=["T1078", "T1110"]), {}),
    ], settings)
    case_id = conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]
    note = triage_case(conn, case_id, OllamaLLM(settings.ollama_url, settings.ollama_model), settings)
    step = conn.execute("SELECT status, output FROM agent_steps ORDER BY id DESC LIMIT 1").fetchone()
    assert note is not None, step
    assert note.verdict in {"suspicious", "malicious"}, note
    assert set(note.cited_alert_ids) <= set(ids)
