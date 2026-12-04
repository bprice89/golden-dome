import pytest

from gd.agents.llm import LLMResult
from gd.agents.triage import PROMPT_VERSION, triage_case
from gd.pipeline.ingest import ingest_findings
from helpers import falco

pytestmark = pytest.mark.core


class FakeLLM:
    model = "fake"

    def __init__(self, data=None, exc=None):
        self.data, self.exc, self.calls = data, exc, []

    def complete_json(self, system, user, schema):
        self.calls.append((system, user, schema))
        if self.exc:
            raise self.exc
        data = self.data(user) if callable(self.data) else self.data
        return LLMResult(data=data, input_tokens=100, output_tokens=20, model="fake")


def note(ids, verdict="suspicious"):
    return {"verdict": verdict, "severity": "high", "summary": "Shell spawned in DVWA.",
            "reasons": ["shell from web server"], "cited_alert_ids": ids}


def make_case(conn, settings, n=1):
    ids = ingest_findings(conn, [(falco("gd-dvwa", i * 0.1), {}) for i in range(n)], settings)
    case_id = conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (ids[0],)).fetchone()["case_id"]
    return case_id, ids


def step(conn):
    return conn.execute("SELECT * FROM agent_steps ORDER BY id DESC LIMIT 1").fetchone()


def test_writes_suggestion_and_step(conn, settings):
    case_id, ids = make_case(conn, settings)
    out = triage_case(conn, case_id, FakeLLM(note(ids)), settings)
    assert out.verdict == "suspicious"
    c = conn.execute("SELECT * FROM cases WHERE id = %s", (case_id,)).fetchone()
    assert (c["triage_verdict"], c["status"]) == ("suspicious", "open")
    s = step(conn)
    assert (s["status"], s["model"], s["prompt_version"], s["input_tokens"], s["output_tokens"]) == \
        ("ok", "fake", PROMPT_VERSION, 100, 20)
    assert s["input_alert_ids"] == ids
    assert conn.execute("SELECT action FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()["action"] == \
        "triage.suggested"


def test_rejects_foreign_alert_ids(conn, settings):
    case_id, ids = make_case(conn, settings)
    assert triage_case(conn, case_id, FakeLLM(note(ids + [99999])), settings) is None
    assert step(conn)["status"] == "rejected"
    assert conn.execute("SELECT triage_verdict FROM cases WHERE id = %s", (case_id,)).fetchone()["triage_verdict"] is None


def test_invalid_output_rejected(conn, settings):
    case_id, _ = make_case(conn, settings)
    assert triage_case(conn, case_id, FakeLLM({"verdict": "pwned"}), settings) is None
    s = step(conn)
    assert s["status"] == "rejected" and s["input_tokens"] == 100  # rejected calls still count


def test_budget_exceeded_skips_llm(conn, settings):
    case_id, ids = make_case(conn, settings)
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, input_tokens, output_tokens) "
                 "VALUES (%s, 'triage', 'ok', 29000, 1000)", (case_id,))
    llm = FakeLLM(note(ids))
    assert triage_case(conn, case_id, llm, settings) is None
    assert llm.calls == [] and step(conn)["status"] == "budget_exceeded"


def test_prompt_caps_alerts(conn, settings):
    case_id, ids = make_case(conn, settings, n=25)
    llm = FakeLLM(lambda user: note([ids[-1]]))
    triage_case(conn, case_id, llm, settings)
    user = llm.calls[0][1]
    assert user.count("</alert_data") == 20 and "5 older alerts omitted" in user
    assert f'<alert_data id="{ids[0]}"' not in user  # oldest dropped


def test_alert_text_only_inside_data_blocks(conn, settings):
    case_id, ids = make_case(conn, settings)
    llm = FakeLLM(note(ids))
    triage_case(conn, case_id, llm, settings)
    system, user, schema = llm.calls[0]
    assert "shell in gd-dvwa" not in system
    nonce = user.split('nonce="')[1].split('"')[0]
    assert len(nonce) >= 16 and f'nonce="{nonce}"' in user
    assert schema["properties"]["verdict"]["enum"] == ["benign", "suspicious", "malicious", "unknown"]


def test_llm_transport_error_propagates(conn, settings):
    case_id, _ = make_case(conn, settings)
    with pytest.raises(ConnectionError):
        triage_case(conn, case_id, FakeLLM(exc=ConnectionError("ollama down")), settings)
