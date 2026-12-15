"""Confirming a verdict from mission control: the analyst's word goes into case memory."""
import pytest
from psycopg.types.json import Jsonb
from starlette.testclient import TestClient

from gd import memory
from gd.agents.triage import triage_case
from gd.mission.app import create_app
from gd.pipeline.ingest import ingest_findings
from helpers import falco
from test_triage import FakeLLM, note

pytestmark = pytest.mark.core
OK = {"x-gd-action": "1", "origin": "http://127.0.0.1:8900"}
GOOD = {"verdict": "benign", "notes": "nightly backup job"}


@pytest.fixture
def case_id(conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0, attacks=["T1059.004"]), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    conn.commit()
    return 1


@pytest.fixture
def client(mission_settings, tmp_path):
    return TestClient(create_app(mission_settings, runs_dir=tmp_path), base_url="http://127.0.0.1:8900")


def test_confirm_from_board_saves_memory_and_audits(client, conn, case_id):
    r = client.post(f"/api/case/{case_id}/confirm", json=GOOD, headers=OK)
    assert r.status_code == 200, r.text
    mid = r.json()["memory_id"]
    m = conn.execute("SELECT verdict, notes, confirmed_by, source FROM memory WHERE id = %s", (mid,)).fetchone()
    assert (m["verdict"], m["notes"], m["confirmed_by"], m["source"]) == \
        ("benign", "nightly backup job", "mission-control", "analyst")


@pytest.mark.parametrize("headers", [{}, {"x-gd-action": "1"}, {**OK, "origin": "http://evil.example"},
                                     {"origin": OK["origin"]}, {**OK, "origin": "null"},
                                     {**OK, "origin": "http://127.0.0.1:8901"}])
def test_confirm_needs_header_and_same_origin(client, conn, case_id, headers):
    assert client.post(f"/api/case/{case_id}/confirm", json=GOOD, headers=headers).status_code == 403
    assert conn.execute("SELECT count(*) AS n FROM memory").fetchone()["n"] == 0


@pytest.mark.parametrize("body", [{**GOOD, "verdict": "unknown"}, {**GOOD, "verdict": 1}, {"notes": "x"},
                                  {**GOOD, "notes": "  "}, {**GOOD, "notes": "x" * 501}, {**GOOD, "notes": "a\x00b"},
                                  {"verdict": "benign"}, ["benign"]])
def test_confirm_rejects_bad_body(client, conn, case_id, body):
    assert client.post(f"/api/case/{case_id}/confirm", json=body, headers=OK).status_code == 400
    assert conn.execute("SELECT count(*) AS n FROM memory").fetchone()["n"] == 0


def test_confirm_twice_is_409(client, case_id):
    assert client.post(f"/api/case/{case_id}/confirm", json=GOOD, headers=OK).status_code == 200
    assert client.post(f"/api/case/{case_id}/confirm", json={**GOOD, "verdict": "malicious"},
                       headers=OK).status_code == 409


def test_confirm_unknown_case_is_409(client):
    assert client.post("/api/case/999/confirm", json=GOOD, headers=OK).status_code == 409


def test_confirm_is_post_only(client, case_id):
    for m in ("put", "delete", "patch"):
        assert getattr(client, m)(f"/api/case/{case_id}/confirm", headers=OK).status_code == 405


def test_case_api_includes_investigation_and_memory(client, conn, case_id, settings):
    assert client.get(f"/api/case/{case_id}").json()["investigation"] is None
    report = {"note": {"summary": "web shell", "verdict": "malicious", "scope": ["asset:gd-dvwa"],
                       "techniques": [{"id": "T1059.004", "evidence_ids": ["alert:1"]}], "cited": ["alert:1"]},
              "timeline": [{"time": "2026-12-04T10:00:00+00:00", "id": "alert:1", "source": "alert", "label": "x"}],
              "techniques_from_alerts": ["T1059.004"], "memory": []}
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, output) VALUES (1, 'investigate', 'ok', %s)",
                 (Jsonb(report),))
    # another confirmed case on the same machine shows up as memory
    old = ingest_findings(conn, [(falco("gd-dvwa", 200), {})], settings)[0]  # outside the group window
    old_case = conn.execute("SELECT case_id FROM case_alerts WHERE alert_id = %s", (old,)).fetchone()["case_id"]
    memory.confirm_case(conn, old_case, "benign", "admin shell", actor="x")
    conn.commit()
    d = client.get(f"/api/case/{case_id}").json()
    inv = d["investigation"]
    assert (inv["summary"], inv["verdict"], inv["scope"]) == ("web shell", "malicious", ["asset:gd-dvwa"])
    assert inv["techniques"][0]["id"] == "T1059.004" and inv["timeline"][0]["id"] == "alert:1"
    assert [m["case_id"] for m in d["memory"]] == [old_case] and d["confirmed_verdict"] is None
