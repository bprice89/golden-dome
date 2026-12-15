"""Closing a case from mission control: the one write route, guarded like the attack console."""
import pytest
from starlette.testclient import TestClient

from gd.agents.triage import triage_case
from gd.mission.app import create_app
from gd.pipeline.ingest import ingest_findings

from helpers import falco
from test_triage import FakeLLM, note

pytestmark = pytest.mark.core

OK = {"x-gd-action": "1", "origin": "http://127.0.0.1:8900"}


@pytest.fixture
def case_id(conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    conn.commit()
    return 1


@pytest.fixture
def client(mission_settings, tmp_path):
    return TestClient(create_app(mission_settings, runs_dir=tmp_path), base_url="http://127.0.0.1:8900")


def _status(conn, cid):
    return conn.execute("SELECT status FROM cases WHERE id = %s", (cid,)).fetchone()["status"]


def test_close_from_board_is_audited(client, conn, case_id):
    r = client.post(f"/api/case/{case_id}/close", json={"reason": "lab test"}, headers=OK)
    assert r.status_code == 200, r.text
    assert _status(conn, case_id) == "closed"
    a = conn.execute("SELECT actor, payload FROM audit_log WHERE action = 'case.close'").fetchone()
    assert (a["actor"], a["payload"]["reason"]) == ("mission-control", "lab test")


@pytest.mark.parametrize("headers", [{}, {"x-gd-action": "1"}, {**OK, "origin": "http://evil.example"},
                                     {"origin": OK["origin"]}, {**OK, "origin": "null"},
                                     {**OK, "origin": "http://127.0.0.1:8901"}])
def test_close_needs_header_and_same_origin(client, conn, case_id, headers):
    # A form or another site's page can't send the custom header or our Origin.
    assert client.post(f"/api/case/{case_id}/close", json={"reason": "x"}, headers=headers).status_code == 403
    assert _status(conn, case_id) == "open"


@pytest.mark.parametrize("body", [{"reason": "  "}, {}, {"reason": 5}, {"reason": "x" * 501}, {"reason": "a\u0000b"}])
def test_close_needs_a_real_reason(client, conn, case_id, body):
    assert client.post(f"/api/case/{case_id}/close", json=body, headers=OK).status_code == 400
    assert _status(conn, case_id) == "open"


def test_close_rejects_non_json(client, conn, case_id):
    r = client.post(f"/api/case/{case_id}/close", content=b"reason=x", headers=OK)
    assert r.status_code == 400 and _status(conn, case_id) == "open"


def test_close_twice_is_conflict(client, case_id):
    assert client.post(f"/api/case/{case_id}/close", json={"reason": "a"}, headers=OK).status_code == 200
    assert client.post(f"/api/case/{case_id}/close", json={"reason": "a"}, headers=OK).status_code == 409


def test_get_never_closes(client, conn, case_id):
    # GET falls through to static files (404); only POST reaches the close route.
    assert client.get(f"/api/case/{case_id}/close", headers=OK).status_code in (404, 405)
    assert _status(conn, case_id) == "open"


@pytest.mark.parametrize("method", ["put", "delete", "patch", "options"])
def test_other_methods_refused_and_no_cors(client, conn, case_id, method):
    # The CSRF guard relies on the app never answering a CORS preflight.
    r = getattr(client, method)(f"/api/case/{case_id}/close", headers=OK)
    assert r.status_code == 405 and "access-control-allow-origin" not in r.headers
    assert _status(conn, case_id) == "open"


def test_unknown_case_is_conflict(client):
    assert client.post("/api/case/999/close", json={"reason": "x"}, headers=OK).status_code == 409


def test_db_failure_is_502_and_nothing_changes(mission_settings, tmp_path, conn, case_id):
    bad = mission_settings.model_copy(update={"pg_dsn": "host=127.0.0.1 port=1 connect_timeout=1"})
    c = TestClient(create_app(bad, runs_dir=tmp_path), base_url="http://127.0.0.1:8900")
    assert c.post(f"/api/case/{case_id}/close", json={"reason": "x"}, headers=OK).status_code == 502
    assert _status(conn, case_id) == "open"
