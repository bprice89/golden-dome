"""Containment from mission control: approve, reject, undo; contained machines; time to contain."""
import pytest
from starlette.testclient import TestClient

from gd.actions import store
from gd.actions.store import Proposal
from gd.mission.app import create_app
from gd.pipeline.ingest import ingest_findings
from helpers import case_of, falco
from test_mission_coverage import FakeLab, FakeWazuh

pytestmark = pytest.mark.core
OK = {"x-gd-action": "1", "origin": "http://127.0.0.1:8900"}


class FakeSend:
    def __init__(self, ok=True, result=None):
        self.ok, self.result, self.calls = ok, result if result is not None else {"networks": ["gd-dmz"]}, []

    def __call__(self, settings, action, op):
        self.calls.append((action["id"], op))
        return (self.ok, self.result if self.ok else {"error": "executor unreachable: refused"})


@pytest.fixture
def send():
    return FakeSend()


@pytest.fixture
def client(mission_settings, tmp_path, send):
    app = create_app(mission_settings, FakeLab(), FakeWazuh(), runs_dir=tmp_path, send=send)
    return TestClient(app, base_url="http://127.0.0.1:8900")


def _action(conn, settings, kind="isolate_container", target="gd-dvwa", **kw):
    (aid,) = ingest_findings(conn, [(falco(target), {})], settings)
    c = case_of(conn, aid)
    a = store.add(conn, c, Proposal(kind=kind, target=target, rationale="shell", cited_ids=[f"alert:{aid}"], **kw),
                  "agent", None, actor="respond")
    conn.commit()
    return c, a


def _status(conn, a):
    conn.commit()
    return conn.execute("SELECT status FROM actions WHERE id = %s", (a,)).fetchone()["status"]


def test_approve_executes_and_records(client, conn, settings, send):
    _, a = _action(conn, settings)
    r = client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    assert r.status_code == 200, r.text
    assert r.json() == {"status": "executed", "result": {"networks": ["gd-dmz"]}}
    assert send.calls == [(a, "do")] and _status(conn, a) == "executed"


@pytest.mark.parametrize("headers", [{}, {"x-gd-action": "1"}, {**OK, "origin": "http://evil.example"}])
@pytest.mark.parametrize("verb", ["approve", "reject", "undo"])
def test_needs_own_page(client, conn, settings, send, headers, verb):
    _, a = _action(conn, settings)
    assert client.post(f"/api/action/{a}/{verb}", json={"note": "x"}, headers=headers).status_code == 403
    assert send.calls == []


def test_double_approve_409(client, conn, settings, send):
    _, a = _action(conn, settings)
    assert client.post(f"/api/action/{a}/approve", json={}, headers=OK).status_code == 200
    assert client.post(f"/api/action/{a}/approve", json={}, headers=OK).status_code == 409
    assert len(send.calls) == 1


def test_executor_down_marks_failed_then_retry_works(client, conn, settings, send):
    _, a = _action(conn, settings)
    send.ok = False
    r = client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    assert r.status_code == 200 and r.json()["status"] == "failed" and "unreachable" in r.json()["result"]["error"]
    assert _status(conn, a) == "failed"
    send.ok = True
    assert client.post(f"/api/action/{a}/approve", json={}, headers=OK).json()["status"] == "executed"


def test_approve_on_closed_case_409_but_undo_works(client, conn, settings, send):
    c, a = _action(conn, settings)
    assert client.post(f"/api/action/{a}/approve", json={}, headers=OK).status_code == 200
    _, b = _action(conn, settings, kind="pause_container", target="gd-ssh")
    conn.execute("UPDATE cases SET status = 'closed'")
    conn.commit()
    assert client.post(f"/api/action/{b}/approve", json={}, headers=OK).status_code == 409
    r = client.post(f"/api/action/{a}/undo", json={}, headers=OK)
    assert r.status_code == 200 and r.json()["status"] == "undone" and send.calls[-1] == (a, "undo")


def test_failed_undo_keeps_executed(client, conn, settings, send):
    _, a = _action(conn, settings)
    client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    send.ok = False
    r = client.post(f"/api/action/{a}/undo", json={}, headers=OK)
    assert r.status_code == 200 and r.json()["status"] == "executed" and "error" in r.json()["result"]
    assert _status(conn, a) == "executed"


def test_reject_needs_note(client, conn, settings, send):
    _, a = _action(conn, settings)
    assert client.post(f"/api/action/{a}/reject", json={}, headers=OK).status_code == 400
    r = client.post(f"/api/action/{a}/reject", json={"note": "false positive"}, headers=OK)
    assert r.status_code == 200 and r.json() == {"status": "rejected"} and send.calls == []
    assert client.post(f"/api/action/{a}/reject", json={"note": "again"}, headers=OK).status_code == 409


def test_undo_kill_process_409(client, conn, settings, send):
    (aid,) = ingest_findings(conn, [(falco("gd-dvwa", pid=4242), {})], settings)
    a = store.add(conn, case_of(conn, aid), Proposal(kind="kill_process", target="gd-dvwa", pid=4242,
                                                     rationale="r", cited_ids=[]), "agent", None, actor="r")
    conn.commit()
    client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    assert client.post(f"/api/action/{a}/undo", json={}, headers=OK).status_code == 409


def test_unknown_action_409(client):
    assert client.post("/api/action/999999/approve", json={}, headers=OK).status_code == 409


def test_case_lists_actions(client, conn, settings):
    c, a = _action(conn, settings)
    acts = client.get(f"/api/case/{c}").json()["actions"]
    assert [(x["id"], x["kind"], x["target"], x["status"], x["rationale"]) for x in acts] == \
        [(a, "isolate_container", "gd-dvwa", "proposed", "shell")]


def test_nodes_show_contained(client, conn, settings):
    _, a = _action(conn, settings)
    client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    nodes = {n["name"]: n for n in client.get("/api/nodes").json()}
    assert nodes["gd-dvwa"]["contained"] == "isolated" and nodes["gd-kali"]["contained"] is None


def test_scoreboard_time_to_contain(client, conn, settings):
    c, a = _action(conn, settings)
    assert client.get("/api/scoreboard").json()["time_to_contain_s"] is None
    client.post(f"/api/action/{a}/approve", json={}, headers=OK)
    conn.execute("UPDATE cases SET opened_at = now() - interval '90 seconds' WHERE id = %s", (c,))
    conn.commit()
    ttc = client.get("/api/scoreboard").json()["time_to_contain_s"]
    assert 85 <= ttc <= 120
