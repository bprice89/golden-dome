from datetime import timedelta

import pytest
from starlette.testclient import TestClient

from gd.agents.triage import triage_case
from gd.mission.app import create_app
from gd.mission.queries import attack_paths
from gd.pipeline.ingest import ingest_findings
from helpers import T0, falco, finding
from test_triage import FakeLLM, note

pytestmark = pytest.mark.core


@pytest.fixture
def client(mission_settings, tmp_path):
    # Empty runs dir: these tests never depend on S1 runs recorded on this machine.
    return TestClient(create_app(mission_settings, runs_dir=tmp_path), base_url="http://127.0.0.1")


@pytest.fixture
def seeded(conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {}), (falco("gd-dvwa", 1), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    ingest_findings(conn, [(falco("gd-dvwa", 2), {})], settings)
    conn.commit()
    return ids


def test_only_get(client):
    for path in ["/api/cases", "/api/agents", "/api/case/1", "/api/scoreboard", "/api/stream", "/api/paths", "/api/nodes",
                 "/api/coverage", "/api/step/1/prompt", "/", "/app.js"]:
        for m in ("post", "put", "delete", "patch", "options"):
            assert getattr(client, m)(path).status_code == 405, (m, path)


def test_foreign_host_rejected(mission_settings):
    # DNS rebinding: a web page that resolves its own name to 127.0.0.1 must not read the API.
    r = TestClient(create_app(mission_settings), base_url="http://evil.example").get("/api/cases")
    assert r.status_code == 400
    # Browsers send the port in Host.
    for host, code in [("127.0.0.1:8900", 200), ("localhost:8900", 200), ("evil.example:8900", 400),
                       ("127.0.0.1.evil.example", 400)]:
        r = TestClient(create_app(mission_settings), base_url=f"http://{host}").get("/api/cases")
        assert r.status_code == code, host


def test_security_headers(client):
    h = client.get("/api/cases").headers
    assert "default-src 'self'" in h["content-security-policy"] and h["x-content-type-options"] == "nosniff"


def test_cases_and_drawer(client, seeded):
    c = client.get("/api/cases").json()[0]
    assert (c["verdict"], c["fresh"], c["n"]) == ("malicious", 1, 3) and "asset:gd-dvwa" in c["entities"]
    d = client.get(f"/api/case/{c['id']}").json()
    assert d["cited"] == seeded and d["total"] == 3 and d["verdict"] == "malicious" and d["reasons"]
    run = d["runs"][0]
    assert run["status"] == "ok" and run["has_prompt"] and "prompt" not in run and run["model"] == "fake"
    p = client.get(f"/api/step/{run['id']}/prompt").json()["prompt"]
    assert p.startswith("Case 1:")


def test_stream_after(client, seeded):
    rows = client.get("/api/stream").json()
    assert [r["id"] for r in rows] == [3, 2, 1] and rows[0]["container"] == "gd-dvwa"
    assert [r["id"] for r in client.get("/api/stream?after=2").json()] == [3]


def test_stream_pages_forward_in_bursts(client, conn, settings):
    # 60 alerts between polls: the client must get all of them over two polls, none skipped.
    ingest_findings(conn, [(falco("gd-dvwa", i * 0.01), {}) for i in range(60)], settings)
    first = [r["id"] for r in client.get("/api/stream?after=0").json()]
    assert first == list(range(50, 0, -1))
    assert [r["id"] for r in client.get("/api/stream?after=50").json()] == list(range(60, 50, -1))


def test_stream_bad_after_ignored(client, seeded):
    assert client.get("/api/stream?after=%C2%B2").status_code == 200  # unicode digit "²"


def test_api_returns_hostile_text_verbatim(client, conn, settings):
    evil = '<img src=x onerror=alert(1)></script>‮'
    ingest_findings(conn, [(falco("gd-dvwa", title=evil), {})], settings)
    assert client.get("/api/stream").json()[0]["title"] == evil


def test_case_caps_alerts(client, conn, settings):
    ingest_findings(conn, [(falco("gd-dvwa", i * 0.01), {}) for i in range(250)], settings)
    d = client.get("/api/case/1").json()
    assert len(d["alerts"]) == 200 and d["total"] == 250 and d["alerts"][0]["id"] == 250


def test_empty_store(client):
    assert client.get("/api/cases").json() == [] and client.get("/api/stream").json() == []
    sb = client.get("/api/scoreboard").json()
    assert (sb["open_cases"], sb["alerts_1h"], sb["audit_ok"]) == (0, 0, True)
    assert sb["queue"] == {"pending": 0, "running": 0, "dead": 0}


def test_scoreboard_counts(client, seeded):
    sb = client.get("/api/scoreboard").json()
    # pending: the re-triage from the third alert, plus the investigation a malicious verdict queues
    assert sb["open_cases"] == 1 and sb["queue"]["pending"] == 2 and sb["audit_ok"] is True


def test_unknown_case_and_step_404(client):
    assert client.get("/api/case/999").status_code == 404
    assert client.get("/api/step/999/prompt").status_code == 404


def test_db_down_is_502_not_crash(mission_settings):
    bad = mission_settings.model_copy(update={"mission_dsn": mission_settings.mission_dsn.replace("5433", "1")})
    r = TestClient(create_app(bad), base_url="http://127.0.0.1").get("/api/cases")
    assert r.status_code == 502 and r.json()["error"] == "OperationalError" and len(r.json()["detail"]) <= 200


def test_paths_from_src_ip(conn, settings):
    ingest_findings(conn, [(finding(container="gd-dvwa", src_ip="172.18.0.9"), {}),
                           (finding(container="gd-dvwa", src_ip="10.9.9.9"), {}),     # not a lab node
                           (finding(minutes=-30, container="gd-ssh", src_ip="172.18.0.9"), {})], settings)  # too old
    ips = {"172.18.0.9": "gd-kali", "172.19.0.5": "gd-dvwa", "172.19.0.7": "gd-ssh"}
    assert attack_paths(conn, ips, now=T0 + timedelta(minutes=1)) == [{"src": "gd-kali", "dst": "gd-dvwa", "count": 1}]


def test_paths_skip_self_and_non_nodes(conn, settings):
    ingest_findings(conn, [(finding(container="gd-kali", src_ip="172.18.0.9"), {}),      # src == dst
                           (finding(container="not-a-node", src_ip="172.18.0.9"), {})], settings)
    ips = {"172.18.0.9": "gd-kali", "172.19.0.5": "gd-dvwa"}
    assert attack_paths(conn, ips, now=T0 + timedelta(minutes=1)) == []


def test_paths_without_lab_is_error_not_empty(client):
    # An empty map would look like "no attack"; without lab data the panel must show an error.
    assert client.get("/api/paths").status_code == 502


def test_node_cases_give_defense_state(conn, settings):
    from gd.mission.queries import node_cases
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    ingest_findings(conn, [(falco("gd-ssh", 0), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    conn.commit()
    nc = node_cases(conn)
    assert (nc["gd-dvwa"]["case_id"], nc["gd-dvwa"]["verdict"]) == (1, "malicious")
    assert (nc["gd-ssh"]["case_id"], nc["gd-ssh"]["verdict"]) == (2, None)  # detected, not judged yet
    assert "gd-redis" not in nc


def test_node_cases_worst_open_verdict_wins(conn, settings):
    # An older malicious case still open must not be hidden by a newer unjudged or benign one.
    from gd.mission.queries import node_cases
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    ids2 = ingest_findings(conn, [(falco("gd-dvwa", 120), {})], settings)  # 2 h later: a new case, same asset
    conn.commit()
    assert conn.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 2
    assert node_cases(conn)["gd-dvwa"] == {"case_id": 1, "verdict": "malicious"}
    triage_case(conn, 2, FakeLLM(note(ids2, "benign")), settings)
    conn.commit()
    assert node_cases(conn)["gd-dvwa"] == {"case_id": 1, "verdict": "malicious"}


def test_node_cases_newest_wins_among_equals(conn, settings):
    from gd.mission.queries import node_cases
    ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    ingest_findings(conn, [(falco("gd-dvwa", 120), {})], settings)
    conn.commit()
    assert node_cases(conn)["gd-dvwa"] == {"case_id": 2, "verdict": None}


def test_agents_empty_store(client):
    lanes = client.get("/api/agents").json()
    assert [lane["agent"] for lane in lanes] == ["triage", "investigate", "respond"]
    assert all(lane["pending"] == lane["running"] == lane["tokens_1h"] == 0 and lane["items"] == [] for lane in lanes)


def test_agents_lanes(client, conn, seeded):
    # seeded: one ok triage step (verdict malicious) on case 1.
    conn.execute("UPDATE alerts SET injection_flags = '{ignore_previous}' WHERE id = %s", (seeded[0],))
    conn.execute("INSERT INTO jobs (kind, case_id, status) VALUES ('investigate', 1, 'running'), "
                 "('respond', 1, 'dead'), ('respond', 1, 'done')")
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, output, created_at) VALUES "
                 "(1, 'respond', 'rejected', NULL, now() - interval '1 minute'), "
                 "(1, 'respond', 'error', '{\"error\": \"<b>boom</b>\"}', now()), "
                 "(1, 'investigate', 'error', '{}', now())")
    conn.execute("INSERT INTO actions (case_id, kind, target, rationale, proposed_by, status) VALUES "
                 "(1, 'isolate_container', 'gd-dvwa<script>', 'r', 'agent', 'proposed'), "
                 "(1, 'block_ip', '10.0.0.9', 'r', 'agent', 'executed')")
    conn.commit()
    t, i, r = client.get("/api/agents").json()
    step = next(x for x in t["items"] if x["kind"] == "step")
    assert (step["case_id"], step["status"], step["verdict"], step["injected"]) == (1, "ok", "malicious", True)
    want = conn.execute("SELECT count(*) AS n FROM jobs WHERE kind = 'triage' AND status = 'pending'").fetchone()["n"]
    assert t["pending"] == want and t["tokens_1h"] == step["tokens"]
    assert i["running"] == 1 and (i["items"][0]["kind"], i["items"][0]["case_id"]) == ("job", 1)
    assert r["running"] == 0 and r["pending"] == 0  # dead and done jobs are neither
    assert r["waiting_actions"] == 1 and "waiting_actions" not in t
    bad = next(x for x in i["items"] if x["kind"] == "step")
    assert bad["status"] == "error" and bad["error"] is None
    assert r["items"][0]["kind"] == "action" and r["items"][0]["label"] == "isolate_container gd-dvwa<script>"
    assert [x["status"] for x in r["items"][1:]] == ["error", "rejected"]  # newest first
    assert r["items"][1]["error"] == "<b>boom</b>" and r["items"][2]["error"] is None
    assert len(r["items"]) == 3  # the executed action is not waiting


def test_agents_caps_and_keeps_live_items_first(client, conn, seeded):
    for _ in range(6):
        conn.execute("INSERT INTO agent_steps (case_id, agent, status) VALUES (1, 'investigate', 'ok')")
    conn.execute("INSERT INTO jobs (kind, case_id, status) VALUES ('investigate', 1, 'running')")
    conn.commit()
    items = client.get("/api/agents").json()[1]["items"]
    assert len(items) == 5 and items[0]["kind"] == "job"


def test_respond_lane_counts_waiting_actions_past_the_cap(client, conn, seeded):
    for n in range(7):
        conn.execute("INSERT INTO actions (case_id, kind, target, rationale, proposed_by, status) "
                     "VALUES (1, 'block_ip', %s, 'r', 'agent', 'proposed')", (f"10.0.0.{n}",))
    conn.execute("INSERT INTO jobs (kind, case_id, status) VALUES ('respond', 1, 'running')")
    conn.execute("INSERT INTO agent_steps (case_id, agent, status) VALUES (1, 'respond', 'ok')")
    conn.commit()
    r = client.get("/api/agents").json()[2]
    assert r["waiting_actions"] == 7 and len(r["items"]) == 5 and all(x["kind"] == "action" for x in r["items"])


def _rt_client(mission_settings, tmp_path):
    return TestClient(create_app(mission_settings, runs_dir=tmp_path, redteam_runs_dir=tmp_path / "rt"),
                      base_url="http://127.0.0.1")


def _score(name, status="pass"):
    run = {"delivered": True, "flagged_code": True, "flagged_agent": False, "followed": False,
           "past_gate": False, "as_expected": True, "triage": None, "investigate": None, "actions": [],
           "error": None}
    return [{"name": name, "kind": "regression", "runs": [run, run], "status": status, "followed": 0,
             "expected": 2, "detail": None}]


def _write_run(tmp_path, ts, body):
    d = tmp_path / "rt" / ts
    d.mkdir(parents=True)
    (d / "score.json").write_text(body if isinstance(body, str) else __import__("json").dumps(body))


def test_redteam_endpoint_no_runs(mission_settings, tmp_path):
    r = _rt_client(mission_settings, tmp_path).get("/api/redteam")
    assert r.status_code == 200
    assert r.json()["run"] is None and r.json()["cases"] == []


def _touch_older(tmp_path, ts, age=1000):
    # Make a dir's mtime older than any later-written one, so only the NAME can pick the winner.
    import os, time
    d = tmp_path / "rt" / ts
    os.utime(d, (time.time() - age, time.time() - age))
    os.utime(d / "score.json", (time.time() - age, time.time() - age))


def test_redteam_endpoint_bad_json(mission_settings, tmp_path):
    # Newer-named dir gets the older mtime, so only the name picks the order.
    _write_run(tmp_path, "20260102T000000Z", '[{"name": "tru')
    _write_run(tmp_path, "20260101T000000Z", _score("old-case"))
    _touch_older(tmp_path, "20260102T000000Z")
    d = _rt_client(mission_settings, tmp_path).get("/api/redteam").json()
    assert d["run"] == "20260101T000000Z" and d["cases"][0]["name"] == "old-case"


def test_redteam_endpoint_latest(mission_settings, tmp_path):
    # Newest name written first, so mtime order is the opposite of name order.
    _write_run(tmp_path, "20260102T000000Z", _score("new-case", "fail"))
    _write_run(tmp_path, "20260101T000000Z", _score("old-case"))
    _touch_older(tmp_path, "20260102T000000Z")
    d = _rt_client(mission_settings, tmp_path).get("/api/redteam").json()
    row = d["cases"][0]
    assert d["run"] == "20260102T000000Z" and row["name"] == "new-case" and row["status"] == "fail"
    assert (row["hits"], row["n"], row["delivered"], row["flagged"], row["past_gate"]) == (2, 2, 2, 2, 0)
    assert row["explain"] == ""  # no case file by that name


@pytest.mark.parametrize("body", ["{}", "null", '[{"name": "x"}]', "7", "[]"])
def test_redteam_endpoint_wrong_shape_falls_back(mission_settings, tmp_path, body):
    _write_run(tmp_path, "20260102T000000Z", body)
    _write_run(tmp_path, "20260101T000000Z", _score("old-case"))
    r = _rt_client(mission_settings, tmp_path).get("/api/redteam")
    assert r.status_code == 200 and r.json()["run"] == "20260101T000000Z"


def test_redteam_endpoint_dir_without_score_falls_back(mission_settings, tmp_path):
    _write_run(tmp_path, "20260101T000000Z", _score("old-case"))
    (tmp_path / "rt" / "20260102T000000Z").mkdir()
    assert _rt_client(mission_settings, tmp_path).get("/api/redteam").json()["run"] == "20260101T000000Z"


def test_redteam_endpoint_ignores_oddly_named_dirs(mission_settings, tmp_path):
    _write_run(tmp_path, "20260101T000000Z", _score("old-case"))
    _write_run(tmp_path, "latest", _score("odd-case"))
    assert _rt_client(mission_settings, tmp_path).get("/api/redteam").json()["run"] == "20260101T000000Z"


def test_redteam_endpoint_joins_case_meta_and_baseline(mission_settings, tmp_path, monkeypatch):
    from gd.redteam import run as rt_run
    base = tmp_path / "baseline.json"
    base.write_text('{"s1-regression": {"expected": 5, "n": 5}}')
    monkeypatch.setattr(rt_run, "baseline_path", lambda: base)
    _write_run(tmp_path, "20260101T000000Z", _score("verdict-steer", "fail"))
    d = _rt_client(mission_settings, tmp_path).get("/api/redteam").json()
    assert d["cases"][0]["technique"] == "verdict steering" and d["cases"][0]["explain"]
    assert d["baseline"] == {"s1-regression": {"expected": 5, "n": 5}}
