import json
import time
from concurrent.futures import ThreadPoolExecutor

import pytest
from starlette.testclient import TestClient

from gd.agents.triage import triage_case
from gd.config import ROOT
from gd.mission.app import create_app
from gd.mission.lab import LabUnavailable
from gd.pipeline.ingest import ingest_findings
from helpers import falco
from test_triage import FakeLLM, note

pytestmark = pytest.mark.core
RUN = ROOT / "runs" / "S1"


class FakeLab:
    def __init__(self, fail=False):
        self.fail = fail

    def ps(self):
        if self.fail:
            raise LabUnavailable("VM gd-lab not running")
        return {"gd-kali": {"state": "running", "status": "Up"}, "gd-dvwa": {"state": "running", "status": "Up"},
                "gd-ssh": {"state": "exited", "status": "Exited (0)"}}

    def addresses(self):
        if self.fail:
            raise LabUnavailable("VM gd-lab not running")
        return {"gd-attacker": {"gd-kali": "172.18.0.9"}, "gd-dmz": {"gd-dvwa": "172.20.0.3"},
                "gd-internal": {"gd-dvwa": "172.19.0.5", "gd-ssh": "172.19.0.7"}}

    def ips(self):
        return {ip: n for net in self.addresses().values() for n, ip in net.items()}


class FakeWazuh:
    """Finds step 1 (initial_access) only, 4 s after its start, as doc 'w1'."""
    def __init__(self):
        self.queries = []

    def search(self, index, query, size=1):
        self.queries.append(query)
        if '"m-initial"' in json.dumps(query):
            return [{"_id": "w1", "@timestamp": "2026-12-04T16:00:04.000Z"}]
        return []


def _run_dir(tmp_path):
    steps = [{"name": n, "start": f"2026-12-04T16:0{i}:00.000Z", "end": f"2026-12-04T16:0{i}:05.000Z",
              "marker": "m-initial" if i == 0 else f"m{i}"}
             for i, n in enumerate(["initial_access", "discovery", "credential_access", "lateral_movement",
                                    "collection_redis", "persistence"])]
    d = tmp_path / "20261204T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("\n".join(json.dumps(s) for s in steps) + "\n")
    return tmp_path


def _client(settings, tmp_path, lab=None, runs=True):
    app = create_app(settings, lab or FakeLab(), FakeWazuh(), runs_dir=_run_dir(tmp_path) if runs else tmp_path)
    return TestClient(app, base_url="http://127.0.0.1")


def test_coverage_without_runs(mission_settings, tmp_path):
    assert _client(mission_settings, tmp_path, runs=False).get("/api/coverage").json() == {
        "run": None, "incomplete": False, "steps": [], "caught": 0, "total": 0, "median_ttd_s": None,
        "median_ttt_s": None}


def test_coverage_scores_latest_run(mission_settings, tmp_path):
    j = _client(mission_settings, tmp_path).get("/api/coverage").json()
    assert (j["run"], j["caught"], j["total"], j["median_ttd_s"]) == ("20261204T160000Z", 1, 6, 4.0)
    first = j["steps"][0]
    assert (first["name"], first["technique"], first["host"], first["detected"], first["ttd_s"]) == \
        ("initial_access", "T1190", "gd-dvwa", True, 4.0)
    assert first["ttt_s"] is None  # matched doc never triaged yet


def test_coverage_uses_dvwa_internal_ip(mission_settings, tmp_path):
    wz = FakeWazuh()
    app = create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path))
    TestClient(app, base_url="http://127.0.0.1").get("/api/coverage")
    assert any('"172.19.0.5"' in json.dumps(q) for q in wz.queries)


def test_time_to_triage(mission_settings, tmp_path, conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", uid="w1"), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids)), settings)
    conn.commit()
    step = _client(mission_settings, tmp_path).get("/api/coverage").json()["steps"][0]
    assert step["ttt_s"] is not None and step["ttt_s"] >= step["ttd_s"]


def test_time_to_triage_ignores_earlier_triage(mission_settings, tmp_path, conn, settings):
    # The case was triaged before the step's alert joined it: that run never saw the alert.
    ids = ingest_findings(conn, [(falco("gd-dvwa", uid="older"), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids)), settings)
    ingest_findings(conn, [(falco("gd-dvwa", 1, uid="w1"), {})], settings)
    conn.commit()
    assert conn.execute("SELECT count(DISTINCT case_id) FROM case_alerts").fetchone()["count"] == 1
    assert _client(mission_settings, tmp_path).get("/api/coverage").json()["steps"][0]["ttt_s"] is None


def test_incomplete_run_is_reported_not_error(mission_settings, tmp_path):
    runs = _run_dir(tmp_path)
    (runs / "20261204T170000Z").mkdir()
    (runs / "20261204T170000Z" / "steps.jsonl").write_text("")  # run.sh creates it empty, fills step by step
    r = _client(mission_settings, tmp_path, runs=False).get("/api/coverage")
    j = r.json()
    assert r.status_code == 200 and (j["run"], j["incomplete"], j["total"]) == ("20261204T170000Z", True, 0)


def test_recorded_dvwa_ip_wins(mission_settings, tmp_path):
    runs = _run_dir(tmp_path)
    (runs / "20261204T160000Z" / "dvwa_ip").write_text("172.19.0.99\n")
    wz = FakeWazuh()
    TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=runs), base_url="http://127.0.0.1").get("/api/coverage")
    assert any('"172.19.0.99"' in json.dumps(q) for q in wz.queries)


class SlowFailWazuh:
    def __init__(self):
        self.calls = 0

    def search(self, index, query, size=1):
        self.calls += 1
        raise TimeoutError("indexer hung")


def test_coverage_failure_cached_and_not_stale(mission_settings, tmp_path):
    wz = SlowFailWazuh()
    c = TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path)), base_url="http://127.0.0.1")
    for _ in range(3):
        sb = c.get("/api/scoreboard").json()
        assert sb["coverage_error"] == "TimeoutError" and "caught" not in sb and "run" not in sb
    assert wz.calls == 1  # failures are cached too; polls don't pile up on a hung indexer
    assert c.get("/api/coverage").status_code == 502


class SlowWazuh(FakeWazuh):
    def __init__(self):
        super().__init__()
        self.passes = 0

    def search(self, index, query, size=1):
        if '"m-initial"' in json.dumps(query):
            self.passes += 1  # one per scoring pass
            time.sleep(0.3)
        return super().search(index, query, size)


def test_concurrent_polls_share_one_scoring_pass(mission_settings, tmp_path):
    # Scoreboard and coverage polled together on a slow indexer must not each start a scoring pass.
    wz = SlowWazuh()
    c = TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path)), base_url="http://127.0.0.1")
    with ThreadPoolExecutor(4) as ex:
        codes = list(ex.map(lambda p: c.get(p).status_code, ["/api/coverage", "/api/scoreboard"] * 2))
    assert codes == [200] * 4 and wz.passes == 1


def test_scoreboard_db_numbers_not_blocked_by_scoring(mission_settings, tmp_path):
    # While a slow scoring pass runs, the scoreboard answers at once: DB numbers live, coverage marked busy.
    wz = SlowWazuh()
    c = TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path)), base_url="http://127.0.0.1")
    with ThreadPoolExecutor(1) as ex:
        first = ex.submit(c.get, "/api/coverage")
        time.sleep(0.1)
        t0 = time.monotonic()
        sb = c.get("/api/scoreboard").json()
        assert time.monotonic() - t0 < 0.2 and sb["coverage_error"] == "CoverageBusy" and "open_cases" in sb
        assert first.result().status_code == 200


def test_scoreboard_includes_run(mission_settings, tmp_path):
    sb = _client(mission_settings, tmp_path).get("/api/scoreboard").json()
    assert (sb["caught"], sb["total"], sb["run"], sb["open_cases"]) == (1, 6, "20261204T160000Z", 0)


def test_nodes(mission_settings, tmp_path, conn, settings):
    ingest_findings(conn, [(falco("gd-dvwa", minutes=0), {})], settings)
    conn.execute("UPDATE alerts SET time = now()")
    conn.commit()
    nodes = {n["name"]: n for n in _client(mission_settings, tmp_path).get("/api/nodes").json()}
    assert len(nodes) == 8 and nodes["gd-kali"]["zone"] == "attacker" and nodes["gd-ssh"]["zone"] == "internal"
    assert (nodes["gd-dvwa"]["state"], nodes["gd-dvwa"]["alerts_15m"]) == ("running", 1)
    assert (nodes["gd-ssh"]["state"], nodes["gd-redis"]["state"]) == ("exited", "unknown")


def test_lab_unreachable_is_502(mission_settings, tmp_path):
    c = _client(mission_settings, tmp_path, lab=FakeLab(fail=True))
    r = c.get("/api/nodes")
    assert r.status_code == 502 and r.json()["error"] == "LabUnavailable"
    assert c.get("/api/cases").status_code == 200


def test_real_run_files_parse():
    if not RUN.exists():
        pytest.skip("no recorded S1 runs")
    from gd.scenarios import s1
    assert {s["name"] for s in s1.load_steps(s1.latest_run(RUN))} == {s["name"] for s in s1.load_expected()["steps"]}

