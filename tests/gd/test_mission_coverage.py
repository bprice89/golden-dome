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
        "run": None, "incomplete_run": None, "steps": [], "caught": 0, "total": 0, "median_ttd_s": None,
        "median_ttt_s": None, "triaged": 0, "triageable": 0}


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


def test_incomplete_run_does_not_hide_last_good_run(mission_settings, tmp_path):
    runs = _run_dir(tmp_path)
    (runs / "20261204T170000Z").mkdir()
    (runs / "20261204T170000Z" / "steps.jsonl").write_text("")  # in progress, stopped, or aborted
    r = _client(mission_settings, tmp_path, runs=False).get("/api/coverage")
    j = r.json()
    assert r.status_code == 200 and (j["run"], j["caught"], j["incomplete_run"]) == ("20261204T160000Z", 1, "20261204T170000Z")


def test_only_incomplete_run(mission_settings, tmp_path):
    (tmp_path / "20261204T170000Z").mkdir()
    (tmp_path / "20261204T170000Z" / "steps.jsonl").write_text("")
    j = _client(mission_settings, tmp_path, runs=False).get("/api/coverage").json()
    assert (j["run"], j["incomplete_run"], j["total"]) == (None, "20261204T170000Z", 0)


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
        r = c.get("/api/coverage")
        assert r.status_code == 502 and r.json()["error"] == "TimeoutError"
    assert wz.calls == 1  # failures are cached too; polls don't pile up on a hung indexer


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
    # Several tabs polling coverage on a slow indexer must not each start a scoring pass.
    wz = SlowWazuh()
    c = TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path)), base_url="http://127.0.0.1")
    with ThreadPoolExecutor(4) as ex:
        codes = list(ex.map(lambda p: c.get(p).status_code, ["/api/coverage"] * 4))
    assert codes == [200] * 4 and wz.passes == 1


def test_scoreboard_never_scores(mission_settings, tmp_path):
    # S1 numbers come from /api/coverage only; the scoreboard's DB tiles never wait on the indexer.
    wz = SlowWazuh()
    sb = TestClient(create_app(mission_settings, FakeLab(), wz, runs_dir=_run_dir(tmp_path)),
                    base_url="http://127.0.0.1").get("/api/scoreboard").json()
    assert wz.queries == [] and "open_cases" in sb and not {"caught", "run", "coverage_error"} & sb.keys()


class ArchiveWazuh(FakeWazuh):
    """Also finds every step's archives items (network/audit logs that never become alerts)."""
    def search(self, index, query, size=1):
        if index.startswith("wazuh-archives"):
            gte = query["bool"]["filter"][-1]["range"]["@timestamp"]["gte"]
            return [{"_id": "arch-" + gte, "@timestamp": gte}]
        return super().search(index, query, size)


def test_archive_only_steps_are_not_triageable(mission_settings, tmp_path, conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", uid="w1"), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids)), settings)
    conn.commit()
    app = create_app(mission_settings, FakeLab(), ArchiveWazuh(), runs_dir=_run_dir(tmp_path))
    j = TestClient(app, base_url="http://127.0.0.1").get("/api/coverage").json()
    by = {s["name"]: s for s in j["steps"]}
    assert by["initial_access"]["alert"] is True and by["initial_access"]["ttt_s"] is not None
    arch = [s for s in j["steps"] if s["detected"] and not s["alert"]]
    assert arch and all(s["ttt_s"] is None for s in arch)
    # The triage median says how many steps it covers.
    assert (j["triaged"], j["triageable"]) == (1, sum(s["alert"] for s in j["steps"]))


def test_nodes(mission_settings, tmp_path, conn, settings):
    ingest_findings(conn, [(falco("gd-dvwa", minutes=0), {})], settings)
    conn.execute("UPDATE alerts SET time = now()")
    conn.commit()
    nodes = {n["name"]: n for n in _client(mission_settings, tmp_path).get("/api/nodes").json()}
    assert len(nodes) == 10 and nodes["gd-kali"]["zone"] == "attacker" and nodes["gd-ssh"]["zone"] == "internal"
    assert nodes["gd-laptop"]["zone"] == "corp"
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


def test_audit_chain_verified_at_most_every_30s(mission_settings, tmp_path, monkeypatch, conn):
    from gd.mission import app as appmod, queries
    from gd.store import audit
    for i in range(3):
        audit.append(conn, "test", "thing.done", {"i": i})
    conn.commit()
    calls = []
    real = queries.audit.verify_chain
    monkeypatch.setattr(queries.audit, "verify_chain", lambda c: calls.append(1) or real(c))
    now = [1000.0]
    monkeypatch.setattr(appmod.time, "monotonic", lambda: now[0])
    c = _client(mission_settings, tmp_path)
    for _ in range(3):
        assert c.get("/api/scoreboard").json()["audit_ok"] is True
    assert len(calls) == 1
    # Tampering shows up once the cached verdict expires.
    conn.execute("UPDATE audit_log SET payload = '{}' WHERE id = 2")
    conn.commit()
    now[0] += 31
    sb = c.get("/api/scoreboard").json()
    assert (sb["audit_ok"], sb["audit_broken_at"], len(calls)) == (False, 2, 2)


def test_nodes_carry_defense_state(mission_settings, tmp_path, conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, "malicious")), settings)
    conn.commit()
    nodes = {n["name"]: n for n in _client(mission_settings, tmp_path).get("/api/nodes").json()}
    assert (nodes["gd-dvwa"]["defense"], nodes["gd-dvwa"]["case_id"], nodes["gd-dvwa"]["verdict"]) == \
        ("judged", 1, "malicious")
    assert (nodes["gd-ssh"]["defense"], nodes["gd-ssh"]["case_id"]) == ("none", None)


@pytest.mark.parametrize("verdict, defense", [("malicious", "judged"), ("suspicious", "judged"),
                                              ("benign", "cleared"), ("unknown", "detected")])
def test_shield_only_for_bad_verdicts(mission_settings, tmp_path, conn, settings, verdict, defense):
    # Gold shield = Golden Dome found something bad. Benign is "cleared"; unknown is still just detected.
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0), {})], settings)
    triage_case(conn, 1, FakeLLM(note(ids, verdict)), settings)
    conn.commit()
    nodes = {n["name"]: n for n in _client(mission_settings, tmp_path).get("/api/nodes").json()}
    assert (nodes["gd-dvwa"]["defense"], nodes["gd-dvwa"]["verdict"]) == (defense, verdict)


def test_half_written_newer_run_is_incomplete_not_error(mission_settings, tmp_path):
    runs = _run_dir(tmp_path)
    (runs / "20261204T170000Z").mkdir()
    (runs / "20261204T170000Z" / "steps.jsonl").write_text('{"name": "initial_acc')
    r = _client(mission_settings, tmp_path, runs=False).get("/api/coverage")
    assert r.status_code == 200 and (r.json()["run"], r.json()["incomplete_run"]) == ("20261204T160000Z", "20261204T170000Z")


class FakeWazuhS5:
    """Finds the S5 initial_access step (gd_shell_in_container in acme-web) 3 s after its start."""
    def __init__(self):
        self.queries = []

    def search(self, index, query, size=1):
        self.queries.append(query)
        q = json.dumps(query)
        if '"gd_shell_in_container"' in q and '"acme-web"' in q:
            return [{"_id": "s5a", "@timestamp": "2026-12-04T16:00:03.000Z"}]
        return []


def _s5_run_dir(tmp_path):
    names = ["initial_access", "credential_access", "discovery", "privilege_escalation", "escape_to_node"]
    steps = [{"name": n, "start": f"2026-12-04T16:0{i}:00.000Z", "end": f"2026-12-04T16:0{i}:05.000Z",
              "marker": f"m{i}"} for i, n in enumerate(names)]
    d = tmp_path / "20261204T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("\n".join(json.dumps(s) for s in steps) + "\n")
    (d / "node_ip").write_text("172.19.250.50\n")
    return tmp_path


def test_coverage_scenario_s5(mission_settings, tmp_path):
    app = create_app(mission_settings, FakeLab(), FakeWazuhS5(), s5_runs_dir=_s5_run_dir(tmp_path))
    j = TestClient(app, base_url="http://127.0.0.1").get("/api/coverage?scenario=S5").json()
    assert (j["run"], j["caught"], j["total"]) == ("20261204T160000Z", 1, 5)
    first = j["steps"][0]
    assert (first["name"], first["technique"], first["detected"], first["ttd_s"]) == \
        ("initial_access", "T1190", True, 3.0)


def test_coverage_unknown_scenario_errors(mission_settings, tmp_path):
    r = _client(mission_settings, tmp_path).get("/api/coverage?scenario=S9")
    assert r.status_code == 502 and "scenario" in r.json()["detail"].lower()


class FakeWazuhS6:
    """Finds the S6 lateral_movement step (gd-ssh accepts the laptop's key) 2 s after its start."""
    def search(self, index, query, size=1):
        if "Accepted publickey for labuser from 172.21.250.10" in json.dumps(query):
            return [{"_id": "s6e", "@timestamp": "2026-12-16T16:04:02.000Z"}]
        return []


def test_coverage_scenario_s6(mission_settings, tmp_path):
    names = ["initial_access", "persistence", "credential_access", "command_and_control", "lateral_movement"]
    d = tmp_path / "20261216T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("".join(json.dumps(
        {"name": n, "start": f"2026-12-16T16:0{i}:00.000Z", "end": f"2026-12-16T16:0{i}:05.000Z",
         "marker": f"m{i}"}) + "\n" for i, n in enumerate(names)))
    (d / "laptop_ip").write_text("172.21.250.10\n")
    app = create_app(mission_settings, FakeLab(), FakeWazuhS6(), s6_runs_dir=tmp_path)
    j = TestClient(app, base_url="http://127.0.0.1").get("/api/coverage?scenario=S6").json()
    assert (j["run"], j["caught"], j["total"]) == ("20261216T160000Z", 1, 5)
    last = j["steps"][4]
    assert (last["name"], last["host"], last["detected"], last["ttd_s"]) == ("lateral_movement", "gd-ssh", True, 2.0)


def test_coverage_s6_without_laptop_ip_never_matches_any_login(mission_settings, tmp_path):
    names = ["initial_access", "persistence", "credential_access", "command_and_control", "lateral_movement"]
    d = tmp_path / "20261216T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("".join(json.dumps(
        {"name": n, "start": f"2026-12-16T16:0{i}:00.000Z", "end": f"2026-12-16T16:0{i}:05.000Z",
         "marker": f"m{i}"}) + "\n" for i, n in enumerate(names)))

    class AnyLogin:  # matches a blank pin ("... from "), which any host's login would satisfy
        def search(self, index, query, size=1):
            return [{"_id": "x", "@timestamp": "2026-12-16T16:04:02.000Z"}] \
                if '"Accepted publickey for labuser from "' in json.dumps(query) else []
    app = create_app(mission_settings, FakeLab(), AnyLogin(), s6_runs_dir=tmp_path)
    j = TestClient(app, base_url="http://127.0.0.1").get("/api/coverage?scenario=S6").json()
    assert j["steps"][4]["detected"] is False
