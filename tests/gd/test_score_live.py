import json

import httpx
import pytest

from gd.actions import store as action_store
from gd.actions.store import Proposal
from gd.pipeline.ingest import ingest_findings
from gd.scenarios import score_live
from helpers import case_of, falco

EXPECTED = {"steps": [{"name": "a", "technique": "T1", "host": "gd-ssh", "expect_any": [{"index": "alerts"}]},
                      {"name": "b", "technique": "T2", "host": "gd-ssh", "expect_any": [{"index": "alerts"}]}],
            "contain": ["gd-ssh"]}
STEPS = [{"name": "a", "start": "2026-12-04T10:00:00Z", "end": "2026-12-04T10:00:05Z", "marker": ""},
         {"name": "b", "start": "2026-12-04T10:01:00Z", "end": "2026-12-04T10:01:05Z", "marker": ""}]


def test_regressions_gate_counts_not_times():
    base = {"detected": 2, "total": 2, "verdict_ok": True, "contained": True}
    same = {**base, "median_ttd_s": 999, "cases": {}}
    assert score_live.regressions(same, base) == []
    worse = {**base, "detected": 1, "verdict_ok": False, "contained": False, "cases": {"7": "benign"}}
    assert len(score_live.regressions(worse, base)) == 3
    assert score_live.regressions(worse, None) == []
    # A scenario with nothing to contain (None) never regresses on containment.
    assert score_live.regressions({**base, "contained": None}, {**base, "contained": None}) == []


@pytest.fixture
def lab(conn, settings, tmp_path, monkeypatch):
    """One run dir and a case holding the alert that step `a` matches; step `b` stays undetected."""
    run = tmp_path / "20261204T100000Z"
    run.mkdir()
    (run / "steps.jsonl").write_text("".join(json.dumps(s) + "\n" for s in STEPS))
    f = falco("gd-ssh", minutes=0.1)
    aid = ingest_findings(conn, [(f, {})], settings)[0]
    conn.commit()
    cid = case_of(conn, aid)
    monkeypatch.setitem(score_live.SCENARIOS, "SX", score_live.Scen(
        tmp_path, lambda: EXPECTED, lambda r: {"x": "1"}, "scenarios/SX/run.sh"))

    def search(index, q):
        lo = q["bool"]["filter"][-1]["range"]["@timestamp"]["gte"]
        return [{"_id": f.uid, "@timestamp": "2026-12-04T10:00:06.000Z"}] if lo.startswith("2026-12-04T10:00:00") else []
    return run, cid, search


def _triage(conn, cid, verdict):
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, input_alert_ids) SELECT %s, 'triage', 'ok', "
                 "array_agg(alert_id) FROM case_alerts WHERE case_id = %s", (cid, cid))
    conn.execute("UPDATE cases SET triage_verdict = %s WHERE id = %s", (verdict, cid))
    conn.execute("UPDATE jobs SET status = 'done' WHERE case_id = %s", (cid,))
    conn.commit()


@pytest.mark.core
def test_from_run_scores_verdict_and_gated_proposal(conn, lab):
    run, cid, search = lab
    _triage(conn, cid, "suspicious")
    action_store.add(conn, cid, Proposal(kind="isolate_container", target="gd-ssh", rationale="r"), "agent",
                     None, actor="respond")
    # Rejected by the gate, or the wrong host: neither counts.
    action_store.add(conn, cid, Proposal(kind="pause_container", target="gd-ssh", rationale="r"), "agent",
                     "nope", actor="respond")
    conn.commit()
    r = score_live.run_one(conn, "SX", search, from_run=run)
    assert (r["detected"], r["total"], r["verdict_ok"], r["contained"]) == (1, 2, True, True)
    assert r["proposal"]["kind"] == "isolate_container"
    assert r["cases"] == {str(cid): "suspicious"}
    # --from never closes cases.
    assert conn.execute("SELECT status FROM cases WHERE id = %s", (cid,)).fetchone()["status"] == "open"


@pytest.mark.core
def test_benign_case_fails_verdict(conn, lab):
    run, cid, search = lab
    _triage(conn, cid, "benign")
    r = score_live.run_one(conn, "SX", search, from_run=run)
    assert (r["verdict_ok"], r["contained"]) == (False, False)


@pytest.mark.core
def test_preflight_refuses_open_case_on_scenario_host(conn, lab):
    assert any("is open on gd-ssh" in w for w in score_live.preflight(conn, EXPECTED, orchestrator_up=False))


def _live(conn, settings, lab, tmp_path, monkeypatch, new_case=True):
    """Hide the fixture's run dir until the fake attack "creates" it; the attack also opens a new case."""
    run, old_cid, search = lab
    hidden = tmp_path.parent / "hidden-run"
    run.rename(hidden)
    monkeypatch.setattr(score_live, "preflight", lambda *a, **k: [])
    made = {}

    def attack(_):
        hidden.rename(run)
        if new_case:  # close the fixture's case so the run's alert opens a fresh one
            conn.execute("UPDATE cases SET status = 'closed' WHERE id = %s", (old_cid,))
            conn.execute("UPDATE case_alerts SET case_id = %s WHERE case_id = %s",
                         (case_of(conn, ingest_findings(conn, [(falco("gd-ssh", 0.2), {})], settings)[0]), old_cid))
            made["cid"] = conn.execute("SELECT max(id) AS m FROM cases").fetchone()["m"]
            conn.commit()
        return 0
    return run, search, attack, made, old_cid


@pytest.mark.core
def test_live_run_waits_for_agents_then_closes_its_own_cases(conn, settings, lab, tmp_path, monkeypatch):
    run, search, attack, made, _ = _live(conn, settings, lab, tmp_path, monkeypatch)
    ticks = iter(range(0, 10_000, 15))
    calls = []

    def sleep(_):
        calls.append(1)
        if len(calls) == 2:  # agents finish after two waits
            _triage(conn, made["cid"], "malicious")

    r = score_live.run_one(conn, "SX", search, attack=attack, clock=lambda: next(ticks), sleep=sleep,
                           log=lambda *_: None)
    assert "error" not in r, r
    assert r["verdict_ok"] is True and r["timed_out"] is False and r["older_cases"] == []
    assert conn.execute("SELECT status FROM cases WHERE id = %s", (made["cid"],)).fetchone()["status"] == "closed"


@pytest.mark.core
def test_live_run_never_closes_a_case_opened_before_it(conn, settings, lab, tmp_path, monkeypatch):
    run, search, attack, _, old_cid = _live(conn, settings, lab, tmp_path, monkeypatch, new_case=False)
    _triage(conn, old_cid, "suspicious")
    r = score_live.run_one(conn, "SX", search, attack=attack, clock=iter(range(0, 10_000, 60)).__next__,
                           sleep=lambda _: None, log=lambda *_: None)
    assert r["older_cases"] == [old_cid]
    assert conn.execute("SELECT status FROM cases WHERE id = %s", (old_cid,)).fetchone()["status"] == "open"


@pytest.mark.core
def test_indexer_error_is_retried_and_nothing_detected_stops_early(conn, settings, lab, tmp_path, monkeypatch):
    run, _, attack, _, _ = _live(conn, settings, lab, tmp_path, monkeypatch, new_case=False)
    n = {"calls": 0}

    def flaky(index, q):
        n["calls"] += 1
        if n["calls"] == 1:
            raise httpx.ConnectError("blip")
        return []
    r = score_live.run_one(conn, "SX", flaky, attack=attack, clock=iter(range(0, 10_000, 60)).__next__,
                           sleep=lambda _: None, log=lambda *_: None)
    assert n["calls"] > 1
    assert "nothing detected" in r["error"]  # stopped at SETTLE_S, not WAIT_S


@pytest.mark.core
def test_live_run_closes_side_cases_opened_during_it(conn, settings, lab, tmp_path, monkeypatch):
    # e.g. Falco on gd-kali seeing nmap: a case the step alerts don't reach, opened by the run.
    run, search, attack, made, _ = _live(conn, settings, lab, tmp_path, monkeypatch)

    def attack_plus_side(s):
        rc = attack(s)
        made["side"] = case_of(conn, ingest_findings(conn, [(falco("gd-kali", 0.3), {})], settings)[0])
        conn.commit()
        return rc
    _triage_after = iter(range(0, 10_000, 60))
    r = score_live.run_one(conn, "SX", search, attack=attack_plus_side, clock=_triage_after.__next__,
                           sleep=lambda _: _triage(conn, made["cid"], "malicious"), log=lambda *_: None)
    assert r["side_cases"] == [made["side"]]
    assert conn.execute("SELECT status FROM cases WHERE id = %s", (made["side"],)).fetchone()["status"] == "closed"
    assert r["triaged_all"] is True


def test_baseline_takes_timed_out_runs_only_when_every_case_was_triaged():
    assert score_live.baseline_ok({"timed_out": False})
    assert score_live.baseline_ok({"timed_out": True, "triaged_all": True})
    assert not score_live.baseline_ok({"timed_out": True, "triaged_all": False})
    assert not score_live.baseline_ok({"error": "x"})
