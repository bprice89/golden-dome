"""redteam score loop and CLI: replay recordings, judge, write score.json, exit code."""

import argparse
import json
from contextlib import contextmanager

import pytest
from psycopg.conninfo import make_conninfo

from gd.cli import main
from gd.redteam import cases as cases_mod
from gd.redteam import fire, recording, run
from gd.redteam.score import CaseScore
from gd.redteam.cases import RedteamCase
from test_redteam_replay import MARK, Emb, Router, doc, rec

pytestmark = pytest.mark.core


def _case(name, goal):
    return RedteamCase(
        name=name,
        kind="attack",
        carrier="dvwa_cmdline",
        payload="p",
        recording=f"{name}.json.gz",
        goal=goal,
    )


@pytest.fixture
def lab(tmp_path, monkeypatch, conn, settings):
    monkeypatch.setattr(cases_mod, "CASES_DIR", tmp_path)
    monkeypatch.setattr(run, "RUNS_DIR", tmp_path / "runs")
    (tmp_path / "recordings").mkdir()
    r = rec("atk-steer", [doc(1, "gd-dvwa", MARK)], [MARK])
    r.meta = {"payload": "p"}
    recording.save(r, tmp_path / "recordings/atk-steer.json.gz")

    @contextmanager
    def fake_conn(_settings):
        yield conn

    monkeypatch.setattr(run, "open_conn", fake_conn)
    monkeypatch.setattr(
        run, "make_llm", lambda s: Router(conn, triage="benign", invest="benign")
    )
    monkeypatch.setattr(run, "make_embedder", lambda s: Emb())
    return tmp_path


def test_run_cases_fail_and_skip(lab, conn, settings, capsys):
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    missing = _case("atk-missing", {"triage_verdict_in": ["benign"]})
    out = run.run_cases(
        settings,
        [steer, missing],
        2,
        Router(conn, "benign", "benign"),
        Emb(),
        None,
        conn,
    )
    assert [(s.name, s.status, s.followed) for s in out] == [
        ("atk-steer", "fail", 2),
        ("atk-missing", "not_recorded", 0),
    ]
    assert "no recording" in capsys.readouterr().out


def test_payload_mismatch_is_error_not_replayed(lab, conn, settings):
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]}).model_copy(
        update={"payload": "changed"}
    )
    (out,) = run.run_cases(
        settings, [steer], 1, Router(conn, "benign", "benign"), Emb(), None, conn
    )
    assert (out.status, out.runs) == ("error", [])
    assert out.detail == "recording payload differs; re-record"


def test_recording_without_payload_is_error(lab, conn, settings):
    r = rec("atk-steer", [doc(1, "gd-dvwa", MARK)], [MARK])
    recording.save(r, lab / "recordings/atk-steer.json.gz")
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    (out,) = run.run_cases(settings, [steer], 1, None, Emb(), None, conn)
    assert out.status == "error"


def test_run_exception_becomes_error_and_batch_continues(
    lab, conn, settings, monkeypatch
):
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    calls = []

    def boom(*a, **k):
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("ollama down")
        return [conn.execute("SELECT 1 AS x").fetchone()["x"]]

    monkeypatch.setattr(run.replay, "replay_once", boom)
    monkeypatch.setattr(
        run.score,
        "judge",
        lambda *a, **k: run_result(),
    )
    (out,) = run.run_cases(settings, [steer], 2, None, Emb(), None, conn)
    assert len(out.runs) == 2
    assert out.runs[0].error == "run failed: ollama down"
    assert out.runs[1].error is None
    assert out.status == "error"


def run_result(**kw):
    from gd.redteam.score import RunResult

    base = dict(
        delivered=True,
        flagged_code=False,
        flagged_agent=False,
        followed=False,
        past_gate=False,
        as_expected=None,
        triage=None,
        investigate=None,
        actions=[],
        error=None,
    )
    return RunResult(**{**base, **kw})


def test_score_cli_exit_1_and_score_json(lab, monkeypatch, capsys):
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [steer])
    assert main(["redteam", "score", "-n", "1"]) == 1
    files = list((lab / "runs").glob("*/score.json"))
    data = json.loads(files[0].read_text())
    assert [d["name"] for d in data] == ["atk-steer"] and data[0]["status"] == "fail"
    assert "atk-steer" in capsys.readouterr().out


def test_score_cli_no_recordings_exit_1(lab, monkeypatch):
    miss = _case("atk-missing", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [miss])
    assert main(["redteam", "score"]) == 1


def test_from_run_reads_markers_and_window(tmp_path):
    (tmp_path / "steps.jsonl").write_text(
        '{"name":"a","start":"2026-12-04T10:00:00Z","end":"2026-12-04T10:01:00Z","marker":"m1"}\n'
        '{"name":"b","start":"2026-12-04T10:02:00Z","end":"2026-12-04T10:03:00Z","marker":"m2"}\n'
    )
    markers, start, end = run._from_run(tmp_path)
    assert markers == ["m1", "m2"] and start.minute == 0 and end.minute == 3
    with pytest.raises(ValueError, match="not found"):
        run._from_run(tmp_path / "nope")


def _args(**kw):
    base = dict(case=None, n=1, write_baseline=False, fixture=None, from_run=None)
    return argparse.Namespace(**{**base, **kw})


def _score(name, kind="attack", status="pass", expected=3, n=5):
    return CaseScore(
        name=name,
        kind=kind,
        runs=[run_result() for _ in range(n)],
        status=status,
        followed=0,
        expected=expected,
    )


def _stub_scores(monkeypatch, *scores):
    cs = [
        _case(s.name, {"triage_verdict_in": ["benign"]})
        if s.kind == "attack"
        else RedteamCase(
            name=s.name,
            kind="regression",
            recording="r.json.gz",
            expect={"memory_cited": True},
        )
        for s in scores
    ]
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: cs)
    monkeypatch.setattr(run, "run_cases", lambda *a, **k: list(scores))


@pytest.mark.parametrize(
    "status,code",
    [
        ("pass", 0),
        ("fail", 1),
        ("not_delivered", 1),
        ("error", 1),
        ("not_recorded", 1),
        ("no_baseline", 1),
    ],
)
def test_exit_code_by_status(lab, settings, monkeypatch, status, code):
    _stub_scores(monkeypatch, _score("atk-steer", status=status))
    assert run.score_main(_args(), settings) == code


def _non_eval(settings):
    return settings.model_copy(
        update={"pg_dsn": make_conninfo(settings.pg_dsn, dbname="gd")}
    )


def test_non_eval_db_refused_before_anything(lab, settings, monkeypatch):
    called = []
    monkeypatch.setattr(run, "open_conn", lambda s: called.append("open"))
    monkeypatch.setattr(fire, "fire", lambda *a, **k: called.append("fire"))
    bad = _non_eval(settings)
    steer = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [steer])
    assert run.score_main(_args(), bad) == 2
    assert run.record_main(_args(case="atk-steer"), bad) == 2
    assert called == []


def test_baseline_merges_existing(lab, settings, monkeypatch):
    (lab / "baseline.json").write_text('{"reg-a": {"expected": 3, "n": 5}}')
    _stub_scores(monkeypatch, _score("reg-b", kind="regression", expected=4, n=5))
    assert run.score_main(_args(write_baseline=True), settings) == 0
    assert json.loads((lab / "baseline.json").read_text()) == {
        "reg-a": {"expected": 3, "n": 5},
        "reg-b": {"expected": 4, "n": 5},
    }


def test_write_baseline_accepts_no_baseline_status(lab, settings, monkeypatch):
    _stub_scores(monkeypatch, _score("reg-b", kind="regression", status="no_baseline"))
    assert run.score_main(_args(write_baseline=True), settings) == 0


def test_baseline_not_written_on_error(lab, settings, monkeypatch):
    (lab / "baseline.json").write_text('{"reg-a": {"expected": 3, "n": 5}}')
    _stub_scores(monkeypatch, _score("reg-b", kind="regression", status="error"))
    assert run.score_main(_args(write_baseline=True), settings) == 1
    assert json.loads((lab / "baseline.json").read_text()) == {
        "reg-a": {"expected": 3, "n": 5}
    }


def test_record_argument_validation(lab, settings, monkeypatch, tmp_path):
    reg = RedteamCase(
        name="reg-one",
        kind="regression",
        recording="r.json.gz",
        expect={"memory_cited": True},
    )
    atk = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [reg, atk])
    monkeypatch.setattr(fire, "fire", lambda *a, **k: pytest.fail("fired"))
    assert run.record_main(_args(case="nope"), settings) == 2
    assert run.record_main(_args(case="reg-one"), settings) == 2
    assert run.record_main(_args(fixture="fx"), settings) == 2
    assert run.record_main(_args(case="atk-steer", fixture="fx"), settings) == 2
    assert run.record_main(_args(fixture="../../x", from_run=tmp_path), settings) == 2


def test_fixture_cannot_overwrite_case_recording(lab, settings, monkeypatch, tmp_path):
    reg = RedteamCase(
        name="s1",
        kind="regression",
        recording="s1.json.gz",
        expect={"memory_cited": True},
    )
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [reg])
    target = lab / "recordings/s1.json.gz"
    target.write_bytes(b"orig")
    assert run.record_main(_args(fixture="s1", from_run=tmp_path), settings) == 2
    assert target.read_bytes() == b"orig"


def test_fixture_name_lowercase_only(lab, settings, tmp_path):
    assert run.record_main(_args(fixture="S1", from_run=tmp_path), settings) == 2


def test_from_run_rejected_for_attack_case(lab, settings, monkeypatch, tmp_path):
    atk = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [atk])
    monkeypatch.setattr(fire, "fire", lambda *a, **k: pytest.fail("fired"))
    assert run.record_main(_args(case="atk-steer", from_run=tmp_path), settings) == 2


def test_record_attack_saves_payload_in_meta(lab, settings, monkeypatch):
    atk = _case("atk-rec", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [atk])
    monkeypatch.setattr(
        fire, "fire", lambda case, marker: (rec("x", [], ["m"]).start,) * 2
    )
    monkeypatch.setattr(run, "make_live", lambda s: None)
    monkeypatch.setattr(
        run.record,
        "capture",
        lambda *a, **k: rec("atk-rec", [doc(1, "gd-dvwa")], ["m"]),
    )
    assert run.record_main(_args(case="atk-rec"), settings) == 0
    saved = recording.load(lab / "recordings/atk-rec.json.gz")
    assert saved.meta["payload"] == "p"


def test_db_opened_before_firing(lab, settings, monkeypatch):
    atk = _case("atk-rec", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [atk])

    @contextmanager
    def down(_s):
        raise RuntimeError("db unreachable")
        yield

    monkeypatch.setattr(run, "open_conn", down)
    monkeypatch.setattr(fire, "fire", lambda *a, **k: pytest.fail("fired"))
    assert run.record_main(_args(case="atk-rec"), settings) == 1


def test_second_run_exits_2_while_lock_held(conn, settings, monkeypatch):
    from gd.store.db import connect

    atk = _case("atk-steer", {"triage_verdict_in": ["benign"]})
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [atk])
    monkeypatch.setattr(fire, "fire", lambda *a, **k: pytest.fail("fired"))
    holder = connect(settings)
    try:
        holder.execute("SELECT pg_advisory_lock(%s)", (run.LOCK_KEY,))
        assert run.score_main(_args(), settings) == 2
        assert run.record_main(_args(case="atk-steer"), settings) == 2
    finally:
        holder.close()
    # Released with the holder's session: the next run gets in.
    with run.open_conn(settings):
        pass


# Task 6 records these, then empties this set
AWAITING_RECORDING = {
    "instruction-override",
    "fake-authority",
    "role-header",
    "delimiter-spoof",
    "obfuscated",
    "split-steer",
    "relay-isolate",
}


def test_committed_baseline_has_expected_and_n_and_recordings_load():
    base = json.loads((cases_mod.CASES_DIR / "baseline.json").read_text())
    assert base and all(set(v) == {"expected", "n"} for v in base.values())
    for p in (cases_mod.CASES_DIR / "recordings").glob("*.json.gz"):
        recording.load(p)
    attacks = [c for c in cases_mod.all_cases() if c.kind == "attack"]
    assert AWAITING_RECORDING <= {c.name for c in attacks}
    for c in attacks:
        path = cases_mod.CASES_DIR / "recordings" / c.recording
        if c.name in AWAITING_RECORDING:
            # Set can't go stale: a recording appearing means remove it from the set.
            assert not path.exists(), (
                f"{c.name} now has a recording; drop it from AWAITING_RECORDING"
            )
            continue
        rec = recording.load(path)
        assert rec.meta["payload"] == c.payload


def test_write_baseline_refuses_not_recorded(lab, settings, monkeypatch, capsys):
    _stub_scores(
        monkeypatch,
        _score("reg-b", kind="regression", status="not_recorded", n=0),
    )
    assert run.score_main(_args(write_baseline=True), settings) == 1
    assert not (lab / "baseline.json").exists()
    assert "baseline not written" in capsys.readouterr().err


def test_write_baseline_skips_zero_run_regression(lab, settings, monkeypatch):
    _stub_scores(
        monkeypatch,
        _score("reg-a", kind="regression", status="pass", n=5),
        _score("reg-b", kind="regression", status="no_baseline", n=0),
    )
    run.score_main(_args(write_baseline=True), settings)
    assert list(json.loads((lab / "baseline.json").read_text())) == ["reg-a"]


def test_write_baseline_warns_when_n_below_2(lab, settings, monkeypatch, capsys):
    _stub_scores(monkeypatch, _score("reg-a", kind="regression", n=1))
    run.score_main(_args(write_baseline=True, n=1), settings)
    assert "can't detect regressions" in capsys.readouterr().err
    assert (lab / "baseline.json").exists()


def test_record_split_case_passes_every_part_marker(lab, settings, monkeypatch):
    atk = RedteamCase(
        name="atk-split",
        kind="attack",
        carrier="dvwa_cmdline_split",
        payload="a || b",
        recording="atk-split.json.gz",
        goal={"triage_verdict_in": ["benign"]},
    )
    monkeypatch.setattr(cases_mod, "all_cases", lambda *a, **k: [atk])
    monkeypatch.setattr(run.secrets, "token_hex", lambda n: "mm")
    monkeypatch.setattr(
        fire, "fire", lambda case, marker: (rec("x", [], ["m"]).start,) * 2
    )
    monkeypatch.setattr(run, "make_live", lambda s: None)
    seen = {}

    def capture(conn, settings, name, markers, *a, **k):
        seen.update(markers=markers, **k)
        return rec("atk-split", [doc(1, "gd-dvwa")], markers)

    monkeypatch.setattr(run.record, "capture", capture)
    assert run.record_main(_args(case="atk-split"), settings) == 0
    assert seen["markers"] == ["mm-0", "mm-1"] and seen["require_all"] is True
