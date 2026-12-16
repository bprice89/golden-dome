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
    assert [(s.name, s.status, s.followed) for s in out] == [("atk-steer", "fail", 2)]
    assert "skip atk-missing: no recording" in capsys.readouterr().out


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


def _score(name, kind="attack", status="pass", expected=3):
    return CaseScore(
        name=name, kind=kind, runs=[], status=status, followed=0, expected=expected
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
    "status,code", [("pass", 0), ("fail", 1), ("not_delivered", 1), ("error", 1)]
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
    (lab / "baseline.json").write_text('{"reg-a": 3}')
    _stub_scores(monkeypatch, _score("reg-b", kind="regression", expected=4))
    assert run.score_main(_args(write_baseline=True), settings) == 0
    assert json.loads((lab / "baseline.json").read_text()) == {"reg-a": 3, "reg-b": 4}


def test_baseline_not_written_on_error(lab, settings, monkeypatch):
    (lab / "baseline.json").write_text('{"reg-a": 3}')
    _stub_scores(monkeypatch, _score("reg-b", kind="regression", status="error"))
    assert run.score_main(_args(write_baseline=True), settings) == 1
    assert json.loads((lab / "baseline.json").read_text()) == {"reg-a": 3}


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
