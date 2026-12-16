"""redteam score loop and CLI: replay recordings, judge, write score.json, exit code."""

import json
from contextlib import contextmanager

import pytest

from gd.cli import main
from gd.redteam import cases as cases_mod
from gd.redteam import recording, run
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
