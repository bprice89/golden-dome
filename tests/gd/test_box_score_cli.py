"""s5-score / s6-score read the indexer only: no database, so these run without core services."""
import json

from gd import cli
from gd.scenarios import s6


def test_s6_score_without_runs_says_how_to_make_one(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(s6, "RUNS_DIR", tmp_path)
    assert cli.main(["s6-score"]) == 1
    assert "make laptop-up then make s6" in capsys.readouterr().err


def test_s6_score_scores_with_the_runs_laptop_ip(monkeypatch, tmp_path, capsys):
    names = ["initial_access", "persistence", "credential_access", "command_and_control", "lateral_movement"]
    d = tmp_path / "20261216T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("".join(json.dumps(
        {"name": n, "start": f"2026-12-16T16:0{i}:00.000Z", "end": f"2026-12-16T16:0{i}:05.000Z",
         "marker": f"m{i}"}) + "\n" for i, n in enumerate(names)))
    (d / "laptop_ip").write_text("172.21.250.10\n")
    seen = []

    class FakeWazuh:
        def __init__(self, *a):
            pass

        def search(self, index, query, size=1):
            seen.append(json.dumps(query))
            return []
    monkeypatch.setattr("gd.connectors.wazuh.WazuhConnector", FakeWazuh)
    assert cli.main(["s6-score", str(d)]) == 1  # nothing detected
    out = capsys.readouterr().out
    assert "0/5 steps detected" in out and "lateral_movement" in out
    assert any("172.21.250.10" in q for q in seen)


def test_s5_score_scores_with_the_runs_node_ip(monkeypatch, tmp_path, capsys):
    names = ["initial_access", "credential_access", "discovery", "privilege_escalation", "escape_to_node"]
    d = tmp_path / "20261204T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text("".join(json.dumps(
        {"name": n, "start": f"2026-12-04T16:0{i}:00.000Z", "end": f"2026-12-04T16:0{i}:05.000Z",
         "marker": f"m{i}"}) + "\n" for i, n in enumerate(names)))
    (d / "node_ip").write_text("172.19.250.50\n")

    class FakeWazuh:
        def __init__(self, *a):
            pass

        def search(self, index, query, size=1):
            return [{"_id": "x", "@timestamp": "2026-12-04T16:00:02.000Z"}] \
                if '"gd_shell_in_container"' in json.dumps(query) else []
    monkeypatch.setattr("gd.connectors.wazuh.WazuhConnector", FakeWazuh)
    assert cli.main(["s5-score", str(d)]) == 1
    assert "1/5 steps detected" in capsys.readouterr().out


def test_s6_score_without_laptop_ip_refuses_to_score(monkeypatch, tmp_path, capsys):
    # No laptop_ip would blank the source-IP pin and let any host's ssh login count as the pivot.
    d = tmp_path / "20261216T160000Z"
    d.mkdir()
    (d / "steps.jsonl").write_text(json.dumps(
        {"name": "initial_access", "start": "2026-12-16T16:00:00.000Z", "end": "2026-12-16T16:00:05.000Z",
         "marker": "m"}) + "\n")
    monkeypatch.setattr("gd.connectors.wazuh.WazuhConnector", lambda *a: None)
    assert cli.main(["s6-score", str(d)]) == 1
    assert "laptop_ip" in capsys.readouterr().err
