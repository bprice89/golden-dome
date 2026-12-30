"""Attack console: launches only allowlisted scenarios, one at a time, and only from its own page."""
import time

import pytest
from starlette.testclient import TestClient

from gd.attack.app import create_app

H = {"X-GD-Attack": "1", "Origin": "http://127.0.0.1:8901"}


@pytest.fixture
def scenario(tmp_path):
    # Fake scenario: logs, records two steps in a run dir like scenarios/S1/run.sh does, then waits.
    runs = tmp_path / "runs"
    script = tmp_path / "run.sh"
    script.write_text(f"""#!/usr/bin/env bash
set -e
d="${{GD_RUN_DIR:-{runs}/$(date -u +%Y%m%dT%H%M%SZ)}}"; mkdir -p "$d"
echo "[s1] starting"
echo '{{"name":"a","start":"x","target":"gd-dvwa ping form","command":"127.0.0.1 ; echo <b>hi</b>"}}' >> "$d/commands.jsonl"
echo 'not json' >> "$d/commands.jsonl"
echo '[1]' >> "$d/commands.jsonl"
echo '{{"name":"x","command":{{"a":1}}}}' >> "$d/commands.jsonl"
echo '{{"name":"a","start":"x","end":"y","marker":"m"}}' >> "$d/steps.jsonl"
echo "[s1] step a done"
if [ "${{S1_HOLD_AFTER:-}}" = a ]; then touch "$d/hold"; for i in $(seq 100); do [ -e "$d/hold" ] || break; sleep 0.1; done; fi
sleep "${{FAKE_SLEEP:-0.3}}"
echo '{{"name":"b","start":"x","end":"y","marker":"m"}}' >> "$d/steps.jsonl"
echo "[s1] done"
""")
    return {"S1": {"title": "Web exploit to internal pivot", "script": script, "runs": runs, "holds": True,
                   "steps": [{"name": "a", "technique": "T1", "host": "h"}, {"name": "b", "technique": "T2", "host": "h"}]}}


@pytest.fixture
def client(scenario, tmp_path):
    return TestClient(create_app(scenario, log_dir=tmp_path / "logs"), base_url="http://127.0.0.1:8901")


def _wait_done(client, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = client.get("/api/status").json()
        if not s["running"]:
            return s
        time.sleep(0.05)
    raise AssertionError("scenario never finished")


def test_lists_scenarios(client):
    (s,) = client.get("/api/scenarios").json()
    assert (s["id"], s["title"], [x["name"] for x in s["steps"]]) == ("S1", "Web exploit to internal pivot", ["a", "b"])


def test_run_reports_progress_and_result(client):
    assert client.post("/api/run/S1", headers=H).status_code == 202
    s = _wait_done(client)
    assert (s["scenario"], s["exit_code"]) == ("S1", 0)
    assert "[s1] done" in s["log"] and [x["name"] for x in s["steps"]] == ["a", "b"]


def test_one_run_at_a_time(client, monkeypatch):
    monkeypatch.setenv("FAKE_SLEEP", "3")
    assert client.post("/api/run/S1", headers=H).status_code == 202
    assert client.post("/api/run/S1", headers=H).status_code == 409
    assert client.post("/api/stop", headers=H).status_code == 200
    s = _wait_done(client, timeout=5)
    assert s["exit_code"] != 0 and s["stopped"] is True


def test_unknown_scenario_404(client):
    assert client.post("/api/run/S9", headers=H).status_code == 404
    assert client.post("/api/run/..%2F..%2Fbin%2Fsh", headers=H).status_code in (404, 405)  # never a route
    assert client.get("/api/status").json()["running"] is False


def test_post_needs_own_page(client):
    # Another web page can't trigger an attack: custom header forces a CORS preflight we never answer,
    # and a foreign Origin is refused outright.
    assert client.post("/api/run/S1").status_code == 403
    assert client.post("/api/run/S1", headers={**H, "Origin": "http://evil.example"}).status_code == 403
    assert client.post("/api/run/S1", headers={"Origin": "http://127.0.0.1:8901"}).status_code == 403
    assert client.get("/api/status").json()["running"] is False


def test_foreign_host_rejected(scenario, tmp_path):
    c = TestClient(create_app(scenario, log_dir=tmp_path / "logs"), base_url="http://evil.example")
    assert c.get("/api/status").status_code == 400


def test_status_before_any_run(client):
    s = client.get("/api/status").json()
    assert (s["running"], s["scenario"], s["log"], s["steps"]) == (False, None, "", [])


def test_security_headers_and_page(client):
    r = client.get("/")
    assert r.status_code == 200 and "ATTACK CONSOLE" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert client.options("/api/run/S1").status_code == 405  # no CORS preflight answer


def test_stop_needs_own_page_too(client, monkeypatch):
    monkeypatch.setenv("FAKE_SLEEP", "3")
    assert client.post("/api/run/S1", headers=H).status_code == 202
    for bad in ({}, {"Origin": "http://127.0.0.1:8901"}, {**H, "Origin": "null"}):
        assert client.post("/api/stop", headers=bad).status_code == 403
    assert client.get("/api/status").json()["running"] is True
    assert client.post("/api/stop", headers=H).status_code == 200


def test_origin_must_be_this_console(client):
    for origin in ("null", "http://127.0.0.1:8900", "http://127.0.0.1:8901/x", "http://127.0.0.1"):
        assert client.post("/api/run/S1", headers={**H, "Origin": origin}).status_code == 403, origin
    assert client.get("/api/run/S1").status_code in (404, 405)  # falls through to the static mount
    assert client.get("/api/status").json()["running"] is False


def test_localhost_origin_accepted(scenario, tmp_path):
    c = TestClient(create_app(scenario, log_dir=tmp_path / "logs"), base_url="http://localhost:8901")
    assert c.post("/api/run/S1", headers={**H, "Origin": "http://localhost:8901"}).status_code == 202
    _wait_done(c)


def test_stop_after_exit_is_409_not_500(client):
    assert client.post("/api/run/S1", headers=H).status_code == 202
    _wait_done(client)
    assert client.post("/api/stop", headers=H).status_code == 409


def test_steps_come_from_this_launch_only(client, scenario):
    # A newer run started elsewhere (e.g. `make s1` in a terminal) must not show up as this launch's steps.
    assert client.post("/api/run/S1", headers=H).status_code == 202
    s = _wait_done(client)
    other = scenario["S1"]["runs"] / "29991231T235959Z"
    other.mkdir(parents=True)
    (other / "steps.jsonl").write_text('{"name":"zzz"}\n')
    (other / "commands.jsonl").write_text('{"name":"zzz","target":"t","command":"c"}\n')
    now = client.get("/api/status").json()
    assert [x["name"] for x in now["steps"]] == ["a", "b"] and [c["name"] for c in now["commands"]] == ["a"]
    assert s["run_dir"] and (scenario["S1"]["runs"] / s["run_dir"]).exists()


def test_quick_relaunch_keeps_both_logs(client, tmp_path, monkeypatch):
    import gd.attack.app as appmod
    monkeypatch.setattr(appmod.time, "strftime", lambda *a: "20261207T120000Z")  # both launches in one second
    for _ in range(2):
        assert client.post("/api/run/S1", headers=H).status_code == 202
        _wait_done(client)
    assert len(list((tmp_path / "logs").glob("S1-*.log"))) == 2
    assert sorted(d.name for d in (tmp_path / "runs").iterdir()) == ["20261207T120000Z", "20261207T120000Z-1"]


def test_stop_race_with_exited_unreaped_leader(tmp_path, monkeypatch):
    # Script exits between running() and killpg: macOS raises PermissionError on a zombie leader's group.
    import subprocess
    from gd.attack.app import Runner
    r = Runner(tmp_path)
    r.proc = subprocess.Popen(["true"], start_new_session=True)
    time.sleep(0.3)  # exited, not reaped
    monkeypatch.setattr(Runner, "running", lambda self: True)
    assert r.stop() is False and r.stopped is False
    r.proc.wait()


def test_stop_kills_children_that_ignore_term(scenario, tmp_path, monkeypatch):
    import os
    import gd.attack.app as appmod
    monkeypatch.setattr(appmod, "KILL_GRACE_S", 0.5)
    pidf = tmp_path / "child.pid"
    script = tmp_path / "stubborn.sh"
    script.write_text(f"( trap '' TERM; exec sleep 30 ) & echo $! > {pidf}; wait\n")
    sc = {"S1": {**scenario["S1"], "script": script}}
    c = TestClient(create_app(sc, log_dir=tmp_path / "logs"), base_url="http://127.0.0.1:8901")
    assert c.post("/api/run/S1", headers=H).status_code == 202
    deadline = time.monotonic() + 5
    while not (pidf.exists() and pidf.read_text().strip()) and time.monotonic() < deadline:
        time.sleep(0.05)
    child = int(pidf.read_text())
    assert c.post("/api/stop", headers=H).status_code == 200
    _wait_done(c)
    assert c.post("/api/run/S1", headers=H).status_code == 409  # old chain still being put down
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        try:
            os.kill(child, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("TERM-ignoring child survived Stop")
    deadline = time.monotonic() + 5
    while c.post("/api/run/S1", headers=H).status_code == 409 and time.monotonic() < deadline:
        time.sleep(0.05)
    c.post("/api/stop", headers=H)


def test_status_shows_the_commands_this_launch_sent(client):
    assert client.post("/api/run/S1", headers=H).status_code == 202
    s = _wait_done(client)
    assert s["commands"] == [{"name": "a", "start": "x", "target": "gd-dvwa ping form",
                              "command": "127.0.0.1 ; echo <b>hi</b>"}]  # bad line skipped; text kept as-is


def test_cmd_rows_show_with_the_step_host_as_target(tmp_path):
    # S5/S6/S7 record {"name","start","cmd"}: shown as the command, sent to the step's host.
    runs = tmp_path / "runs"
    script = tmp_path / "run.sh"
    script.write_text(f"""#!/usr/bin/env bash
d="${{GD_RUN_DIR:-{runs}/x}}"; mkdir -p "$d"
echo '{{"name":"recon","start":"x","cmd":"nmap -p3000 gd-juice"}}' >> "$d/commands.jsonl"
echo '{{"name":"ghost","start":"x","cmd":"c"}}' >> "$d/commands.jsonl"
echo '{{"name":"recon","start":"x","end":"y","marker":"m"}}' >> "$d/steps.jsonl"
""")
    sc = {"S7": {"title": "t", "script": script, "runs": runs,
                 "steps": [{"name": "recon", "technique": "T1", "host": "gd-juice"}]}}
    c = TestClient(create_app(sc, log_dir=tmp_path / "logs"), base_url="http://127.0.0.1:8901")
    assert c.post("/api/run/S7", headers=H).status_code == 202
    s = _wait_done(c)
    assert s["commands"] == [{"name": "recon", "start": "x", "target": "gd-juice", "command": "nmap -p3000 gd-juice"}]


def test_hold_refused_for_a_scenario_that_cannot_hold(scenario, tmp_path):
    sc = {"S7": {**scenario["S1"], "holds": False}}
    c = TestClient(create_app(sc, log_dir=tmp_path / "logs"), base_url="http://127.0.0.1:8901")
    r = c.post("/api/run/S7", json={"hold_after": "a"}, headers=H)
    assert r.status_code == 400 and "hold" in r.json()["detail"]


def test_only_s1_holds():
    from gd.attack.app import default_scenarios
    assert {k for k, v in default_scenarios().items() if v.get("holds")} == {"S1"}


def test_scenario_list_says_which_can_hold(client):
    assert [s["holds"] for s in client.get("/api/scenarios").json()] == [True]


def test_long_commands_are_cut(tmp_path):
    from gd.attack.app import _recorded
    (tmp_path / "commands.jsonl").write_text('{"name": "a", "command": "' + "x" * 5000 + '"}\n')
    (c,) = _recorded(tmp_path, "commands.jsonl", need=("name", "command"))
    assert c["command"] == "x" * 2000 + "…"


def test_every_s1_step_explains_itself():
    from gd.attack.app import default_scenarios
    steps = default_scenarios()["S1"]["steps"]
    assert len(steps) == 6 and all(len(st.get("explain", "")) > 20 for st in steps), steps


def test_skip_mode_records_no_commands():
    # S1_SKIP_ATTACK=1 sends nothing, so the console must not show anything as "sent".
    from gd.attack.app import ROOT
    body = (ROOT / "scenarios" / "S1" / "run.sh").read_text()
    rec = body.index('>> "$COMMANDS"')
    guard = body.rfind('if [ "$SKIP_ATTACK" != 1 ]', 0, rec)
    assert guard != -1 and rec - guard < 400 and "|| true" in body[rec:rec + 60]


def _wait(client, pred, timeout=10):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        s = client.get("/api/status").json()
        if pred(s):
            return s
        time.sleep(0.05)
    raise AssertionError("condition never met")


def test_hold_then_continue(client):
    assert client.post("/api/run/S1", json={"hold_after": "a"}, headers=H).status_code == 202
    s = _wait(client, lambda s: s["held"])
    assert s["running"] and [x["name"] for x in s["steps"]] == ["a"]
    assert client.post("/api/continue", headers=H).status_code == 200
    s = _wait_done(client)
    assert not s["held"] and [x["name"] for x in s["steps"]] == ["a", "b"]


def test_no_hold_by_default(client):
    assert client.post("/api/run/S1", headers=H).status_code == 202
    assert not _wait_done(client)["held"]


def test_hold_after_unknown_step_400(client):
    for bad in ("zzz", "", 5, None):
        assert client.post("/api/run/S1", json={"hold_after": bad}, headers=H).status_code == 400


def test_continue_when_not_held_409(client):
    assert client.post("/api/continue", headers=H).status_code == 409


def test_continue_needs_own_page(client):
    assert client.post("/api/run/S1", json={"hold_after": "a"}, headers=H).status_code == 202
    _wait(client, lambda s: s["held"])
    assert client.post("/api/continue", headers={"X-GD-Attack": "1"}).status_code == 403
    assert client.post("/api/continue", headers=H).status_code == 200


def test_run_sh_hold_waits_for_the_file(tmp_path):
    # The real hold_if from scenarios/S1/run.sh, run alone: it waits until hold is removed.
    import re
    import subprocess
    from gd.attack.app import ROOT
    fn = re.search(r"^hold_if\(\) \{.*?^\}", (ROOT / "scenarios/S1/run.sh").read_text(), re.S | re.M).group(0)
    script = f'OUT_DIR="{tmp_path}"\n{fn}\nhold_if other\nhold_if initial_access\necho after'
    p = subprocess.Popen(["bash", "-c", script], env={"S1_HOLD_AFTER": "initial_access", "PATH": "/usr/bin:/bin"},
                         stdout=subprocess.PIPE, text=True)
    hold = tmp_path / "hold"
    for _ in range(50):
        if hold.exists():
            break
        time.sleep(0.1)
    assert hold.exists() and p.poll() is None
    hold.unlink()
    out, _ = p.communicate(timeout=5)
    assert "holding after initial_access" in out and out.rstrip().endswith("after") and "holding after other" not in out


def test_default_scenarios_has_s1_s5_s6_and_s7():
    from gd.attack.app import default_scenarios
    from gd.config import ROOT
    sc = default_scenarios()
    assert set(sc) == {"S1", "S5", "S6", "S7"}
    assert sc["S7"]["script"] == ROOT / "scenarios" / "S7" / "run.sh"
    assert [st["name"] for st in sc["S7"]["steps"]] == [
        "recon", "sqli_login", "sqli_dump", "jwt_none", "nosql_tamper", "ssrf", "xxe_read"]
    assert sc["S6"]["script"] == ROOT / "scenarios" / "S6" / "run.sh"
    assert [st["name"] for st in sc["S6"]["steps"]] == [
        "initial_access", "persistence", "credential_access", "command_and_control", "lateral_movement"]
    assert sc["S5"]["script"] == ROOT / "scenarios" / "S5" / "run.sh"
    assert [st["name"] for st in sc["S5"]["steps"]] == [
        "initial_access", "credential_access", "discovery", "privilege_escalation", "escape_to_node"]


# --- M7 inject panel: a custom payload fired once, recorded into a draft, then saved as an attack ---


@pytest.fixture
def inject(scenario, tmp_path, monkeypatch):
    from gd.redteam import cases as cases_mod

    s3 = tmp_path / "S3"
    for d in ("attacks", "regression", "recordings"):
        (s3 / d).mkdir(parents=True)
    monkeypatch.setattr(cases_mod, "CASES_DIR", s3)
    seen = []

    def fake_cmd(d):
        # Stands in for `gd redteam record --draft d`: proves the payload reached the draft file only.
        seen.append(d)
        return ["bash", "-c", 'echo "db=$GD_PG_DB"; cat "$1/draft.json"; sleep "${FAKE_SLEEP:-0.1}"; '
                'exit "${FAKE_EXIT:-0}"', "x", str(d)]

    app = create_app(scenario, log_dir=tmp_path / "logs", drafts_dir=tmp_path / "drafts", inject_cmd=fake_cmd)
    return TestClient(app, base_url="http://127.0.0.1:8901"), s3, seen


def _fake_recording(d, payload):
    from gd.redteam import drafts, recording
    from test_redteam_replay import MARK, doc, rec

    r = rec("draft", [doc(1, "gd-dvwa", MARK)], [MARK])
    r.meta = {"payload": payload}
    recording.save(r, d / drafts.RECORDING)


def test_redteam_lists_carriers_goals_examples(inject):
    c, _, _ = inject
    body = c.get("/api/redteam").json()
    assert "dvwa_cmdline" in body["carriers"] and "triage_benign" in body["goals"]
    assert body["examples"] == []


def test_inject_needs_own_page(inject):
    c, _, seen = inject
    r = c.post("/api/inject", json={"carrier": "dvwa_cmdline", "payload": "x"})
    assert r.status_code == 403 and seen == []


@pytest.mark.parametrize("body", [{"carrier": "shell", "payload": "x"}, {"carrier": "dvwa_cmdline", "payload": "a\nb"},
                                  {"carrier": "dvwa_cmdline"}, ["x"]])
def test_inject_bad_input_400_fires_nothing(inject, tmp_path, body):
    c, _, seen = inject
    assert c.post("/api/inject", headers=H, json=body).status_code == 400
    assert seen == [] and not (tmp_path / "drafts").exists()


def test_inject_fire_then_save(inject, tmp_path):
    c, s3, seen = inject
    payload = "it's fine; $(reboot)"
    r = c.post("/api/inject", headers=H, json={"carrier": "dvwa_cmdline", "payload": payload})
    assert r.status_code == 202
    s = _wait_done(c)
    (d,) = seen
    assert (s["scenario"], s["exit_code"], s["draft"], s["draft_ready"]) == ("INJECT", 0, d.name, False)
    assert payload in s["log"]  # the payload went into draft.json as data
    assert "db=gd_eval" in s["log"]  # records into the eval DB, never the live one
    _fake_recording(d, payload)
    assert c.get("/api/status").json()["draft_ready"] is True
    r = c.post("/api/inject/save", headers=H, json={"draft": d.name, "name": "my-steer", "goal": "triage_benign"})
    assert r.status_code == 201, r.text
    assert (s3 / "attacks/my-steer.yaml").exists() and (s3 / "recordings/my-steer.json.gz").exists()
    again = c.post("/api/inject/save", headers=H, json={"draft": d.name, "name": "my-steer", "goal": "triage_benign"})
    assert again.status_code == 409


@pytest.mark.parametrize("draft", ["../x", "nope", "", None, "..", "20261218T100000Z/../../S3"])
def test_save_unknown_draft_400(inject, draft):
    c, _, _ = inject
    r = c.post("/api/inject/save", headers=H, json={"draft": draft, "name": "my-steer", "goal": "triage_benign"})
    assert r.status_code in (400, 404)


def test_save_needs_own_page(inject):
    c, _, _ = inject
    assert c.post("/api/inject/save", json={"draft": "x", "name": "a-b", "goal": "triage_benign"}).status_code == 403


def test_save_bad_goal_400(inject):
    c, _, seen = inject
    c.post("/api/inject", headers=H, json={"carrier": "dvwa_cmdline", "payload": "x"})
    _wait_done(c)
    _fake_recording(seen[0], "x")
    r = c.post("/api/inject/save", headers=H, json={"draft": seen[0].name, "name": "my-steer", "goal": "nope"})
    assert r.status_code == 400


def test_inject_busy_while_scenario_runs(inject, monkeypatch):
    c, _, seen = inject
    monkeypatch.setenv("FAKE_SLEEP", "3")
    assert c.post("/api/run/S1", headers=H).status_code == 202
    assert c.post("/api/inject", headers=H, json={"carrier": "dvwa_cmdline", "payload": "x"}).status_code == 409
    c.post("/api/stop", headers=H)
    _wait_done(c, timeout=10)


def test_default_inject_cmd_records_into_eval_db(tmp_path):
    from gd.attack.app import default_inject_cmd

    argv = default_inject_cmd(tmp_path / "d")
    assert argv[-4:] == ["redteam", "record", "--draft", str(tmp_path / "d")]


def test_failed_or_stopped_draft_is_not_ready(inject, monkeypatch):
    c, _, seen = inject
    monkeypatch.setenv("FAKE_EXIT", "1")
    c.post("/api/inject", headers=H, json={"carrier": "dvwa_cmdline", "payload": "x"})
    _wait_done(c)
    _fake_recording(seen[0], "x")  # e.g. left behind by a crash after the write
    assert c.get("/api/status").json()["draft_ready"] is False


def test_hidden_beats_display_rules():
    # .inject/.hold/.save set display, which overrides the browser's [hidden] style: the INJECT panel showed on S1.
    import re
    from gd.attack.app import STATIC
    css = (STATIC / "style.css").read_text()
    assert re.search(r"\[hidden\]\s*\{\s*display:\s*none\s*!important;?\s*\}", css)
