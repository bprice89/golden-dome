import json

from gd.scenarios import s1, s6

NAMES = ["initial_access", "persistence", "credential_access", "command_and_control", "lateral_movement"]
STEPS = [{"name": n, "start": f"2026-12-16T16:0{i}:00.000Z", "end": f"2026-12-16T16:0{i}:05.000Z",
          "marker": f"mk{i}"} for i, n in enumerate(NAMES)]


def test_expected_has_the_five_laptop_steps():
    exp = s6.load_expected()
    assert exp["id"] == "S6"
    assert [s["name"] for s in exp["steps"]] == NAMES
    for st in exp["steps"]:
        assert st["technique"] and st["explain"] and st["expect_any"], st["name"]


def test_laptop_ip_from_run_dir(tmp_path):
    assert s6.load_laptop_ip(tmp_path) is None
    (tmp_path / "laptop_ip").write_text("172.21.250.10\n")
    assert s6.load_laptop_ip(tmp_path) == "172.21.250.10"


def test_lateral_movement_pins_the_laptop_source_ip():
    # The gd-ssh success must come from the laptop, not any other host's login in the window.
    exp = s6.load_expected()
    qs = s1.step_queries(STEPS, 4, exp["steps"][4]["expect_any"], subs={"laptop_ip": "172.21.250.10"})
    assert any("Accepted publickey for labuser from 172.21.250.10" in json.dumps(q) for _, q in qs)


def test_endpoint_steps_key_on_laptop_agent_and_marker():
    # Steps 1, 2 and 4 carry the run's marker (payload name, persistence entry, beacon argv). The laptop's own
    # enrolled agent reports them, so they're scoped to agent gd-laptop and its osquery log.
    exp = s6.load_expected()
    for i in (0, 1, 3):
        qs = [json.dumps(q) for _, q in s1.step_queries(STEPS, i, exp["steps"][i]["expect_any"],
                                                         subs={"laptop_ip": "x"})]
        assert any(f'"mk{i}"' in q and '"agent.name": "gd-laptop"' in q and "osquery" in q for q in qs), NAMES[i]


def test_score_detects_from_a_matching_alert():
    def search(index, query):
        q = json.dumps(query)
        return [{"_id": "a", "@timestamp": "2026-12-16T16:00:04.000Z"}] \
            if '"100301"' in q and '"mk0"' in q else []
    r = s6.score(STEPS, s6.load_expected(), search, "172.21.250.10")
    assert [x.detected for x in r] == [True, False, False, False, False]
    assert r[0].ttd_s == 4.0
