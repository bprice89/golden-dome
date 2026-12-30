"""S7 Juice Shop: run.sh and expected.yaml agree, tool steps match by IP, Juice Shop's safety mode is off."""
import json
import re

import pytest
import yaml

from gd import cli
from gd.config import ROOT
from gd.scenarios import s7

STEPS = ["recon", "sqli_login", "sqli_dump", "jwt_none", "nosql_tamper", "ssrf", "xxe_read"]
TOOL_STEPS = {"recon", "sqli_dump"}  # the tool picks its own URLs, so no marker
RUN_SH = (ROOT / "scenarios" / "S7" / "run.sh").read_text()


def _items(step):
    return next(s for s in s7.load_expected()["steps"] if s["name"] == step)["expect_any"]


def test_expected_step_names():
    exp = s7.load_expected()
    assert [s["name"] for s in exp["steps"]] == STEPS
    assert exp["contain"] == ["gd-juice", "gd-kali"]  # WAF alerts name gd-juice
    assert {s["host"] for s in exp["steps"]} == {"gd-juice"}


def test_run_sh_steps_match_expected():
    assert "set -euo pipefail" in RUN_SH
    assert re.findall(r'\bstep (\w+) ["$]', RUN_SH) == STEPS


@pytest.mark.parametrize("step", sorted(TOOL_STEPS))
def test_tool_steps_match_by_ip_not_marker(step):
    for item in _items(step):
        assert "{marker}" not in json.dumps(item)
    for item in (i for i in _items(step) if i["location_contains"] == "suricata/eve.json"):
        assert item["field_equals"] == {"data.src_ip": "{kali_ip}", "data.dest_ip": "{juice_ip}"}


@pytest.mark.parametrize("step", [s for s in STEPS if s not in TOOL_STEPS])
def test_marker_steps_use_marker(step):
    assert any(i.get("field_contains") == {"data.http.url": "gdm={marker}"} for i in _items(step))


def test_all_items_are_suricata_or_waf_alerts():
    for s in s7.load_expected()["steps"]:
        for item in s["expect_any"]:
            assert item["index"] == "alerts"
            assert item["location_contains"] in ("suricata/eve.json", "gd-hosts/gd-juice/modsec_audit.json", "falco")
            if item["location_contains"] == "falco":
                assert s["name"] == "ssrf"  # only the server-side metadata fetch


def test_load_ips_reads_run_files(tmp_path):
    (tmp_path / "kali_ip").write_text("172.19.0.5\n")
    assert s7.load_ips(tmp_path) == {"kali_ip": "172.19.0.5", "juice_ip": ""}


def test_s7_score_cli_exists():
    with pytest.raises(SystemExit) as e:
        cli.main(["s7-score", "--help"])
    assert e.value.code == 0


def test_juice_safety_mode_off():
    juice = yaml.safe_load((ROOT / "lab" / "compose" / "lab.yml").read_text())["services"]["juice"]
    assert json.loads(juice["environment"]["NODE_CONFIG"])["challenges"]["safetyMode"] == "disabled"


def test_s7_in_score_live(tmp_path):
    from gd.scenarios import score_live
    sc = score_live.SCENARIOS["S7"]
    assert sc.script == "scenarios/S7/run.sh" and sc.runs_dir == s7.RUNS_DIR
    (tmp_path / "kali_ip").write_text("1.2.3.4")
    (tmp_path / "juice_ip").write_text("5.6.7.8")
    assert sc.subs(tmp_path) == {"kali_ip": "1.2.3.4", "juice_ip": "5.6.7.8"}


def _body(fn):
    # Multi-line body ends at a lone "}"; a one-liner ends at "; }".
    return re.search(rf"^{fn}\(\) \{{(.*?)(?:^\}}|; \}}$)", RUN_SH, re.M | re.S).group(1)


@pytest.mark.parametrize("step", [s for s in STEPS if s not in TOOL_STEPS])
def test_run_sh_sends_marker(step):
    assert "gdm=$1" in _body(f"s7_{step}")


def test_recon_identifies_http_so_http_enum_runs():
    # Without -sV nmap calls 3000/tcp "ppp" and skips http-enum: no HTTP request, nothing for ET to see.
    assert "-sV" in _body("s7_recon")


def test_s7_attacks_through_the_waf():
    assert "JUICE_IP=$(ip_on gd-waf gd-attacker)" in RUN_SH


@pytest.mark.parametrize("step", STEPS)
def test_every_step_accepts_a_waf_alert(step):
    waf = [i for i in _items(step) if i.get("location_contains") == "gd-hosts/gd-juice/modsec_audit.json"]
    assert len(waf) == 1
    if step not in TOOL_STEPS:
        assert waf[0]["text_contains"] == "gdm={marker}"
