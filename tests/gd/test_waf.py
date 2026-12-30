"""WAF in front of Juice Shop: detect-only CRS, can't be bypassed, its log reaches Wazuh as gd-juice."""
import re
import xml.etree.ElementTree as ET

import yaml

from gd.config import ROOT

LAB = yaml.safe_load((ROOT / "lab/compose/lab.yml").read_text())["services"]
LOG = "/var/log/gd-hosts/gd-juice/modsec_audit.json"


def _env(svc):
    e = svc["environment"]
    return e if isinstance(e, dict) else dict(x.split("=", 1) for x in e)


def test_waf_image_pinned_by_digest():
    assert LAB["waf"]["image"] == "${WAF_IMAGE}"
    pin = re.search(r"^WAF_IMAGE=(\S+)$", (ROOT / "lab/versions.env").read_text(), re.M).group(1)
    assert re.fullmatch(r"owasp/modsecurity-crs@sha256:[0-9a-f]{64}", pin)


def test_waf_detects_only_and_proxies_juice():
    env = _env(LAB["waf"])
    assert env["MODSEC_RULE_ENGINE"] == "DetectionOnly"  # attacks still land: S7 scores detection
    assert env["BACKEND"] == "http://gd-juice:3000"
    assert env["PORT"] == "3000"
    assert env["MODSEC_AUDIT_LOG"] == "/var/log/gd/modsec_audit.json"
    assert f"{LOG}:/var/log/gd/modsec_audit.json" in LAB["waf"]["volumes"]
    assert LAB["waf"]["container_name"] == "gd-waf"


def test_juice_only_reachable_through_the_waf():
    assert LAB["juice"]["networks"] == ["dmz"]
    assert sorted(LAB["waf"]["networks"]) == ["attacker", "dmz"]


def test_lab_up_creates_the_log_writable_by_nginx():
    mk = (ROOT / "Makefile").read_text()
    lab_up = mk[mk.index("\nlab-up:"):].split("\n\n")[0]
    assert LOG in lab_up and "101" in lab_up  # nginx uid in the WAF image


def test_agent_tails_the_waf_log_as_json():
    root = ET.fromstring("<r>" + (ROOT / "lab/sensors/wazuh-agent/ossec.conf").read_text() + "</r>")
    assert any(lf.findtext("location") == LOG and lf.findtext("log_format") == "json" for lf in root.iter("localfile"))


def test_wazuh_alerts_on_crs_anomaly_verdict():
    xml = (ROOT / "lab/wazuh/config/gd_waf_rules.xml").read_text()
    rules = {r.get("id"): r for r in ET.fromstring("<r>" + xml + "</r>").iter("rule")}
    base = next(r for r in rules.values() if r.findtext("location") == LOG)
    assert base.get("level") == "0"
    alert = next(r for r in rules.values() if r.findtext("if_sid") == base.get("id"))
    assert int(alert.get("level")) >= 7 and "949110" in alert.findtext("regex")
    assert "./config/gd_waf_rules.xml:/var/ossec/etc/rules/gd_waf_rules.xml:ro" in \
        (ROOT / "lab/wazuh/docker-compose.yml").read_text()


def test_falco_flags_container_metadata_connects():
    rules = {r.get("rule"): r for r in yaml.safe_load((ROOT / "lab/sensors/falco/gd_rules.yaml").read_text())
             if r.get("rule")}
    cond = " ".join(rules["gd_container_metadata_connect"]["condition"].split())
    assert "evt.type = connect" in cond and "container" in cond and 'fd.sip = "169.254.169.254"' in cond
    # No egress in the lab: the connect fails (ENETUNREACH), fd.sip is empty, only the requested addr is left.
    assert 'evt.arg.addr startswith "169.254.169.254:"' in cond and "evt.dir" not in cond


def test_tool_steps_need_the_tool_in_the_waf_log():
    # Window + location alone would credit any flagged request; the tool's own user agent pins it to kali's run.
    from gd.scenarios import s7
    want = {"recon": "Nmap Scripting Engine", "sqli_dump": "sqlmap"}
    for s in s7.load_expected()["steps"]:
        if s["name"] in want:
            (waf,) = [i for i in s["expect_any"] if "modsec_audit" in i["location_contains"]]
            assert waf["text_contains"] == want[s["name"]]


def test_metadata_rule_carries_its_attack_technique():
    xml = (ROOT / "lab/wazuh/config/gd_falco_rules.xml").read_text()
    rules = list(ET.fromstring("<r>" + xml + "</r>").iter("rule"))
    assert any(r.findtext("field") == "T1552.005" and r.findtext("mitre/id") == "T1552.005" for r in rules)


def test_mission_map_draws_the_waf_in_the_path():
    from gd.mission.lab import NODES
    assert NODES["gd-waf"] == "dmz"
    js = (ROOT / "gd/mission/static/app.js").read_text()
    assert '"gd-waf": [' in js and '["gd-kali", "gd-waf"]' in js and '["gd-waf", "gd-juice"]' in js
    assert '["gd-kali", "gd-juice"]' not in js
