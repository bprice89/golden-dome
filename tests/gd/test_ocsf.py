import json
from pathlib import Path

import pytest

from gd.config import Settings
from gd.ocsf import wazuh_to_finding, subject_entities

FIX = Path(__file__).parent / "fixtures" / "wazuh"
SETTINGS = Settings(pg_dsn="x", indexer_url="x", indexer_user="x", indexer_password="x", ollama_url="x",
                    ollama_model="x", sensor_agents=["gd-lab-vm"], infra_container_globs=["gd-wazuh-*"])


def load(name):
    d = json.loads((FIX / f"{name}.json").read_text())
    return wazuh_to_finding(d["_id"], d["_source"])


def _doc(level):
    return {"@timestamp": "2026-12-04T15:00:00.000Z", "rule": {"level": level, "id": "1", "description": "x"},
            "agent": {"name": "a", "id": "001"}}


@pytest.mark.parametrize("level,sev", [(3, 1), (4, 2), (9, 3), (10, 4), (15, 5)])
def test_severity_map(level, sev):
    assert wazuh_to_finding("id", _doc(level)).severity_id == sev


def test_finding_basics():
    f = load("sshd_accepted")
    assert f.class_uid == 2004
    assert f.rule_uid == "40112" and f.observer == "gd-ssh"
    assert f.attacks == ["T1078", "T1110"]
    assert "Accepted password for labuser" in f.message


def test_falco_subject_is_container():
    ents = subject_entities(load("falco_shell"), SETTINGS)
    assert ("asset", "gd-dvwa") in ents
    assert ("asset", "gd-lab-vm") not in ents
    assert not any(t == "user" for t, _ in ents)  # Falco's "root" must not become a grouping key


def test_wazuh_container_is_not_subject():
    assert subject_entities(load("falco_wazuh_noise"), SETTINGS) == []


def test_sensor_only_alert_has_no_subject():
    assert subject_entities(load("auditd_promisc"), SETTINGS) == []


def test_sshd_subject_is_agent_host_and_src_ip():
    ents = subject_entities(load("sshd_accepted"), SETTINGS)
    assert {("asset", "gd-ssh"), ("ip", "172.18.0.4"), ("ip", "172.18.0.3"), ("user", "labuser")} <= set(ents)


def test_suricata_ips():
    f = load("suricata_selftest")
    assert (f.src_ip, f.dst_ip) == ("172.19.0.5", "172.19.0.4")
    assert f.attacks == []
    assert "GD IDS selftest" in f.message
    assert {("ip", "172.19.0.5"), ("ip", "172.19.0.4")} == set(subject_entities(f, SETTINGS))


def test_missing_fields_do_not_raise():
    f = wazuh_to_finding("id", _doc(3))
    assert f.title == "x" and f.message == "" and subject_entities(f, SETTINGS) == [("asset", "a")]


def test_wazuh_manager_ip_is_not_subject():
    s = SETTINGS.model_copy(update={"infra_ips": ["172.19.0.4"]})
    assert ("ip", "172.19.0.4") not in subject_entities(load("suricata_selftest"), s)


def test_live_config_excludes_wazuh_manager():
    # The manager reports its own alerts as agent "wazuh.manager"; it is infra, never a case subject.
    from gd.config import load_settings
    f = wazuh_to_finding("id", dict(_doc(3), agent={"name": "wazuh.manager"}))
    assert subject_entities(f, load_settings()) == []


def test_recreated_infra_container_is_still_infra():
    d = json.loads((FIX / "falco_shell.json").read_text())["_source"]
    d["data"]["output_fields"]["container"]["name"] = "652d995c5a44_gd-wazuh-manager"
    assert subject_entities(wazuh_to_finding("id", d), SETTINGS) == []


def _hostlog(location, agent="gd-lab-vm"):
    d = {"@timestamp": "2026-12-04T15:00:00.000Z", "location": location,
         "rule": {"level": 3, "id": "5715", "description": "sshd: authentication success."},
         "agent": {"name": agent, "id": "001"}, "data": {"srcip": "172.19.0.5", "dstuser": "labuser"},
         "full_log": "Accepted password for labuser from 172.19.0.5 port 4242 ssh2"}
    return wazuh_to_finding("id", d)


def test_host_log_dir_names_the_asset():
    # A lab box's logs are tailed by the VM agent from /var/log/gd-hosts/<asset>/; the dir names the machine.
    f = _hostlog("/var/log/gd-hosts/gd-ssh/auth.log")
    assert f.host == "gd-ssh"
    assert ("asset", "gd-ssh") in subject_entities(f, SETTINGS)


@pytest.mark.parametrize("loc", ["/var/log/auth.log", "/var/log/gd-hosts/../auth.log", "/var/log/gd-hosts/auth.log",
                                 "/tmp/var/log/gd-hosts/gd-ssh/auth.log", "/var/log/gd-hosts/GD SSH/auth.log", None])
def test_other_locations_name_no_asset(loc):
    f = _hostlog(loc)
    assert f.host is None
    assert not any(t == "asset" for t, _ in subject_entities(f, SETTINGS))


def _falco(fields):
    d = _doc(7)
    d["data"] = {"output_fields": fields}
    return wazuh_to_finding("id", d)


def test_falco_pids_parsed():
    # Wazuh nests Falco's dotted keys; accept the flat form too.
    f = _falco({"container": {"name": "gd-dvwa"}, "proc": {"pid": 4242, "vpid": 17}})
    assert (f.pid, f.vpid, f.container) == (4242, 17, "gd-dvwa")
    assert _falco({"proc.pid": 4242, "proc.vpid": 17}).pid == 4242


@pytest.mark.parametrize("v,want", [(None, None), ("abc", None), ("4242", 4242), (True, None), (-3, None)])
def test_pid_missing_or_junk_is_none(v, want):
    assert _falco({"proc": {"pid": v}} if v is not None else {}).pid == want


def test_waf_alert_names_the_asset_and_the_client():
    # ModSecurity's audit JSON keeps the attacker in transaction.client_ip; it joins the WAF case to kali's.
    d = {"@timestamp": "2026-12-30T17:00:00.000Z", "location": "/var/log/gd-hosts/gd-juice/modsec_audit.json",
         "rule": {"level": 10, "id": "100401", "description": "WAF: CRS flagged an attack on gd-juice: POST /x"},
         "agent": {"name": "gd-lab-vm", "id": "001"},
         "data": {"transaction": {"client_ip": "172.19.0.5", "host_ip": "172.19.0.6"}},
         "full_log": '{"transaction":{"client_ip":"172.19.0.5"}}'}
    f = wazuh_to_finding("id", d)
    assert f.host == "gd-juice" and f.src_ip == "172.19.0.5"
