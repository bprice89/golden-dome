import subprocess
import uuid

import pytest

from conftest import docker, vm
from test_isolation import _nets
from wazuh_client import wait_for_doc, wazuh_api

AGENT = "gd-lab-vm"
FALCO = "/var/log/falco/events.json"
SURICATA = "/var/log/suricata/eve.json"
ZEEK = "/opt/zeek/logs/current/conn.log"
AUDIT = "/var/log/audit/audit.log"
# gd-juice is distroless (no sh), so the shell trigger runs in gd-dvwa.
SHELL_TARGET = "gd-dvwa"
LAB_COMPOSE = ("sudo docker compose -p gdlab --env-file /mnt/lab/versions.env "
               "-f /mnt/lab/compose/lab.yml up -d --wait")


def _now() -> str:
    # VM clock, so the window matches the manager's receive time.
    return vm("date -u +%Y-%m-%dT%H:%M:%S.%3NZ").stdout.strip()


def _q(location: str, since: str, *must: dict) -> dict:
    return {"bool": {"filter": [
        {"match_phrase": {"agent.name": AGENT}},
        {"match_phrase": {"location": location}},
        {"range": {"@timestamp": {"gte": since}}},
        *must,
    ]}}


def _falco_trigger() -> tuple[str, str]:
    marker, since = uuid.uuid4().hex, _now()
    r = docker(f"exec {SHELL_TARGET} sh -c 'id # {marker}'")
    assert r.returncode == 0 and "uid=" in r.stdout, r
    return marker, since


def _suricata_trigger() -> tuple[str, str]:
    marker, since = uuid.uuid4().hex, _now()
    r = docker(f"exec gd-kali curl -s -o /dev/null -w '%{{http_code}}' "
               f"-H 'X-Test: gd-ids-selftest' 'http://gd-dvwa/?m={marker}'")
    assert r.returncode == 0 and r.stdout.strip().startswith(("2", "3")), r
    return marker, since


def _wait_falco(marker: str, since: str, timeout_s: int = 300):
    return wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"agent.name": AGENT}},
        {"match_phrase": {"location": FALCO}},
        {"match_phrase": {"rule.groups": "falco"}},
        {"match_phrase": {"full_log": marker}},
        {"range": {"@timestamp": {"gte": since}}},
    ]}}, timeout_s=timeout_s)


def _wait_suricata(marker: str, since: str):
    return wait_for_doc("wazuh-archives-*", _q(
        SURICATA, since, {"match_phrase": {"full_log": marker}},
        {"term": {"data.alert.signature_id": 9000001}}))


def test_vm_agent_active():
    items = wazuh_api(f"/agents?name={AGENT}")["data"]["affected_items"]
    assert items and items[0]["status"] == "active", items


def test_falco_shell_in_container():
    marker, since = _falco_trigger()
    doc = _wait_falco(marker, since)
    assert "shell" in doc["rule"]["description"].lower(), doc["rule"]
    assert doc["data"]["output_fields"]["container"]["name"] == SHELL_TARGET, doc["data"]


def test_suricata_selftest_signature():
    marker, since = _suricata_trigger()
    _wait_suricata(marker, since)


def test_zeek_conn_log():
    kali_ip = _nets("gd-kali")["gd-attacker"]
    dvwa_ip = _nets("gd-dvwa")["gd-attacker"]
    _, since = _suricata_trigger()
    wait_for_doc("wazuh-archives-*", _q(
        ZEEK, since, {"term": {"data.id_resp_p": 80}},
        {"match_phrase": {"data.id_orig_h": kali_ip}},
        {"match_phrase": {"data.id_resp_h": dvwa_ip}}))


def test_auditd_execve_in_container():
    since = _now()
    r = docker("exec gd-ssh /usr/bin/uname -a")
    assert r.returncode == 0 and "Linux" in r.stdout, r
    # exe is the container-side binary; the docker CLI's own execve has exe=/usr/bin/docker.
    wait_for_doc("wazuh-archives-*", _q(AUDIT, since, {"match_phrase": {"data.audit.exe": "/usr/bin/uname"}},
                                        {"match_phrase": {"full_log": "uname"}}))


@pytest.mark.slow
def test_sensors_survive_reboot():
    subprocess.run(["limactl", "restart", "gd-lab"], check=True, timeout=600)
    since = _now()
    vm(LAB_COMPOSE)  # lab containers have no restart policy; Wazuh's do
    # Bounded wait for the Wazuh stack and the VM agent to come back.
    deadline = 600
    wait_for_doc("wazuh-archives-*", {"bool": {"filter": [
        {"match_phrase": {"agent.name": AGENT}},
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=deadline)
    s_marker, s_since = _suricata_trigger()
    _wait_suricata(s_marker, s_since)
    # Falco can miss the first exec in a container that started seconds ago (observed after
    # boot), so retry with a fresh marker each time; every attempt is still a new trigger.
    for attempt in range(4):
        f_marker, f_since = _falco_trigger()
        try:
            _wait_falco(f_marker, f_since, timeout_s=60)
            break
        except TimeoutError:
            if attempt == 3:
                raise
