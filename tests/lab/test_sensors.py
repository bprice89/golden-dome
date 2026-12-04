import random
import subprocess
import time
import uuid
from datetime import datetime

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
SSH_AGENT = "gd-ssh"
SSH_OPTS = ("-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "
            "-o PreferredAuthentications=password -o PubkeyAuthentication=no -o ConnectTimeout=5")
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


def _agent(name: str) -> dict | None:
    items = wazuh_api(f"/agents?name={name}")["data"]["affected_items"]
    return items[0] if items else None


def _wait_agent_active(name: str, timeout_s: int = 180, not_id: str | None = None) -> dict:
    """Bounded wait (polls every 10s) for an active agent, optionally with a new agent id."""
    deadline = time.monotonic() + timeout_s
    a = None
    while time.monotonic() < deadline:
        a = _agent(name)
        if a and a["status"] == "active" and a["id"] != not_id:
            return a
        time.sleep(10)
    pytest.fail(f"agent {name} not active (id != {not_id}) after {timeout_s}s: {a}")


def _ssh_from_dvwa(user: str, password: str, cmd: str = "true") -> subprocess.CompletedProcess:
    # check=False: a failed login (exit 5) is the expected result in the failure test.
    return vm(f"sudo docker exec gd-dvwa sshpass -p {password} ssh {SSH_OPTS} {user}@gd-ssh {cmd}", check=False)


def _wait_ssh_alert(since: str, *must: dict, timeout_s: int = 180):
    return wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"agent.name": SSH_AGENT}},
        {"range": {"@timestamp": {"gte": since}}},
        *must,
    ]}}, timeout_s=timeout_s)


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
    port = random.randint(41000, 49000)  # unique source port identifies this connection
    since = _now()
    r = docker(f"exec gd-kali curl -s -o /dev/null -w '%{{http_code}}' --local-port {port} http://gd-dvwa/")
    assert r.returncode == 0 and r.stdout.strip().startswith(("2", "3")), r
    wait_for_doc("wazuh-archives-*", _q(
        ZEEK, since, {"term": {"data.id_resp_p": 80}}, {"term": {"data.id_orig_p": port}},
        {"match_phrase": {"data.id_orig_h": kali_ip}},
        {"match_phrase": {"data.id_resp_h": dvwa_ip}}))


@pytest.mark.slow
def test_zeek_first_minute_shipped_when_agent_starts_first():
    # Boot race: if the agent starts before Zeek creates conn.log, logcollector only finds the file
    # ~64s later and starts at its end, dropping Zeek's first minute.
    # Quiet bridges, like a fresh boot before `make lab-up`: pause every lab container.
    lab = "$(sudo docker ps -q --filter label=com.docker.compose.project=gdlab)"
    try:
        vm("sudo systemctl stop wazuh-agent gd-zeek")
        vm(f"sudo sh -c 'rm -f $(readlink -f {ZEEK})'")  # at boot the file doesn't exist yet
        vm(f"sudo docker pause {lab}")
        vm("sudo systemctl start --no-block wazuh-agent && sleep 5 && sudo systemctl start --no-block gd-zeek")
        for _ in range(36):  # bounded 3 min: agent active and Zeek's conn.log present
            if (vm("systemctl is-active wazuh-agent", check=False).stdout.strip() == "active"
                    and vm(f"sudo test -e {ZEEK}", check=False).returncode == 0):
                break
            time.sleep(5)
        else:
            pytest.fail("agent not active or conn.log missing after 3 min")
    finally:
        vm(f"sudo docker unpause $(sudo docker ps -q --filter status=paused "
           f"--filter label=com.docker.compose.project=gdlab)", check=False)
        vm("sudo systemctl start wazuh-agent gd-zeek", check=False)  # idempotent; restores on early failure
    born = int(vm(f"sudo sh -c 'stat -c %W $(readlink -f {ZEEK})'").stdout)
    assert born > 0, "no birth time on conn.log's filesystem"
    up = int(vm("systemctl show wazuh-agent -p ActiveEnterTimestamp --value | xargs -I{} date -d {} +%s").stdout)
    assert up >= born, f"agent active at {up}, before conn.log was created at {born}"
    # First connection after startup must be shipped (logcollector didn't start past it).
    test_zeek_conn_log()


def test_auditd_execve_in_container():
    marker, since = uuid.uuid4().hex, _now()
    r = docker(f"exec gd-ssh /usr/bin/echo {marker}")
    assert r.returncode == 0 and marker in r.stdout, r
    # exe is the container-side binary; the docker CLI's own execve has exe=/usr/bin/docker.
    wait_for_doc("wazuh-archives-*", _q(AUDIT, since, {"match_phrase": {"data.audit.exe": "/usr/bin/echo"}},
                                        {"match_phrase": {"full_log": marker}}))


def test_ssh_agent_active():
    _wait_agent_active(SSH_AGENT, timeout_s=120)


def test_ssh_agent_survives_restart():
    # A restart keeps client.keys and /run; stale pidfiles pointing at a live PID (1) block daemons.
    before = _wait_agent_active(SSH_AGENT, timeout_s=120)
    docker(f"exec {SSH_AGENT} sh -c 'echo 1 > /run/rsyslogd.pid; "
           f"echo 1 > /var/ossec/var/run/wazuh-agentd-1.pid'")
    docker(f"restart {SSH_AGENT}")
    # Manager shows the old agent "active" for minutes; require a keepalive from the new process.
    restarted = datetime.fromisoformat(_now().replace("Z", "+00:00"))
    a = None
    for _ in range(18):  # bounded 3 min; agent keepalive is every 10s
        a = _agent(SSH_AGENT)
        if a and a.get("lastKeepAlive") and datetime.fromisoformat(a["lastKeepAlive"]) > restarted:
            break
        time.sleep(10)
    else:
        pytest.fail(f"no keepalive from {SSH_AGENT} after restart at {restarted}: {a}")
    assert a["id"] == before["id"]
    for proc in ("sshd", "rsyslogd", "wazuh-agentd"):  # the entrypoint exits if any is missing
        assert vm(f"sudo docker exec {SSH_AGENT} pgrep -x {proc}", check=False).returncode == 0, proc


def test_ssh_auth_failures_alert():
    user, since = f"gdtest-{uuid.uuid4().hex[:8]}", _now()
    for _ in range(5):
        r = _ssh_from_dvwa(user, "wrong")
        assert r.returncode == 5, r  # sshpass 5 = wrong password; 127/255 = no tool/no connection
    _wait_ssh_alert(since, {"match_phrase": {"rule.groups": "authentication_failed"}},
                    {"match_phrase": {"full_log": user}})


def test_ssh_login_success_alert():
    since = _now()
    r = _ssh_from_dvwa("labuser", "labuser", "whoami")
    assert r.returncode == 0 and r.stdout.strip() == "labuser", r
    dvwa_ip = _nets("gd-dvwa")["gd-internal"]
    # 5715 is the sshd success rule; right after failures 40112 ("failures then success") replaces it
    # on the same event. Both carry the Accepted line, which pins user and source.
    _wait_ssh_alert(since, {"terms": {"rule.id": ["5715", "40112"]}},
                    {"match_phrase": {"full_log": f"Accepted password for labuser from {dvwa_ip}"}})


@pytest.mark.slow
def test_ssh_agent_reenrolls_after_recreate():
    old = _wait_agent_active(SSH_AGENT, timeout_s=120)
    r = vm(LAB_COMPOSE + " --force-recreate ssh-box")
    assert r.returncode == 0, r
    # A new agent id proves a fresh enrollment replaced the old registration.
    _wait_agent_active(SSH_AGENT, timeout_s=300, not_id=old["id"])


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
    # Zeek must be supervised back up too: every zeekctl node running (bounded 3 min).
    down = "?"
    for _ in range(36):
        down = vm("sudo /opt/zeek/bin/zeekctl status | awk 'NR>1 && $4!=\"running\"'", check=False).stdout.strip()
        if not down and vm("systemctl is-active gd-zeek", check=False).stdout.strip() == "active":
            break
        time.sleep(5)
    assert not down, f"zeek nodes not running after reboot: {down}"
    s_marker, s_since = _suricata_trigger()
    _wait_suricata(s_marker, s_since)
    # Known gap: for roughly the first 1-2 minutes after Falco starts (cold boot) the first exec can
    # go undetected; reproduced 3x, never in steady state (non-slow test has no retry) and not when
    # the lab starts >90s after boot. Not root-caused. Retry only here, fresh marker each time, and
    # require a hit within ~4 attempts.
    for attempt in range(1, 5):
        f_marker, f_since = _falco_trigger()
        try:
            _wait_falco(f_marker, f_since, timeout_s=60)
            print(f"falco detected on post-boot attempt {attempt}")
            return
        except TimeoutError:
            pass
    pytest.fail("Falco never detected the shell exec after reboot (4 attempts)")
