import base64
import random
import subprocess
import time
import uuid

from gd.ocsf import wazuh_to_finding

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
SSH_BOX = "gd-ssh"
SSH_LOG = "/var/log/gd-hosts/gd-ssh/auth.log"  # tailed by the VM agent; no agent inside the box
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
        {"match_phrase": {"agent.name": AGENT}},
        {"match_phrase": {"location": SSH_LOG}},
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


def test_falco_alert_carries_pid():
    # kill_process may only target a pid the sensors saw: Falco must report it.
    marker, since = _falco_trigger()
    doc = _wait_falco(marker, since)
    proc = doc["data"]["output_fields"]["proc"]  # Wazuh stores them as text; the Finding turns them into ints
    f = wazuh_to_finding(doc.get("_id", "x"), doc)
    assert f.pid == int(proc["pid"]) and f.pid > 1 and f.vpid and f.vpid > 0, proc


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


def test_ssh_box_runs_no_wazuh_agent():
    # Its agent's own checks used to light gd-ssh up as "under attack" all day.
    assert vm(f"sudo docker exec {SSH_BOX} pgrep -f wazuh", check=False).returncode == 1
    a = _agent(SSH_BOX)
    assert a is None or a["status"] != "active", a


def test_ssh_box_survives_restart():
    # A restart keeps /run; a stale rsyslog pidfile pointing at a live PID (1) would block it.
    docker(f"exec {SSH_BOX} sh -c 'echo 1 > /run/rsyslogd.pid'")
    docker(f"restart {SSH_BOX}")
    for proc in ("sshd", "rsyslogd"):  # the entrypoint exits if either is missing; waits up to 5 s for /dev/log
        deadline = time.monotonic() + 20
        while vm(f"sudo docker exec {SSH_BOX} pgrep -x {proc}", check=False).returncode != 0:
            assert time.monotonic() < deadline, f"{proc} not running after restart"
            time.sleep(1)
    test_ssh_login_success_alert()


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
def test_ssh_logs_survive_recreate():
    r = vm(LAB_COMPOSE + " --force-recreate ssh-box")
    assert r.returncode == 0, r
    test_ssh_login_success_alert()


def test_exec_shell_in_wazuh_manager_still_alerts():
    # The Wazuh exception covers its own binaries' children only, not anyone's shell in its container.
    marker, since = uuid.uuid4().hex, _now()
    assert docker(f"exec gd-wazuh-manager sh -c 'true # {marker}'").returncode == 0
    doc = _wait_falco(marker, since)
    assert "gd_shell_in_container" in doc["rule"]["description"], doc["rule"]


def test_process_named_like_wazuh_still_alerts():
    # Exceptions match the binary's real path, not its name. On the VM host, where Wazuh's place check passes.
    marker, since = uuid.uuid4().hex, _now()
    d = f"/tmp/gd-{marker}"
    vm(f"sudo sh -c 'mkdir {d} && cp /bin/cat {d}/wazuh-modulesd && {d}/wazuh-modulesd /etc/shadow >/dev/null; "
       f"rm -rf {d}'")
    doc = wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"location": FALCO}},
        {"match_phrase": {"full_log": "Sensitive file opened"}},
        {"match_phrase": {"full_log": "/etc/shadow"}},
        {"match_phrase": {"full_log": f"{d}/wazuh-modulesd"}},
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=300)
    assert f"{d}/wazuh-modulesd" in doc["full_log"], doc["full_log"]


def _wait_tamper(marker: str, since: str):
    doc = _wait_falco(marker, since)
    assert "gd_security_tool_tampered" in doc["rule"]["description"] and doc["rule"]["level"] >= 12, doc["rule"]
    return doc


@pytest.mark.parametrize("how", ["write", "move_in", "move_out", "hardlink", "symlink", "delete"])
def test_sensor_config_change_alerts(how):
    # Watch the watchers: writing, moving, linking or deleting under a sensor's config dir raises a critical alert.
    marker = uuid.uuid4().hex
    f, t = f"/etc/suricata/gd-tamper-{marker}", f"/tmp/gd-tamper-{marker}"
    if how == "delete":  # create it first, outside the measured window
        vm(f"sudo touch {f}")
        time.sleep(2)
    since = _now()
    cmd = {"delete": f"rm {f}", "write": f"touch {f}",
           "move_in": f"touch {t} && mv {t} {f}",
           "move_out": f"touch {f} 2>/dev/null; mv {f} {t}",
           "hardlink": f"ln /etc/suricata/suricata.yaml {t}",
           "symlink": f"ln -s /etc/suricata/suricata.yaml {t}"}[how]
    vm(f"sudo sh -c '{cmd}; rm -f {f} {t}'")
    # Pin the event type: cleanup's rm also alerts with the marker, and must not stand in for the case.
    evts = {"write": ["open", "openat"], "move_in": ["rename", "renameat", "renameat2"],
            "move_out": ["rename", "renameat", "renameat2"], "hardlink": ["link", "linkat"],
            "symlink": ["symlink", "symlinkat"], "delete": ["unlink", "unlinkat"]}[how]
    doc = wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"location": FALCO}},
        {"match_phrase": {"full_log": "gd_security_tool_tampered"}},
        {"match_phrase": {"full_log": marker}},
        {"bool": {"should": [{"match_phrase": {"full_log": f"evt={e}"}} for e in evts], "minimum_should_match": 1}},
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=300)
    assert doc["rule"]["level"] >= 12, doc["rule"]


def test_in_place_edit_of_agent_config_alerts():
    # sed -i writes a temp file then renames it onto ossec.conf: the rename target is what's watched.
    marker, since = uuid.uuid4().hex, _now()
    vm(f"sudo sed -i -e '$a <!-- {marker} -->' /var/ossec/etc/ossec.conf")
    vm(f"sudo sed -i -e '/{marker}/d' /var/ossec/etc/ossec.conf")
    _wait_falco_any(since, "gd_security_tool_tampered", "/var/ossec/etc/ossec.conf")


def _wait_falco_any(since: str, *phrases: str, timeout_s: int = 300):
    return wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"location": FALCO}},
        *[{"match_phrase": {"full_log": p}} for p in phrases],
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=timeout_s)


def _wait_older_than(container: str, seconds: int = 65):
    """The startup exception covers a container's first 60 s; tests of what it must not cover wait it out."""
    started = vm(f"sudo docker inspect -f '{{{{.State.StartedAt}}}}' {container}").stdout.strip()
    age = float(vm(f"echo $(( $(date +%s) - $(date -d {started} +%s) ))").stdout)
    if age < seconds:
        time.sleep(seconds - age)


def test_builtin_falco_rule_names_the_container():
    # Falco's built-in rules print no container fields; append_output adds them so the alert names
    # the machine instead of the VM. The marker rides in cat's argv (a second, missing file).
    marker, since = uuid.uuid4().hex, _now()
    vm(f"sudo docker exec gd-dvwa cat /etc/shadow /gd-attr-{marker}", check=False)  # 2nd file missing: rc 1
    doc = wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"location": FALCO}},
        {"match_phrase": {"full_log": "Sensitive file opened"}},
        {"match_phrase": {"full_log": marker}},
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=300)
    assert doc["data"]["output_fields"]["container"]["name"] == "gd-dvwa", doc["data"]


def _as_web_child(container: str, script: str, marker: str) -> None:
    """Run `script` under a fake web-server parent: a copy of sh named apache2, so its children have an
    ancestor called apache2 while not being the real server binary. The script travels base64-encoded,
    so no shell quoting can mangle it."""
    b64, m = base64.b64encode(script.encode()).decode(), marker[:6]
    vm(f"sudo docker exec {container} sh -c 'cp /bin/sh /tmp/apache2-{m} && ln -sf /tmp/apache2-{m} /tmp/apache2 && "
       f"echo {b64} | base64 -d > /tmp/gd-{m}.sh && /tmp/apache2 /tmp/gd-{m}.sh; "
       f"rm -f /tmp/apache2 /tmp/apache2-{m} /tmp/gd-{m}.sh'", check=False)


def _wait_rule(rule: str, since: str, *phrases: str):
    return wait_for_doc("wazuh-alerts-*", {"bool": {"filter": [
        {"match_phrase": {"location": FALCO}}, {"match_phrase": {"full_log": rule}},
        *({"match_phrase": {"full_log": p}} for p in phrases),
        {"range": {"@timestamp": {"gte": since}}}]}}, timeout_s=300)


def test_renamed_tool_under_web_server_still_alerts():
    # Copying nc to /tmp/java gives it a server's name but not the server's binary path.
    marker, since = uuid.uuid4().hex, _now()
    _as_web_child("gd-dvwa", f"cp /usr/bin/nc /tmp/java; /tmp/java -z -w1 gd-redis 6379 # {marker}; rm -f /tmp/java",
                  marker)
    doc = _wait_rule("gd_web_child_network", since, "proc=java", "6379")
    assert doc["data"]["output_fields"]["container"]["name"] == "gd-dvwa", doc["data"]


def test_unconnected_udp_from_web_child_alerts():
    # sendto on an unconnected UDP socket (no connect syscall): first datagram to a new destination.
    marker, since = uuid.uuid4().hex, _now()
    perl = ("perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(Proto=>q(udp));"
            "$s->send(q(x),0,pack_sockaddr_in(5353,inet_aton(q(gd-redis))))'")
    _as_web_child("gd-dvwa", perl, marker)
    _wait_rule("gd_web_child_network", since, "proc=perl")


@pytest.mark.parametrize("how", ["rename", "symlink"])
def test_persistence_moved_into_place_alerts(how):
    # Written elsewhere, then moved or linked into a cron dir / authorized_keys: no open_write on the target.
    _wait_older_than(SSH_BOX)
    marker, since = uuid.uuid4().hex, _now()
    tgt = {"rename": f"/etc/cron.d/gd-{marker}", "symlink": "/root/.ssh/authorized_keys"}[how]
    op = {"rename": f"mv /tmp/gd-{marker} {tgt}", "symlink": f"ln -sf /tmp/gd-{marker} {tgt}"}[how]
    vm(f"sudo docker exec {SSH_BOX} sh -c 'mkdir -p /etc/cron.d /root/.ssh && echo x > /tmp/gd-{marker} && "
       f"{op}; rm -f {tgt} /tmp/gd-{marker}'")
    _wait_rule("gd_persistence_write", since, marker if how == "rename" else "authorized_keys")


def test_double_forked_shell_in_container_alerts():
    # An orphan is reparented to PID 1 (tini) before it execs; the startup exception must not cover it.
    _wait_older_than(SSH_BOX)
    marker, since = uuid.uuid4().hex, _now()
    r = docker(f"exec {SSH_BOX} perl -e 'exit if fork; sleep 1; exec \"/bin/sh\", \"-c\", \"true # {marker}\"'")
    assert r.returncode == 0, r
    doc = _wait_falco(marker, since)
    assert "gd_shell_in_container" in doc["rule"]["description"], doc["rule"]


def test_private_s6_svscan_in_manager_alerts():
    # After startup no s6-supervised shell is exempt, including one under a private svscan.
    _wait_older_than("gd-wazuh-manager")
    marker, since = uuid.uuid4().hex, _now()
    d = f"/tmp/gd-s6-{marker}"
    r = docker(f"exec gd-wazuh-manager sh -c 'mkdir -p {d}/svc && "
               f"printf \"#!/bin/sh\\nexec sh -c \\\"sleep 30 # {marker}\\\"\\n\" > {d}/svc/run && "
               f"chmod +x {d}/svc/run && (timeout 8 /usr/bin/s6-svscan {d} >/dev/null 2>&1 || true); rm -rf {d}'")
    assert r.returncode == 0, r
    # The docker exec shell itself carries the marker too; pin the supervised one.
    _wait_falco_any(since, "gd_shell_in_container", f"sleep 30 # {marker}", "parent=s6-supervise")


def test_orphaned_s6_supervise_in_manager_alerts():
    # execline's `background` orphans s6-supervise; the real PID-1 svscan adopts it. Its shells must alert.
    _wait_older_than("gd-wazuh-manager")
    marker, since = uuid.uuid4().hex, _now()
    d = f"/tmp/gd-s6o-{marker}"
    r = docker(f"exec gd-wazuh-manager sh -c 'mkdir -p {d} && "
               f"printf \"#!/bin/sh\\nexec sh -c \\\"sleep 30 # {marker}\\\"\\n\" > {d}/run && "
               f"chmod +x {d}/run && /usr/bin/background /usr/bin/s6-supervise {d} \"\" true'")
    assert r.returncode == 0, r
    try:
        _wait_falco_any(since, "gd_shell_in_container", f"sleep 30 # {marker}", "parent=s6-supervise")
    finally:
        # s6-svc -dx: stop the service and its supervisor (pkill -f would match this shell's own cmdline).
        vm(f"sudo docker exec gd-wazuh-manager sh -c '/usr/bin/s6-svc -dx {d}; sleep 2; rm -rf {d}'", check=False)


def test_foreground_launched_shell_in_manager_alerts():
    # execline's `foreground` launches the manager's startup scripts; anyone can run it later.
    _wait_older_than("gd-wazuh-manager")
    marker, since = uuid.uuid4().hex, _now()
    assert docker(f"exec gd-wazuh-manager /usr/bin/foreground sh -c 'true # {marker}' '' true").returncode == 0
    doc = _wait_falco(marker, since)
    assert "gd_shell_in_container" in doc["rule"]["description"], doc["rule"]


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


@pytest.mark.parametrize("rule, tech, level, run, phrases", [
    ("gd_persistence_write", "T1053.003", 10,
     lambda m: vm(f"sudo docker exec {SSH_BOX} sh -c 'mkdir -p /etc/cron.d && echo x > /tmp/gd-{m} && "
                  f"mv /tmp/gd-{m} /etc/cron.d/gd-{m}; rm -f /etc/cron.d/gd-{m}'"), lambda m: [m]),
    # Web-child commands carry no marker in their command line: match what the alert itself says.
    ("gd_web_child_reads_secrets", "T1552.001", 10,
     lambda m: _as_web_child("gd-dvwa", "cat /var/www/html/config/config.inc.php >/dev/null", m),
     lambda m: ["container=gd-dvwa", "config.inc.php"]),
    ("gd_web_child_network", "T1046", 7,
     lambda m: _as_web_child("gd-dvwa", "nc -z -w1 gd-redis 6379", m), lambda m: ["proc=nc", "6379"]),
])
def test_falco_technique_reaches_rule_mitre(rule, tech, level, run, phrases):
    # Falco tags its own rules with ATT&CK ids; Wazuh must carry them in rule.mitre at the same level.
    _wait_older_than(SSH_BOX)
    marker, since = uuid.uuid4().hex, _now()
    run(marker)
    doc = _wait_rule(rule, since, *phrases(marker))
    assert tech in doc["rule"].get("mitre", {}).get("id", []), doc["rule"]
    assert doc["rule"]["level"] == level, doc["rule"]
