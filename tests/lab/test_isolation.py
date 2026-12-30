import fnmatch
import glob
import json
import re

import pytest

from conftest import docker, vm


def dexec_fail_ok(args: str):
    # Failure is the expected result here, so don't raise on non-zero.
    return vm(f"sudo docker {args}", check=False)

NETS = ["gd-attacker", "gd-dmz", "gd-internal"]
TARGETS = ["gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-waf", "gd-ssh", "gd-redis", "gd-postgres"]
IMAGE_RE = re.compile(r"^\s*image:\s*(\S+)", re.M)
FROM_RE = re.compile(r"^FROM\s+(?:--platform=\S+\s+)?(\S+)", re.M | re.I)


def _versions() -> dict:
    out = {}
    for line in open("lab/versions.env"):
        if "=" in line and not line.startswith("#"):
            k, v = line.strip().split("=", 1)
            out[k] = v
    return out


def _running_lab_containers() -> list:
    out = docker("ps --filter label=com.docker.compose.project=gdlab --format '{{.Names}}'")
    return out.stdout.split()


EXPECTED = {
    "gd-kali": {"gd-attacker"},
    "gd-dvwa": {"gd-attacker", "gd-dmz", "gd-internal"},
    "gd-juice": {"gd-dmz"},  # only through gd-waf
    "gd-waf": {"gd-attacker", "gd-dmz"},
    "gd-cve": {"gd-attacker", "gd-dmz"},
    "gd-dvwa-db": {"gd-dmz"},
    "gd-ssh": {"gd-internal"},
    "gd-redis": {"gd-internal"},
    "gd-postgres": {"gd-internal"},
}


def _nets(c: str) -> dict:
    """Network name -> IP for a container."""
    info = json.loads(docker(f"inspect {c}").stdout)[0]
    return {n: v["IPAddress"] for n, v in info["NetworkSettings"]["Networks"].items()}


def _probe(c: str, ip: str, port: int):
    # nc from the VM inside the container's netns; exit 1 = refused/unreachable/timeout.
    return vm(f"sudo nsenter -t {_pid(c)} -n nc -z -w 3 {ip} {port}", check=False)


def test_network_membership():
    for c, nets in EXPECTED.items():
        assert set(_nets(c)) == nets, c
    both = [c for c, n in EXPECTED.items() if "gd-internal" in n and n - {"gd-internal"}]
    assert both == ["gd-dvwa"]


def test_dmz_and_attacker_hosts_cannot_reach_internal_or_db():
    internal = [(_nets(c)["gd-internal"], p) for c, p in
                (("gd-redis", 6379), ("gd-ssh", 22), ("gd-postgres", 5432))]
    for c in ("gd-kali", "gd-juice", "gd-waf", "gd-cve", "gd-dvwa-db"):
        for ip, port in internal:
            r = _probe(c, ip, port)
            assert r.returncode == 1, f"{c} -> {ip}:{port} rc={r.returncode} {r.stderr}"
    db_ip = _nets("gd-dvwa-db")["gd-dmz"]
    r = _probe("gd-kali", db_ip, 3306)
    assert r.returncode == 1, f"kali reached dvwa-db rc={r.returncode}"
    # Control: dvwa really can reach the db and internal IPs, so rc 1 above means blocked.
    assert _probe("gd-dvwa", db_ip, 3306).returncode == 0
    assert _probe("gd-dvwa", internal[0][0], 6379).returncode == 0


def test_networks_internal():
    for n in NETS:
        info = json.loads(docker(f"network inspect {n}").stdout)[0]
        assert info["Internal"] is True, n
        assert info["Options"]["com.docker.network.bridge.name"] == n


def _pid(c: str) -> str:
    return docker(f"inspect -f '{{{{.State.Pid}}}}' {c}").stdout.strip()


def test_no_egress_from_any_lab_container():
    # Probe from each container's netns with the VM's tools, so the result
    # does not depend on what is installed in the image.
    names = _running_lab_containers()
    assert set(names) == set(EXPECTED), names
    for c in names:
        pid = _pid(c)
        assert pid.isdigit() and pid != "0", c
        ns = f"sudo nsenter -t {pid} -n"
        # curl exit 7 (connect failed) or 28 (timeout); 127 would mean no tool.
        r = vm(f"{ns} curl -sS -m 5 -o /dev/null https://1.1.1.1", check=False)
        assert r.returncode in (7, 28), f"{c}: curl rc={r.returncode} {r.stderr}"
        # Control: the resolver works for the container's own name.
        ok = vm(f"{ns} dig +time=3 +tries=1 +short @127.0.0.11 {c}", check=False)
        assert re.search(r"\d+\.\d+\.\d+\.\d+", ok.stdout), f"{c}: resolver control failed"
        r = vm(f"{ns} dig +time=3 +tries=1 +short @127.0.0.11 example.com", check=False)
        assert r.returncode not in (126, 127), f"{c}: dig missing"
        assert not re.search(r"\d+\.\d+\.\d+\.\d+", r.stdout), f"{c} resolved example.com"


def test_attacker_reaches_dmz():
    for url in ("http://gd-dvwa/login.php", "http://gd-waf:3000/"):
        r = docker(f"exec gd-kali curl -s -m 10 -o /dev/null -w '%{{http_code}}' {url}")
        assert r.stdout.strip() == "200", (url, r.stdout, r.stderr)


def test_attacker_cannot_bypass_the_waf():
    juice = _nets("gd-juice")["gd-dmz"]
    r = vm(f"sudo docker exec gd-kali curl -s -m 5 -o /dev/null -w %{{http_code}} http://{juice}:3000/", check=False)
    assert r.stdout.strip() == "000" and r.returncode != 0, (r.stdout, r.stderr)


def test_attacker_cannot_reach_internal():
    # Use IPs: a DNS failure must not count as "unreachable".
    for host, port in (("gd-redis", 6379), ("gd-ssh", 22), ("gd-postgres", 5432)):
        ip = _nets(host)["gd-internal"]
        r = dexec_fail_ok(f"exec gd-kali timeout 6 nc -z -w 3 {ip} {port}")
        # nc -z exits 1 on refused/timeout/unreachable; 126/127 would mean no tool.
        assert r.returncode == 1, f"kali vs {host} {ip}:{port}: rc={r.returncode} {r.stderr}"


def test_images_allowlisted_and_pinned():
    allow = _versions()["IMAGE_ALLOWLIST"].split(",")
    files = glob.glob("lab/compose/**/*.yml", recursive=True)
    files += glob.glob("lab/compose/**/Dockerfile", recursive=True)
    files += glob.glob("lab/wazuh/docker-compose.yml")
    assert files
    for f in files:
        text = open(f).read()
        refs = FROM_RE.findall(text) if f.endswith("Dockerfile") else IMAGE_RE.findall(text)
        for ref in refs:
            if ref.startswith("$") and "@sha256:" not in ref:
                # ${VAR} refs resolve through versions.env; check the value.
                var = re.search(r"\$\{?(\w+)", ref).group(1)
                ref = _versions()[var]
            assert "@sha256:" in ref, f"{f}: {ref} not digest-pinned"
            assert ":latest" not in ref, f"{f}: {ref}"
            repo = ref.split("@")[0].split(":")[0]
            assert any(fnmatch.fnmatch(repo, a) for a in allow), f"{f}: {repo} not allowlisted"


def test_pivot_path_exists():
    for host, port in (("gd-redis", 6379), ("gd-ssh", 22)):
        r = docker(f"exec gd-dvwa nc -z -w 3 {host} {port}")
        assert r.returncode == 0, f"dvwa cannot reach {host}:{port}"


def test_targets_weak_by_design():
    r = docker("exec gd-dvwa redis-cli -h gd-redis PING")
    assert r.stdout.strip() == "PONG"
    r = docker("exec gd-dvwa sshpass -p labuser ssh -o StrictHostKeyChecking=no "
               "-o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 labuser@gd-ssh whoami")
    assert r.stdout.strip() == "labuser", r.stderr


def test_dockerfile_digests_match_versions_env():
    v = _versions()
    pinned = {x.split("@")[0]: x for k, x in v.items() if k.endswith("_BASE_IMAGE")}
    for f in glob.glob("lab/compose/**/Dockerfile", recursive=True):
        for ref in FROM_RE.findall(open(f).read()):
            repo = ref.split("@")[0]
            known = {**pinned, v["DVWA_IMAGE"].split("@")[0]: v["DVWA_IMAGE"]}
            assert repo in known, f"{f}: {repo} not recorded in versions.env"
            assert ref == known[repo], f"{f}: digest drift for {repo}"


# ---- S5 box (optional; a separate compose project gdk8s). Tests skip when the box is down. ----

def _box_up() -> bool:
    return "gd-k8s" in docker("ps --filter name=gd-k8s --format '{{.Names}}'").stdout.split()


def _kubectl(args: str, check: bool = True):
    return vm(f"sudo docker exec gd-k8s kubectl {args}", check=check)


def test_box_network_membership_and_no_published_ports():
    if not _box_up():
        pytest.skip("S5 box not running (make box-up)")
    # The node sits on the attacker and DMZ networks only — never gd-internal (the crown-jewel segment).
    assert set(_nets("gd-k8s")) == {"gd-attacker", "gd-dmz"}, _nets("gd-k8s")
    ports = json.loads(docker("inspect gd-k8s").stdout)[0]["NetworkSettings"]["Ports"] or {}
    published = [p for p, b in ports.items() if b]
    assert published == [], f"gd-k8s publishes ports to the VM: {published}"


def test_box_node_and_pod_have_no_egress():
    if not _box_up():
        pytest.skip("S5 box not running (make box-up)")
    # Node: internal networks only, so no route off the VM.
    pid = _pid("gd-k8s")
    r = vm(f"sudo nsenter -t {pid} -n curl -sS -m 5 -o /dev/null https://1.1.1.1", check=False)
    assert r.returncode in (7, 28), f"gd-k8s egress rc={r.returncode}"
    # Pod: a workload reaching the internet would mean the node routes out. curl is in the app image.
    r = _kubectl("-n acme-web exec deploy/acme-status -- curl -sS -m 5 -o /dev/null https://1.1.1.1", check=False)
    assert r.returncode != 0, "acme-web pod reached the internet"


def test_box_node_is_sysbox_isolated_from_vm():
    """The node runs under sysbox-runc (user-namespaced), so a pod breakout reaches the node, not the lab VM.
    Under the old privileged node, /dev/vda (the VM disk) was visible here and the VM was mountable."""
    if not _box_up():
        pytest.skip("S5 box not running (make box-up)")
    info = json.loads(docker("inspect gd-k8s").stdout)[0]
    assert info["HostConfig"]["Runtime"] == "sysbox-runc", info["HostConfig"]["Runtime"]
    assert not info["HostConfig"].get("Privileged"), "node must not be privileged under sysbox"
    # The VM's block devices must not be reachable from inside the node.
    r = vm("sudo docker exec gd-k8s ls /dev/vda", check=False)
    assert r.returncode != 0, "VM disk /dev/vda is visible inside the node"
    # The node is user-namespaced: container root maps to an unprivileged VM uid (not 0).
    um = vm("sudo docker exec gd-k8s cat /proc/self/uid_map", check=False).stdout.split()
    assert len(um) == 3 and um[0] == "0" and int(um[1]) > 0, f"node not user-namespaced: {um}"


def test_box_images_allowlisted_and_pinned():
    v = _versions()
    allow = v["IMAGE_ALLOWLIST"].split(",")
    refs = [v["K3S_IMAGE"], v["POLICY_REPORTER_IMAGE"]]
    refs += [f"reg.kyverno.io/kyverno/{x}" for x in v["KYVERNO_IMAGES"].split(",")]
    for ref in refs:
        assert "@sha256:" in ref, f"{ref} not digest-pinned"
        repo = ref.split("@")[0].split(":")[0]
        assert any(fnmatch.fnmatch(repo, a) for a in allow), f"{repo} not allowlisted"


# ---- S6 laptop box (optional; compose project gdlaptop). Tests skip when the laptop is down. ----

def _laptop_up() -> bool:
    return "gd-laptop" in docker("ps --filter name=gd-laptop --format '{{.Names}}'").stdout.split()


def test_laptop_network_membership_and_no_published_ports():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    # Corp LAN + the internet side only: never on gd-internal (the pivot is one routed hop, tested below).
    # gd-laptop-mgmt carries only the agent's link to the relay; isolation leaves it up.
    assert set(_nets("gd-laptop")) == {"gd-corp", "gd-attacker", "gd-laptop-mgmt"}, _nets("gd-laptop")
    info = json.loads(docker("network inspect gd-corp").stdout)[0]
    assert info["Internal"] is True
    host = json.loads(docker("inspect gd-laptop").stdout)[0]
    published = [p for p, b in (host["NetworkSettings"]["Ports"] or {}).items() if b]
    assert published == [], f"gd-laptop publishes ports to the VM: {published}"
    assert not host["HostConfig"].get("Privileged")
    assert set(host["HostConfig"]["CapAdd"] or []) <= {"CAP_SYS_PTRACE", "SYS_PTRACE"}


def test_laptop_has_no_egress():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    r = vm(f"sudo nsenter -t {_pid('gd-laptop')} -n curl -sS -m 5 -o /dev/null https://1.1.1.1", check=False)
    assert r.returncode in (7, 28), f"gd-laptop egress rc={r.returncode}"


def test_laptop_reaches_only_gd_ssh_port_22_on_internal():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    ssh = _nets("gd-ssh")["gd-internal"]
    # Control: the one hop works, so the refusals below mean blocked, not broken.
    assert _probe("gd-laptop", ssh, 22).returncode == 0, "laptop can't reach gd-ssh:22 (make laptop-up)"
    blocked = [(ssh, 80), (_nets("gd-redis")["gd-internal"], 6379), (_nets("gd-postgres")["gd-internal"], 5432),
               (_nets("gd-dvwa")["gd-internal"], 80), (_nets("gd-dvwa-db")["gd-dmz"], 3306)]
    for ip, port in blocked:
        r = _probe("gd-laptop", ip, port)
        assert r.returncode == 1, f"gd-laptop -> {ip}:{port} rc={r.returncode} {r.stderr}"


def test_laptop_user_has_no_capabilities():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    # The attacker lands as alice. osqueryd's SYS_PTRACE must not reach her processes.
    out = vm("sudo docker exec -u alice gd-laptop sh -c 'id -u; grep CapEff /proc/self/status'").stdout.split()
    assert out[0] == "2000" and out[-1] == "0000000000000000", out


def test_internal_cannot_open_connections_to_laptop():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    # The return rule allows only replies from gd-ssh:22, so gd-ssh can't start a connection to the laptop.
    # A listener on the laptop makes "refused" impossible: rc 1 here means dropped.
    lp = _pid("gd-laptop")
    vm(f"sudo sh -c 'nsenter -t {lp} -n timeout 8 nc -l 172.21.250.10 2222 >/dev/null 2>&1 &'")
    assert _probe("gd-laptop", "172.21.250.10", 2222).returncode == 0, "listener control failed"
    vm(f"sudo sh -c 'nsenter -t {lp} -n timeout 8 nc -l 172.21.250.10 2222 >/dev/null 2>&1 &'")
    r = _probe("gd-ssh", "172.21.250.10", 2222)
    assert r.returncode == 1, f"gd-ssh opened a connection to the laptop rc={r.returncode}"


def test_containment_block_survives_laptop_up():
    """An analyst's block_ip on gd-ssh (executor DROPs in DOCKER-USER) must still win after laptop-up re-runs."""
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    ssh = _nets("gd-ssh")["gd-internal"]
    rule = f"-d {ssh} -m comment --comment gd-action-test -j DROP"
    # Fresh laptop-up: the jump isn't there yet when the block lands.
    while vm("sudo iptables -D DOCKER-USER -j GD-LAPTOP", check=False).returncode == 0:
        pass
    vm(f"sudo iptables -I DOCKER-USER {rule}")
    try:
        vm("sudo bash /mnt/lab/laptop/laptop-up.sh")
        r = _probe("gd-laptop", ssh, 22)
        assert r.returncode == 1, "laptop reached a blocked gd-ssh"
    finally:
        vm(f"sudo iptables -D DOCKER-USER {rule}", check=False)


def _manager_agents() -> str:
    return vm("sudo docker exec gd-wazuh-manager /var/ossec/bin/agent_control -l").stdout


def test_laptop_runs_its_own_enrolled_agent():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    assert re.search(r"Name: gd-laptop,.*Active", _manager_agents()), _manager_agents()


def test_laptop_reaches_wazuh_only_through_relay_agent_ports():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    relay = _nets("gd-wazuh-relay")["gd-laptop-mgmt"]
    assert _probe("gd-laptop", relay, 1514).returncode == 0, "relay :1514 unreachable"
    # No enrollment (1515) or API: the manager enrolls without a password and lets a name be re-taken, so an
    # attacker on the laptop could re-enroll as gd-lab-vm and cut off its alerts. gd-laptop's key is pre-issued.
    for port in (1515, 55000):
        assert _probe("gd-laptop", relay, port).returncode == 1, f"relay forwards :{port}"
    # The laptop has no path to the Wazuh network itself.
    for c, port in (("gd-wazuh-manager", 55000), ("gd-wazuh-indexer", 9200)):
        r = _probe("gd-laptop", _nets(c)["gd-wazuh"], port)
        assert r.returncode == 1, f"laptop reached {c}:{port}"
    # Only the laptop's management network reaches the relay.
    assert set(_nets("gd-wazuh-relay")) == {"gd-laptop-mgmt", "gd-wazuh"}


def test_hop_heals_after_restarts():
    """Restarting gd-ssh or the laptop drops routes; the VM watcher re-applies them without make laptop-up."""
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    ssh = _nets("gd-ssh")["gd-internal"]
    for c in ("gd-ssh", "gd-laptop"):
        docker(f"restart {c}")
        ok = False
        for _ in range(30):
            if _probe("gd-laptop", ssh, 22).returncode == 0:
                ok = True
                break
            vm("sleep 1")
        assert ok, f"hop not restored after restarting {c}"
    # The laptop's agent must reconnect after a restart (stale pidfiles once stopped it starting).
    health = ""
    for _ in range(40):
        health = docker("inspect -f '{{.State.Health.Status}}' gd-laptop").stdout.strip()
        if health == "healthy":
            break
        vm("sleep 3")
    assert health == "healthy", f"gd-laptop {health} after restart (agent not reconnected?)"
    key = vm("sudo cat /var/lib/gd-laptop/home/alice/.ssh/id_ed25519.pub").stdout.strip()
    assert key in vm("sudo docker exec gd-ssh cat /home/labuser/.ssh/authorized_keys").stdout


def test_laptop_user_cannot_read_agent_key_or_enroll():
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    r = vm("sudo docker exec -u alice gd-laptop cat /var/ossec/etc/client.keys", check=False)
    assert r.returncode != 0, "alice can read the agent key"
    r = vm("sudo docker exec -u alice gd-laptop sh -c "
           "\"echo \\\"OSSEC A:'gd-probe'\\\" | timeout 8 openssl s_client -quiet -connect gd-wazuh-relay:1515\"",
           check=False)
    assert "OSSEC K:" not in r.stdout, "laptop enrolled a new agent"


def test_hop_heals_after_isolate_and_undo():
    """Undoing an isolate reconnects gd-corp at the same IP (executor); the watcher must restore the route."""
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    ssh = _nets("gd-ssh")["gd-internal"]
    docker("network disconnect gd-corp gd-laptop")
    try:
        assert _probe("gd-laptop", ssh, 22).returncode == 1, "isolated laptop still reaches gd-ssh"
    finally:
        docker("network connect --ip 172.21.250.10 gd-corp gd-laptop")
    for _ in range(20):
        if _probe("gd-laptop", ssh, 22).returncode == 0:
            break
        vm("sleep 1")
    assert _probe("gd-laptop", ssh, 22).returncode == 0, "hop not restored after reconnect"


@pytest.mark.parametrize("target", ["gd-laptop", "gd-ssh"])
def test_executor_isolate_undo_restores_and_hop_heals(target):
    """Through the signed executor: the laptop comes back at its pinned IPs, gd-ssh (dynamic) just reconnects."""
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    from gd.actions import client
    from gd.config import load_settings
    s = load_settings()
    before = _nets(target)
    a = {"id": 990100 + len(target), "kind": "isolate_container", "target": target, "params": {}}
    ok, res = client.send(s, a, "do")
    assert ok, res
    a["result"] = res
    ok, res = client.send(s, a, "undo")
    assert ok, res
    after = _nets(target)
    assert set(after) == set(before)
    if target == "gd-laptop":
        assert after == before, f"laptop IPs changed: {before} -> {after}"
    ssh = _nets("gd-ssh")["gd-internal"]
    for _ in range(20):
        if _probe("gd-laptop", ssh, 22).returncode == 0:
            break
        vm("sleep 1")
    assert _probe("gd-laptop", ssh, 22).returncode == 0, "hop not restored"


def test_isolated_laptop_keeps_reporting_and_reaches_only_the_relay():
    """Like real EDR isolation: the network is cut, the agent's channel to the console stays up."""
    if not _laptop_up():
        pytest.skip("S6 laptop not running (make laptop-up)")
    from gd.actions import client
    from gd.config import load_settings
    s = load_settings()
    ssh, web = _nets("gd-ssh")["gd-internal"], _nets("gd-dvwa")["gd-attacker"]
    relay = _nets("gd-wazuh-relay")["gd-laptop-mgmt"]
    a = {"id": 990200, "kind": "isolate_container", "target": "gd-laptop", "params": {}}
    ok, res = client.send(s, a, "do")
    assert ok and "gd-laptop-mgmt" not in res["networks"], res
    try:
        assert _probe("gd-laptop", ssh, 22).returncode == 1
        assert _probe("gd-laptop", web, 80).returncode == 1
        assert _probe("gd-laptop", relay, 1514).returncode == 0, "agent channel cut by isolation"
        # Nothing else on the management network: not the VM (its gateway would expose VM services), not
        # the relay's other ports.
        for ip, port in (("172.22.0.1", 22), (relay, 1515), (relay, 55000)):
            assert _probe("gd-laptop", ip, port).returncode == 1, f"isolated laptop reached {ip}:{port}"
        # The agent's session survives: a manager ack lands after isolation (Active alone lags by 10 min).
        t0 = int(vm("date +%s").stdout)
        vm("sleep 25")  # past the agent's 20 s keepalive
        st = vm("sudo docker exec gd-laptop cat /var/ossec/var/run/wazuh-agentd.state").stdout
        ack = re.search(r"^last_ack='([^']+)'", st, re.M)
        assert "status='connected'" in st and ack, st
        acked = int(vm(f"date -d '{ack.group(1)}' +%s").stdout)
        assert acked > t0, f"no ack since isolation: {ack.group(1)}"
    finally:
        a["result"] = res
        assert client.send(s, a, "undo")[0]


LAB_COMPOSE_UP = ("sudo docker compose -p gdlab --env-file /mnt/lab/versions.env "
                  "-f /mnt/lab/compose/lab.yml up -d --wait")  # lab boxes have no restart policy
GATEWAYS = {"gd-attacker": "172.19.0.1", "gd-dmz": "172.20.0.1", "gd-internal": "172.18.0.1", "gd-corp": "172.21.0.1"}


def _guard_drops(ipt: str = "iptables") -> int:
    """Packets GD-INPUT has dropped so far: proves a probe was blocked by the guard, not just refused."""
    out = vm(f"sudo {ipt} -L GD-INPUT -v -x -n").stdout
    return sum(int(line.split()[0]) for line in out.splitlines() if " DROP " in f" {line} ")


def _blocked_to_vm(c: str, net: str) -> None:
    pid = _pid(c)
    before = _guard_drops()
    r = vm(f"sudo nsenter -t {pid} -n nc -z -w 3 {GATEWAYS[net]} 22", check=False)
    assert r.returncode == 1 and _guard_drops() > before, f"{c} reached (or was refused by) VM sshd over IPv4"
    lladdr = vm(f"ip -6 -o addr show dev {net} scope link").stdout.split()[3].split("/")[0]
    prefix = GATEWAYS[net].rsplit(".", 2)[0]
    ifc = vm(f"sudo nsenter -t {pid} -n ip -o -4 addr").stdout
    dev = next(line.split()[1] for line in ifc.splitlines() if f" {prefix}." in line)
    if not vm(f"sudo nsenter -t {pid} -n ip -6 -o addr show dev {dev}").stdout.strip():
        return  # Docker gives the box no IPv6 on this net: no IPv6 path to the VM exists
    before6 = _guard_drops("ip6tables")
    r = vm(f"sudo nsenter -t {pid} -n nc -6 -z -w 3 {lladdr}%{dev} 22", check=False)
    assert r.returncode == 1 and _guard_drops("ip6tables") > before6, f"{c} reached VM sshd over IPv6 link-local"


@pytest.mark.parametrize("c,net", [("gd-kali", "gd-attacker"), ("gd-juice", "gd-dmz"), ("gd-redis", "gd-internal")])
def test_lab_containers_cannot_reach_the_vm(c, net):
    """The VM runs the lab; no box (least of all kali) may open a connection to it, over IPv4 or IPv6."""
    _blocked_to_vm(c, net)
    # Control: the VM can still open connections into the box (replies come back through INPUT).
    assert vm(f"ping -c1 -W2 {_nets(c)[net]}", check=False).returncode == 0


def test_laptop_and_k8s_node_cannot_reach_the_vm():
    if _laptop_up():
        _blocked_to_vm("gd-laptop", "gd-corp")
    if _box_up():
        _blocked_to_vm("gd-k8s", "gd-dmz")  # the S5 breakout lands on this node


def test_input_guard_enabled_first_and_survives_docker_restart():
    assert vm("systemctl is-enabled gd-input-guard").stdout.strip() == "enabled"
    # docker.service requires the guard, so containers never start without it.
    assert "gd-input-guard.service" in vm("systemctl show docker -p Requires --value").stdout
    vm("sudo systemctl restart docker")
    for ipt in ("iptables", "ip6tables"):
        first = vm(f"sudo {ipt} -S INPUT").stdout.splitlines()[1]
        assert first == "-A INPUT -j GD-INPUT", f"{ipt}: {first}"
    vm(LAB_COMPOSE_UP)
    _blocked_to_vm("gd-kali", "gd-attacker")


def test_reprovision_reapplies_guard_without_restarting_docker():
    since = vm("systemctl show docker -p ActiveEnterTimestampMonotonic --value").stdout.strip()
    vm("sudo bash /mnt/lab/provision/base.sh >/dev/null 2>&1")
    assert vm("systemctl show docker -p ActiveEnterTimestampMonotonic --value").stdout.strip() == since
    assert vm("sudo iptables -S INPUT").stdout.splitlines()[1] == "-A INPUT -j GD-INPUT"
