import glob
import hashlib
import json
import re
import subprocess

import httpx
import pytest

from conftest import docker, vm
from test_isolation import _nets, _pid, _probe
from wazuh_client import indexer_get, wait_for_doc, wazuh_api

MANAGER = "gd-wazuh-manager"
LAB = ["gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-cve",
       "gd-ssh", "gd-redis", "gd-postgres"]


def test_indexer_healthy():
    r = indexer_get("/_cluster/health")
    assert r.status_code == 200, r.text
    assert r.json()["status"] in ("green", "yellow")


def test_api_reachable():
    assert wazuh_api("/")["data"]["api_version"].startswith("4.14")


def test_archives_enabled():
    conf = docker(f"exec {MANAGER} cat /var/ossec/etc/ossec.conf").stdout
    assert "<logall_json>yes</logall_json>" in conf
    # An archives doc proves the whole path: manager -> filebeat -> indexer.
    wait_for_doc("wazuh-archives-*", {"match_all": {}}, timeout_s=300)
    r = indexer_get("/_cat/indices/wazuh-archives-*?format=json")
    assert r.status_code == 200 and r.json(), r.text


def test_archives_retention_policy_present():
    r = indexer_get("/_plugins/_ism/policies/gd-archives-7d")
    assert r.status_code == 200, r.text
    pol = r.json()["policy"]
    assert "wazuh-archives-*" in pol["ism_template"][0]["index_patterns"]
    states = {s["name"]: s for s in pol["states"]}
    cond = states["hot"]["transitions"][0]
    assert cond["state_name"] == "delete" and cond["conditions"]["min_index_age"] == "7d"


def test_no_wildcard_listeners_vm():
    out = vm("sudo ss -ltnHp").stdout
    bad = []
    for line in out.splitlines():
        cols = line.split()
        local = cols[3]
        if re.match(r"^(0\.0\.0\.0|\[::\]|\*):", local):
            # Lima's own sshd is the only allowed wildcard listener.
            if 'users:(("sshd"' not in line:
                bad.append(line)
    assert not bad, bad


def test_no_wildcard_listeners_host():
    out = subprocess.run(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"],
                         capture_output=True, text=True).stdout
    names = [ln.split()[-2] for ln in out.splitlines()[1:]]  # NAME col, before "(LISTEN)"
    for port in (8443, 9200, 55000):
        bound = [n for n in names if n.endswith(f":{port}")]
        assert bound, f"nothing listening on {port}"
        assert all(n == f"127.0.0.1:{port}" for n in bound), bound


def test_no_lab_container_on_wazuh_network():
    # gd-wazuh is a normal bridge (has egress); lab containers must never join it.
    for c in LAB:
        assert "gd-wazuh" not in _nets(c), c


def test_manager_does_not_route():
    kali = _pid("gd-kali")
    mgr_ip = _nets(MANAGER)["gd-attacker"]
    subnet = json.loads(docker("network inspect gd-internal").stdout)[0]["IPAM"]["Config"][0]["Subnet"]
    redis_ip = _nets("gd-redis")["gd-internal"]
    ns = f"sudo nsenter -t {kali} -n"
    # The manager itself must not forward, independent of Docker's iptables.
    mns = f"sudo nsenter -t {_pid(MANAGER)} -n"
    assert vm(f"{mns} cat /proc/sys/net/ipv4/ip_forward").stdout.strip() == "0"
    assert vm(f"{mns} cat /proc/sys/net/ipv6/conf/all/forwarding").stdout.strip() == "0"
    vm(f"{ns} ip route add {subnet} via {mgr_ip}")
    try:
        route = vm(f"{ns} ip route get {redis_ip}").stdout
        assert f"via {mgr_ip}" in route, route  # positive control: route installed
        r = _probe("gd-kali", redis_ip, 6379)
        # nc -z exit 1 = connect failed; 126/127 would mean the probe did not run.
        assert r.returncode == 1, f"rc={r.returncode} {r.stderr}"
        # Control: kali does reach the manager itself, so rc 1 above is the forward being blocked.
        assert _probe("gd-kali", mgr_ip, 55000).returncode == 0
        # Control: dvwa (legitimately on gd-internal) does reach redis.
        assert _probe("gd-dvwa", redis_ip, 6379).returncode == 0
    finally:
        vm(f"{ns} ip route del {subnet} via {mgr_ip}", check=False)


@pytest.mark.parametrize("user,pw", [
    ("kibanaro", "kibanaro"), ("logstash", "logstash"), ("readall", "readall"),
    ("snapshotrestore", "snapshotrestore"), ("kibanaserver", "kibanaserver"),
    ("admin", "admin"), ("admin", "SecretPassword"),
])
def test_upstream_default_credentials_rejected(user, pw):
    r = httpx.get("https://127.0.0.1:9200/_cluster/health", auth=(user, pw), verify=False)
    assert r.status_code == 401, (user, r.status_code)


def test_manager_config_stamp_current():
    # up.sh recreates the manager when these inputs change; a stale stamp means it did not.
    c = "lab/wazuh/config/"
    files = [c + "enable-archives.sh", *sorted(glob.glob(c + "gd_*.xml")), c + "wazuh_manager.conf"]
    h = hashlib.sha256(b"".join(open(f, "rb").read() for f in files)).hexdigest()
    stamp = vm("sudo cat /opt/gd/wazuh/config/.managerstamp", check=False).stdout.strip()
    assert stamp == h, f"stamp {stamp!r} != {h}: run make wazuh-up"
