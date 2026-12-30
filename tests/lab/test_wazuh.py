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
LAB = ["gd-kali", "gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-waf", "gd-cve",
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
    for port in (1514, 1515, 8443, 9200, 55000):
        bound = [n for n in names if n.endswith(f":{port}")]
        assert bound, f"nothing listening on {port}"
        assert all(n == f"127.0.0.1:{port}" for n in bound), bound


def test_no_lab_container_on_wazuh_network():
    # gd-wazuh is a normal bridge (has egress); lab containers must never join it.
    for c in LAB:
        assert "gd-wazuh" not in _nets(c), c


def test_manager_does_not_route():
    # Manager is on gd-wazuh only: no lab box reaches it (none has an agent), and it must not forward.
    assert set(_nets(MANAGER)) == {"gd-wazuh"}
    mns = f"sudo nsenter -t {_pid(MANAGER)} -n"
    assert vm(f"{mns} cat /proc/sys/net/ipv4/ip_forward").stdout.strip() == "0"
    assert vm(f"{mns} cat /proc/sys/net/ipv6/conf/all/forwarding").stdout.strip() == "0"
    mgr_ip = _nets(MANAGER)["gd-wazuh"]
    for c in ("gd-kali", "gd-juice", "gd-waf", "gd-cve", "gd-dvwa-db", "gd-ssh"):
        for port in (1514, 1515, 55000):
            r = _probe(c, mgr_ip, port)
            # nc -z exit 1 = connect failed; 126/127 would mean the probe did not run.
            assert r.returncode == 1, f"{c} reached manager:{port} rc={r.returncode} {r.stderr}"
    # Control: the VM agent's path (published loopback port) works, so rc 1 above is isolation.
    assert vm("nc -z -w 3 127.0.0.1 1514", check=False).returncode == 0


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


def _as_reader(method: str, path: str, **kw):
    from wazuh_client import INDEXER, _client, _env
    e = _env()
    with _client(auth=("gd_reader", e["GD_READER_PASSWORD"])) as c:
        return c.request(method, f"{INDEXER}{path}", **kw)


def test_gd_reader_can_search_alerts():
    r = _as_reader("POST", "/wazuh-alerts-*/_search", json={"size": 1, "query": {"match_all": {}}})
    assert r.status_code == 200, r.text[:300]


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/wazuh-alerts-gdtest/_doc", {"x": 1}),
    ("GET", "/_plugins/_security/api/internalusers", None),
    ("POST", "/.opendistro_security/_search", {"size": 1}),
    ("DELETE", "/wazuh-archives-gdtest-nonexistent", None),
])
def test_gd_reader_cannot_write_or_admin(method, path, body):
    r = _as_reader(method, path, **({"json": body} if body else {}))
    assert r.status_code == 403, (r.status_code, r.text[:300])
