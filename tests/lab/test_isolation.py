import fnmatch
import glob
import json
import re

from conftest import docker, vm


def dexec_fail_ok(args: str):
    # Failure is the expected result here, so don't raise on non-zero.
    return vm(f"sudo docker {args}", check=False)

NETS = ["gd-attacker", "gd-dmz", "gd-internal"]
TARGETS = ["gd-dvwa", "gd-dvwa-db", "gd-juice", "gd-ssh", "gd-redis", "gd-postgres"]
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


def test_networks_internal():
    for n in NETS:
        info = json.loads(docker(f"network inspect {n}").stdout)[0]
        assert info["Internal"] is True, n
        assert info["Options"]["com.docker.network.bridge.name"] == n


def test_no_egress_from_any_lab_container():
    names = _running_lab_containers()
    assert "gd-kali" in names and "gd-dvwa" in names
    for c in names:
        # Use whatever tool exists; any success path means egress exists.
        r = dexec_fail_ok(f"exec {c} sh -c 'timeout 5 wget -q -T 4 -O /dev/null http://1.1.1.1 "
                   f"|| timeout 5 curl -sm 4 -o /dev/null http://1.1.1.1'")
        assert r.returncode != 0, f"{c} reached 1.1.1.1"
        r = dexec_fail_ok(f"exec {c} sh -c 'getent hosts example.com'")
        assert r.returncode != 0, f"{c} resolved example.com"


def test_attacker_reaches_dmz():
    for url in ("http://gd-dvwa/login.php", "http://gd-juice:3000/"):
        r = docker(f"exec gd-kali curl -s -m 10 -o /dev/null -w '%{{http_code}}' {url}")
        assert r.stdout.strip() == "200", (url, r.stdout, r.stderr)


def test_attacker_cannot_reach_internal():
    for host, port in (("gd-redis", 6379), ("gd-ssh", 22), ("gd-postgres", 5432)):
        r = dexec_fail_ok(f"exec gd-kali timeout 6 nc -z -w 3 {host} {port}")
        assert r.returncode != 0, f"kali reached {host}:{port}"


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
               "-o ConnectTimeout=5 labuser@gd-ssh whoami")
    assert r.stdout.strip() == "labuser", r.stderr
