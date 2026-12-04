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


def _pid(c: str) -> str:
    return docker(f"inspect -f '{{{{.State.Pid}}}}' {c}").stdout.strip()


def test_no_egress_from_any_lab_container():
    # Probe from each container's netns with the VM's tools, so the result
    # does not depend on what is installed in the image.
    names = _running_lab_containers()
    assert "gd-kali" in names and "gd-dvwa" in names and "gd-juice" in names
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
    for url in ("http://gd-dvwa/login.php", "http://gd-juice:3000/"):
        r = docker(f"exec gd-kali curl -s -m 10 -o /dev/null -w '%{{http_code}}' {url}")
        assert r.stdout.strip() == "200", (url, r.stdout, r.stderr)


def test_attacker_cannot_reach_internal():
    for host, port in (("gd-redis", 6379), ("gd-ssh", 22), ("gd-postgres", 5432)):
        r = dexec_fail_ok(f"exec gd-kali timeout 6 nc -z -w 3 {host} {port}")
        # nc -z exits 1 on refused/timeout; 126/127 would mean the tool is missing.
        assert r.returncode in (1, 124), f"kali vs {host}:{port}: rc={r.returncode} {r.stderr}"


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


def test_dockerfile_digests_match_versions_env():
    v = _versions()
    pinned = {x.split("@")[0]: x for k, x in v.items() if k.endswith("_BASE_IMAGE")}
    for f in glob.glob("lab/compose/**/Dockerfile", recursive=True):
        for ref in FROM_RE.findall(open(f).read()):
            repo = ref.split("@")[0]
            known = {**pinned, v["DVWA_IMAGE"].split("@")[0]: v["DVWA_IMAGE"]}
            assert repo in known, f"{f}: {repo} not recorded in versions.env"
            assert ref == known[repo], f"{f}: digest drift for {repo}"
