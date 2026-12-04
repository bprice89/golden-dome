import json
import subprocess

from conftest import VM_NAME, docker, vm

# Digest from versions.env (ALPINE_SHA256).
ALPINE_SHA = next(
    l.split("=", 1)[1].strip()
    for l in open("lab/versions.env")
    if l.startswith("ALPINE_SHA256=")
)


def test_vm_running():
    out = subprocess.run(
        ["limactl", "list", "--json"], capture_output=True, text=True, check=True
    ).stdout
    rows = [json.loads(line) for line in out.splitlines() if line.strip()]
    assert any(r["name"] == VM_NAME and r["status"] == "Running" for r in rows)


def test_vm_resources():
    assert vm("nproc").stdout.strip() == "8"
    mem_kb = int(vm("awk '/MemTotal/ {print $2}' /proc/meminfo").stdout)
    assert mem_kb >= 23 * 1024 * 1024


def test_docker_works():
    assert docker(f"run --rm alpine@sha256:{ALPINE_SHA} true").returncode == 0


def test_rosetta_amd64():
    out = docker(f"run --rm --platform linux/amd64 alpine@sha256:{ALPINE_SHA} uname -m")
    assert out.stdout.strip() == "x86_64"


def test_auditd_active():
    assert vm("systemctl is-active auditd").stdout.strip() == "active"


def test_only_lab_dir_mounted():
    # Host shares show up as virtiofs; only the repo's lab/ dir, read-only.
    # /mnt/lima-rosetta is Lima's Rosetta runtime share, not a host directory.
    rows = [
        r
        for r in vm("findmnt -rn -t virtiofs -o TARGET,OPTIONS").stdout.splitlines()
        if not r.startswith("/mnt/lima-rosetta ")
    ]
    assert len(rows) == 1, rows
    target, opts = rows[0].split(maxsplit=1)
    assert target == "/mnt/lab"
    assert "ro" in opts.split(",")
    assert vm("test -e /Users", check=False).returncode != 0
    for d in (".aws", ".kube", ".ssh"):
        assert vm(f"find /Users /mnt -maxdepth 3 -name {d} 2>/dev/null | grep .", check=False).returncode != 0
