"""gd-inspect: the only way mission control sees the lab. It must not be able to do anything else."""
import subprocess
from pathlib import Path

import pytest

from conftest import vm
from gd.mission.lab import LabInspector

pytestmark = pytest.mark.lab


def inspect_ssh(cmd: str) -> subprocess.CompletedProcess:
    return subprocess.run(LabInspector().ssh_args(cmd), capture_output=True, text=True, timeout=30)


@pytest.mark.parametrize("cmd", ["bash", "id", "ps --format x", "ps; id", "net gd-dmz;id", "net gd-dmz id",
                                 "net gd-wazuh", "net", "", "net $(id)", "sh -c id", "ps\nid",
                                 "internal-sftp", "scp -f /etc/passwd"])
def test_inspect_refuses_other_commands(cmd):
    r = inspect_ssh(cmd)
    assert r.returncode != 0 and "uid=" not in r.stdout + r.stderr, (cmd, r.stdout, r.stderr)


def test_inspect_user_has_no_other_sudo():
    r = vm("sudo -l -U gd-inspect")
    assert "/usr/local/bin/gd-lab-inspect" in r.stdout and "(ALL) ALL" not in r.stdout and "ALL : ALL" not in r.stdout
    assert "docker" not in vm("id gd-inspect").stdout


def test_inspect_cannot_forward_ports():
    # `restrict` disables forwarding: the tunnel opens locally, but the VM refuses every channel through it.
    import socket
    import time
    args = LabInspector().ssh_args("ps")
    host = args.index("gd-inspect@127.0.0.1")
    p = subprocess.Popen(args[:host] + ["-N", "-L", "39999:127.0.0.1:22"] + args[host:host + 1],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(3)
        with socket.create_connection(("127.0.0.1", 39999), timeout=5) as c:
            c.settimeout(5)
            try:
                banner = c.recv(64)
            except (ConnectionResetError, TimeoutError):
                banner = b""
        assert not banner.startswith(b"SSH-"), banner
    finally:
        p.terminate()
        p.wait(5)


def test_inspect_lists_corp_network():
    # The S6 laptop's LAN; empty (not an error) when the laptop is down, so the map still loads.
    r = inspect_ssh("net gd-corp")
    assert r.returncode == 0, r.stderr
    up = "gd-laptop" in vm("sudo docker ps --format '{{.Names}}'").stdout.split()
    if up:
        assert "gd-laptop|172.21.250.10/16" in r.stdout, r.stdout


def test_inspector_lists_lab_nodes():
    lab = LabInspector()
    assert {"gd-kali", "gd-dvwa", "gd-ssh"} <= set(lab.ps())
    assert "gd-dvwa" in lab.ips().values()


def test_restrictions_cannot_be_edited():
    r = vm("sudo stat -c '%U:%a' /home/gd-inspect/.ssh /home/gd-inspect/.ssh/authorized_keys; "
           "sudo cat /home/gd-inspect/.ssh/authorized_keys; sudo ls /home/gd-inspect/.ssh")
    lines = r.stdout.splitlines()
    assert lines[:2] == ["root:755", "root:644"], lines
    keys = [ln for ln in lines[2:] if ln.startswith(("restrict", "ssh-", "command", "from"))]
    assert keys and all(k.startswith('restrict,command="sudo -n /usr/local/bin/gd-lab-inspect ') for k in keys), keys
    assert "authorized_keys2" not in r.stdout


def test_provision_rejects_multiline_key():
    # A second line would become a key with no restrictions.
    try:
        r = vm("printf 'ssh-ed25519 AAAAC3Nza c1\nssh-ed25519 AAAAC3Nzb c2\n' | sudo bash /mnt/lab/provision/inspect.sh",
               check=False)
        assert r.returncode != 0
        assert "AAAAC3Nzb" not in vm("sudo cat /home/gd-inspect/.ssh/authorized_keys").stdout
    finally:
        subprocess.run(["make", "-s", "lab-inspect"], cwd=Path(__file__).resolve().parents[2], capture_output=True)
