import subprocess

import pytest

pytestmark = pytest.mark.core


def _listeners(port: int) -> list[str]:
    out = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN"], capture_output=True, text=True).stdout
    return [line.split()[8] for line in out.splitlines()[1:]]


@pytest.mark.parametrize("port", [5433, 11434])
def test_core_ports_loopback_only(port):
    addrs = _listeners(port)
    assert addrs, f"nothing listening on {port}"
    assert all(a.startswith("127.0.0.1:") for a in addrs), addrs
