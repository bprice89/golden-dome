"""gd-laptop-hop re-applies on every container start: an unchanged key must not shell into gd-ssh or write a file."""
import re
from pathlib import Path

HOP = (Path(__file__).resolve().parents[2] / "lab/laptop/gd-laptop-hop.sh").read_text()


def _apply_body() -> str:
    return re.search(r"^apply\(\) \{\n(.*?)^\}", HOP, flags=re.S | re.M).group(1)


def test_key_write_only_when_missing():
    body = _apply_body()
    check = body.find("docker exec gd-ssh grep -qxF")
    write = body.find("docker exec -i gd-ssh sh -c")
    # Read-only check first (grep: no shell, no write), and the write sits behind it.
    assert 0 <= check < write
    assert re.search(r"docker exec gd-ssh grep -qxF [^\n]*\|\|", body[check:write + 30])


def test_key_read_before_guard():
    # Read outside the `||`: a missing .pub must stop apply, not become an empty grep pattern.
    body = _apply_body()
    assert re.search(r'key=\$\(cat "\$PUB"\)', body)
    assert body.find('key=$(cat "$PUB")') < body.find("docker exec gd-ssh grep -qxF \"$key\"")
