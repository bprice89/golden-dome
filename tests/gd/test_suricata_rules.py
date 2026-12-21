"""ET Open web rules: pinned, wired into suricata.yaml, and disabled only by exact SID."""
import re
import subprocess
import sys

import yaml

from gd.config import ROOT

SUR = ROOT / "lab" / "sensors" / "suricata"
ET_FILES = ["emerging-web_server", "emerging-web_specific_apps", "emerging-sql", "emerging-exploit",
            "emerging-attack_response", "emerging-scan", "emerging-user_agents"]
URL = "https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz"


def test_yaml_loads_each_et_file():
    files = yaml.safe_load((SUR / "suricata.yaml").read_text())["rule-files"]
    assert "local.rules" in files
    for name in ET_FILES:
        assert f"et/{name}.rules" in files
        assert (SUR / "et" / f"{name}.rules").is_file()


def test_source_pins_sha256():
    src = (SUR / "et" / "SOURCE").read_text()
    assert URL in src
    assert re.search(r"^sha256 [0-9a-f]{64}$", src, re.M)


def _disable(tmp_path, rules: str, disable: str):
    (tmp_path / "in").mkdir()
    (tmp_path / "in" / "a.rules").write_text(rules)
    (tmp_path / "d.txt").write_text(disable)
    return subprocess.run([sys.executable, str(SUR / "apply-disable.py"), str(tmp_path / "in"),
                           str(tmp_path / "d.txt"), str(tmp_path / "out")], capture_output=True, text=True)


def test_disable_comments_exact_sid(tmp_path):
    r = _disable(tmp_path, 'alert http any any -> any any (msg:"a"; sid:2001; rev:1;)\n'
                           'alert http any any -> any any (msg:"b"; sid:20011; rev:1;)\n',
                 "# header\n\n2001  # noisy on idle\n")
    assert r.returncode == 0, r.stderr
    lines = (tmp_path / "out" / "a.rules").read_text().splitlines()
    assert lines[0].startswith("# alert") and lines[1].startswith("alert")


def test_disable_unknown_sid_fails(tmp_path):
    r = _disable(tmp_path, 'alert http any any -> any any (msg:"a"; sid:2001; rev:1;)\n', "999\n")
    assert r.returncode == 1
    assert "999" in r.stderr


def test_yaml_defines_every_var_the_et_rules_use():
    v = yaml.safe_load((SUR / "suricata.yaml").read_text())["vars"]
    have = set(v.get("address-groups", {})) | set(v.get("port-groups", {}))
    used = set()
    for f in (SUR / "et").glob("*.rules"):
        for ln in f.read_text().splitlines():
            if not ln.startswith("#"):
                used |= set(re.findall(r"\$([A-Z_]+)", ln.split("(", 1)[0]))
    assert used <= have, sorted(used - have)


def test_disable_sid_already_off_upstream_is_ok(tmp_path):
    r = _disable(tmp_path, '# alert http any any -> any any (msg:"a"; sid:2001; rev:1;)\n', "2001  # also off upstream\n")
    assert r.returncode == 0, r.stderr


def test_committed_disable_list_applies_to_vendored_rules(tmp_path):
    # Provisioning runs exactly this; a typo'd SID would otherwise first fail on the VM.
    r = subprocess.run([sys.executable, str(SUR / "apply-disable.py"), str(SUR / "et"), str(SUR / "disable.txt"),
                        str(tmp_path)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
