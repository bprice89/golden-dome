"""Score an S7 (Juice Shop) run. Reuses the generic S1 scoring with S7's runs dir, expected file and the IPs run.sh saw."""
from pathlib import Path

from gd.config import ROOT
from gd.scenarios import s1

RUNS_DIR = ROOT / "runs" / "S7"
EXPECTED = ROOT / "scenarios" / "S7" / "expected.yaml"


def load_expected() -> dict:
    return s1.load_expected(EXPECTED)


def load_ips(run: Path) -> dict:
    """gd-kali and gd-waf (Juice Shop's public face) attacker-net IPs as run.sh recorded them ("" if missing)."""
    def read(name):
        f = run / name
        return f.read_text().strip() if f.exists() else ""
    return {"kali_ip": read("kali_ip"), "juice_ip": read("juice_ip")}
