"""Score an S5 run. Reuses the generic S1 scoring with S5's own runs dir, expected file, and substitutions."""
from pathlib import Path

from gd.config import ROOT
from gd.scenarios import s1

RUNS_DIR = ROOT / "runs" / "S5"
EXPECTED = ROOT / "scenarios" / "S5" / "expected.yaml"


def load_expected() -> dict:
    return s1.load_expected(EXPECTED)


def load_node_ip(run: Path) -> str | None:
    f = run / "node_ip"
    return (f.read_text().strip() or None) if f.exists() else None


def score(steps, expected, search, node_ip: str = "") -> list[s1.StepScore]:
    return s1.score(steps, expected, search, subs={"node_ip": node_ip})
