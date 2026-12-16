"""Score an S6 run. Reuses the generic S1 scoring with S6's own runs dir, expected file, and the laptop's IP."""
from pathlib import Path

from gd.config import ROOT
from gd.scenarios import s1

RUNS_DIR = ROOT / "runs" / "S6"
EXPECTED = ROOT / "scenarios" / "S6" / "expected.yaml"


def load_expected() -> dict:
    return s1.load_expected(EXPECTED)


def load_laptop_ip(run: Path) -> str | None:
    f = run / "laptop_ip"
    return (f.read_text().strip() or None) if f.exists() else None


def score(steps, expected, search, laptop_ip: str = "") -> list[s1.StepScore]:
    return s1.score(steps, expected, search, subs={"laptop_ip": laptop_ip})
