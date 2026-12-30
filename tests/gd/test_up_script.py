"""scripts/up.sh: an optional box failing must not stop the rest of the stack."""
from pathlib import Path

UP = (Path(__file__).resolve().parents[2] / "scripts/up.sh").read_text()


def test_s5_box_failure_is_not_fatal():
    # Under set -e a bare `make -s box-up` aborts everything after it; the demo doesn't need S5.
    line = next(l for l in UP.splitlines() if "make -s box-up" in l)
    assert "||" in line


def test_core_steps_stay_fatal():
    for target in ("vm-up", "lab-up", "wazuh-up", "executor-up"):
        line = next(l for l in UP.splitlines() if f"make -s {target}" in l)
        assert "||" not in line, target
