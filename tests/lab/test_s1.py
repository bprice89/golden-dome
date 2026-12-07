import json
import os
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import httpx
import pytest

from gd.config import load_settings
from gd.connectors.wazuh import WazuhConnector
from gd.scenarios import s1

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_isolation import _nets
from wazuh_client import indexer_search

ROOT = Path(__file__).resolve().parents[2]
RUN_SCRIPT = ROOT / "scenarios" / "S1" / "run.sh"
EXPECTED, RUNS_DIR, INDEX = s1.EXPECTED, s1.RUNS_DIR, s1.INDEX  # one source of truth with mission control
_load_expected = s1.load_expected


def test_expected_yaml_structure():
    """Fast structural check: schema parses and run.sh exists/executable."""
    spec = _load_expected()
    assert spec["id"] == "S1"
    assert spec["steps"], "no steps defined"
    for step in spec["steps"]:
        assert step["name"]
        assert step["technique"]
        assert step["host"]
        assert step["expect_any"], f"{step['name']}: expect_any must be non-empty"
        for item in step["expect_any"]:
            assert item["index"] in INDEX, f"{step['name']}: bad index {item['index']!r}"
    assert RUN_SCRIPT.exists(), "scenarios/S1/run.sh missing"
    assert os.access(RUN_SCRIPT, os.X_OK), "scenarios/S1/run.sh not executable"


def _latest_run() -> Path:
    run = s1.latest_run(RUNS_DIR)
    assert run, f"no runs found under {RUNS_DIR}; did run.sh run?"
    return run / "steps.jsonl"


@pytest.mark.slow
def test_s1_all_steps_detected():
    # S1_STEPS_FILE: point the detection check at an already-recorded steps.jsonl
    # instead of running the attack again. Used only to prove non-vacuity (run
    # `S1_SKIP_ATTACK=1 bash scenarios/S1/run.sh` to record step windows with no
    # real attack behind them, then point this test at that file and confirm it
    # FAILS) -- not used by a normal `make s1` / test run.
    override = os.environ.get("S1_STEPS_FILE")
    if override:
        steps_file = Path(override)
    else:
        r = subprocess.run(["bash", str(RUN_SCRIPT)], cwd=ROOT)
        assert r.returncode == 0, "run.sh failed (see output above)"
        steps_file = _latest_run()
    steps = [json.loads(line) for line in steps_file.read_text().splitlines() if line.strip()]
    spec = {s["name"]: s for s in _load_expected()["steps"]}

    # A truncated/empty steps.jsonl (or one missing a step) must fail loudly, not
    # silently pass with an empty "missed" list because the loop had nothing to check.
    expected_names = set(spec.keys())
    recorded_names = set(s["name"] for s in steps)
    assert recorded_names == expected_names, (
        f"recorded steps {recorded_names} != expected steps {expected_names}"
    )

    dvwa_ip = _nets("gd-dvwa")["gd-internal"]

    missed = []
    for i, step in enumerate(steps):
        name = step["name"]
        # Window [start, min(end+120s, next start)] as query-level @timestamp filters; {marker} items run to
        # end+120s uncapped (see gd.scenarios.s1).
        upper = s1.step_window(steps, i)[1]
        queries = s1.step_queries(steps, i, spec[name]["expect_any"], dvwa_ip)

        remaining = max(15, min(90, (upper - datetime.now(timezone.utc)).total_seconds() + 60))
        found = False
        deadline = time.monotonic() + remaining
        while time.monotonic() < deadline and not found:
            for index, query in queries:
                try:
                    if indexer_search(index, query, size=1):
                        found = True
                        break
                except httpx.HTTPError:
                    pass  # index not created yet or indexer still starting
            if not found:
                time.sleep(10)
        if not found:
            missed.append(name)

    assert not missed, f"steps not detected: {missed}"

    # Same scoring mission control uses, on real docs, through the read-only gd_reader account.
    st = load_settings()
    reader = WazuhConnector(st.indexer_url, st.indexer_user, st.indexer_password)
    scores = s1.score(steps, _load_expected(), reader.search, dvwa_ip)
    assert all(r.detected and r.doc_id and r.ttd_s is not None and r.ttd_s >= 0 for r in scores), scores
