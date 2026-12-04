import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_isolation import _nets
from wazuh_client import indexer_search

ROOT = Path(__file__).resolve().parents[2]
SCENARIO = ROOT / "scenarios" / "S1"
RUN_SCRIPT = SCENARIO / "run.sh"
EXPECTED = SCENARIO / "expected.yaml"
RUNS_DIR = ROOT / "runs" / "S1"
INDEX = {"alerts": "wazuh-alerts-*", "archives": "wazuh-archives-*"}


def _load_expected() -> dict:
    return yaml.safe_load(EXPECTED.read_text())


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


def _sub(value, marker: str, dvwa_ip: str):
    """Replace {marker} / {dvwa_ip} placeholders in a string value."""
    if isinstance(value, str):
        return value.replace("{marker}", marker).replace("{dvwa_ip}", dvwa_ip)
    return value


def _build_query(item: dict, marker: str, dvwa_ip: str) -> dict:
    must = []
    must.append({"match_phrase": {"agent.name": item.get("agent_name", "gd-lab-vm")}})
    if item.get("location_contains"):
        # `location` is a keyword field (no analyzer), so "contains" needs a wildcard,
        # not match_phrase (which would require an exact full-path match).
        must.append({"wildcard": {"location": f"*{item['location_contains']}*"}})
    text_contains = item.get("text_contains")
    if text_contains:
        # A list means ALL must match (AND) -- e.g. initial_access needs both the
        # rule name AND the marker, not the marker alone against any Falco doc.
        texts = text_contains if isinstance(text_contains, list) else [text_contains]
        for text in texts:
            must.append({"match_phrase": {"full_log": _sub(text, marker, dvwa_ip)}})
    for field, value in item.get("field_equals", {}).items():
        must.append({"term": {field: _sub(value, marker, dvwa_ip)}})
    return {"bool": {"filter": must}}


def _latest_run() -> Path:
    runs = sorted(RUNS_DIR.glob("*/steps.jsonl"))
    assert runs, f"no runs found under {RUNS_DIR}; did run.sh run?"
    return runs[-1]


def _parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)


def _fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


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
        name, start, end, marker = step["name"], step["start"], step["end"], step["marker"]
        expect = spec[name]["expect_any"]

        # Window is [start, end+120s], capped at the next step's start so a later
        # step's own traffic/exec can never satisfy an earlier step's detection.
        # Both bounds are query-level @timestamp filters, not just a poll timeout.
        upper = _parse_ts(end) + timedelta(seconds=120)
        if i + 1 < len(steps):
            upper = min(upper, _parse_ts(steps[i + 1]["start"]))
        upper_str = _fmt_ts(upper)

        queries = []
        for item in expect:
            query = _build_query(item, marker, dvwa_ip)
            query["bool"]["filter"].append(
                {"range": {"@timestamp": {"gte": start, "lte": upper_str}}}
            )
            queries.append((INDEX[item["index"]], query))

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
