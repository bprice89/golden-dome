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


def _build_query(item: dict, marker: str) -> dict:
    must = []
    must.append({"match_phrase": {"agent.name": item.get("agent_name", "gd-lab-vm")}})
    if item.get("location_contains"):
        # `location` is a keyword field (no analyzer), so "contains" needs a wildcard,
        # not match_phrase (which would require an exact full-path match).
        must.append({"wildcard": {"location": f"*{item['location_contains']}*"}})
    if item.get("text_contains"):
        text = item["text_contains"].replace("{marker}", marker)
        must.append({"match_phrase": {"full_log": text}})
    for field, value in item.get("field_equals", {}).items():
        must.append({"term": {field: value}})
    return {"bool": {"filter": must}}


def _latest_run() -> Path:
    runs = sorted(RUNS_DIR.glob("*/steps.jsonl"))
    assert runs, f"no runs found under {RUNS_DIR}; did run.sh run?"
    return runs[-1]


@pytest.mark.slow
def test_s1_all_steps_detected():
    r = subprocess.run(["bash", str(RUN_SCRIPT)], cwd=ROOT)
    assert r.returncode == 0, "run.sh failed (see output above)"

    steps_file = _latest_run()
    steps = [json.loads(line) for line in steps_file.read_text().splitlines() if line.strip()]
    spec = {s["name"]: s for s in _load_expected()["steps"]}

    missed = []
    for step in steps:
        name, start, end, marker = step["name"], step["start"], step["end"], step["marker"]
        expect = spec[name]["expect_any"]
        end_dt = datetime.strptime(end, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        deadline = end_dt + timedelta(seconds=120)
        remaining = max(10, (deadline - datetime.now(timezone.utc)).total_seconds())

        queries = []
        for item in expect:
            query = _build_query(item, marker)
            query["bool"]["filter"].append({"range": {"@timestamp": {"gte": start}}})
            queries.append((INDEX[item["index"]], query))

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
