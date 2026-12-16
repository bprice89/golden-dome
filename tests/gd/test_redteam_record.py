"""capture: poll alerts for a marker, then record the archive searches investigate makes."""

from datetime import datetime, timedelta, timezone

import pytest

from gd.redteam import record

pytestmark = pytest.mark.core
T = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
MARK = "MARK-7f3a"


def doc(i, marker=""):
    return {
        "_id": f"d{i}",
        "@timestamp": "2026-12-04T10:00:00.000Z",
        "agent": {"name": "gd-lab-vm"},
        "location": "/var/log/falco/events.json",
        "rule": {"level": 8, "id": "100", "description": "Run shell untrusted"},
        "data": {
            "output": f"shell in gd-dvwa {marker}",
            "output_fields": {"container": {"name": "gd-dvwa"}},
        },
    }


class Live:
    def __init__(self, alerts, n_alerts=None):
        self.alerts, self.calls = alerts, []

    def search(self, index, query, size):
        self.calls.append((index, query, size))
        if index == "wazuh-alerts-*" and "range" in str(query) and size == 100:
            return list(self.alerts)
        return [{"_id": "arch1", "@timestamp": "2026-12-04T10:00:00.000Z"}]


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(record.time, "sleep", lambda s: None)


def test_capture_records_alerts_and_searches(conn, settings):
    live = Live([doc(1), doc(2, MARK)])
    rec = record.capture(
        conn, settings, "t", [MARK], T, T + timedelta(seconds=5), live, timeout_s=10
    )
    assert [a["_id"] for a in rec.alerts] == ["d1", "d2"]
    assert rec.searches
    assert all(s["docs"] == [live.search("x", {}, 1)[0]] for s in rec.searches)
    assert live.calls[0][0] == "wazuh-alerts-*"


def test_capture_times_out_without_marker(conn, settings):
    with pytest.raises(RuntimeError, match="marker"):
        record.capture(conn, settings, "t", [MARK], T, T, Live([doc(1)]), timeout_s=0)


def test_capture_refuses_truncated_window(conn, settings):
    alerts = [doc(i, MARK) for i in range(100)]
    with pytest.raises(RuntimeError, match="100"):
        record.capture(conn, settings, "t", [MARK], T, T, Live(alerts), timeout_s=0)
