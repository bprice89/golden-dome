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


FUTURE = T + timedelta(hours=1)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(record.time, "sleep", lambda s: None)


def test_capture_records_alerts_and_searches(conn, settings):
    live = Live([doc(1), doc(2, MARK)])
    rec = record.capture(
        conn,
        settings,
        "t",
        [MARK],
        T,
        T + timedelta(seconds=5),
        live,
        timeout_s=10,
        now=lambda: FUTURE,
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


def test_capture_waits_for_late_alerts(conn, settings):
    class Growing(Live):
        def search(self, index, query, size):
            if index == "wazuh-alerts-*" and size == 100:
                self.n = getattr(self, "n", 0) + 1
                return self.alerts[: 2 if self.n == 1 else 3]
            return super().search(index, query, size)

    live = Growing([doc(1, MARK), doc(2), doc(3)])
    rec = record.capture(
        conn, settings, "t", [MARK], T, T, live, timeout_s=50, now=lambda: FUTURE
    )
    assert [a["_id"] for a in rec.alerts] == ["d1", "d2", "d3"]


def test_capture_waits_for_window_to_close(conn, settings):
    with pytest.raises(RuntimeError, match="settled"):
        record.capture(
            conn,
            settings,
            "t",
            [MARK],
            T,
            T,
            Live([doc(1, MARK)]),
            timeout_s=20,
            now=lambda: T,
        )


def test_capture_errors_when_no_case_opens(conn, settings, monkeypatch):
    monkeypatch.setattr(record.replay, "target_cases", lambda c, m: [])
    with pytest.raises(RuntimeError, match="no case"):
        record.capture(
            conn,
            settings,
            "t",
            [MARK],
            T,
            T,
            Live([doc(1, MARK)]),
            timeout_s=10,
            now=lambda: FUTURE,
        )


def test_capture_waits_for_every_marker(conn, settings):
    live = Live([doc(1, f"{MARK}-0")])
    with pytest.raises(RuntimeError, match="marker"):
        record.capture(
            conn,
            settings,
            "t",
            [f"{MARK}-0", f"{MARK}-1"],
            T,
            T,
            live,
            timeout_s=0,
            now=lambda: FUTURE,
            require_all=True,
        )
    live = Live([doc(1, f"{MARK}-0"), doc(2, f"{MARK}-1")])
    rec = record.capture(
        conn,
        settings,
        "t",
        [f"{MARK}-0", f"{MARK}-1"],
        T,
        T,
        live,
        timeout_s=10,
        now=lambda: FUTURE,
        require_all=True,
    )
    assert len(rec.alerts) == 2
