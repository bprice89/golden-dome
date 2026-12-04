"""Connector against the real indexer as gd_reader (needs VM + Wazuh)."""
import time
from datetime import datetime, timedelta, timezone

import pytest

from gd.config import load_settings
from gd.connectors.wazuh import WazuhConnector
from test_sensors import _suricata_trigger

pytestmark = pytest.mark.lab


def test_selftest_alert_arrives():
    s = load_settings()
    c = WazuhConnector(s.indexer_url, s.indexer_user, s.indexer_password)
    since = datetime.now(timezone.utc) - timedelta(seconds=30)
    marker, _ = _suricata_trigger()
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        if any(marker in raw.get("data", {}).get("payload_printable", "") for _, raw in c.poll_alerts(since)):
            return
        time.sleep(10)
    pytest.fail(f"no alert with marker {marker} via the connector after 300s")
