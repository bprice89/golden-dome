"""Connector interface: every alert source yields OCSF findings plus the raw source doc."""
from datetime import datetime
from typing import Iterator, Protocol

from gd.ocsf import Finding


class AlertConnector(Protocol):
    name: str

    def poll_alerts(self, since: datetime) -> Iterator[tuple[Finding, dict]]: ...
    # query_events(filter) arrives in M3 with the investigate agent.
