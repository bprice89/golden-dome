"""Asset graph: who connected to / logged into which machine, recorded at ingest."""
from datetime import timedelta

import pytest

from gd.graph import neighbours
from gd.pipeline.ingest import ingest_findings
from helpers import T0, finding

pytestmark = pytest.mark.core


def _edges(conn):
    return {(r["src"], r["kind"], r["dst"]): r for r in conn.execute(
        "SELECT s.type || ':' || s.value AS src, e.kind, d.type || ':' || d.value AS dst, e.count, "
        "e.evidence_alert_id, e.first_seen, e.last_seen FROM entity_edges e "
        "JOIN entities s ON s.id = e.src_entity_id JOIN entities d ON d.id = e.dst_entity_id")}


def _ssh_login(minutes=0):
    return finding(minutes, host="gd-ssh", src_ip="172.18.0.6", user="labuser", title="sshd: authentication success")


def test_ssh_login_from_dvwa_makes_edges(conn, settings):
    ingest_findings(conn, [(_ssh_login(), {})], settings)
    e = _edges(conn)
    assert set(e) == {("ip:172.18.0.6", "connects_to", "asset:gd-ssh"), ("user:labuser", "logs_into", "asset:gd-ssh")}


def test_outbound_connection_edge(conn, settings):
    ingest_findings(conn, [(finding(container="gd-dvwa", dst_ip="172.19.0.4"), {})], settings)
    assert set(_edges(conn)) == {("asset:gd-dvwa", "connects_to", "ip:172.19.0.4")}


def test_repeat_bumps_count_keeps_first_evidence(conn, settings):
    first = ingest_findings(conn, [(_ssh_login(0), {})], settings)[0]
    ingest_findings(conn, [(_ssh_login(5), {})], settings)
    e = _edges(conn)[("user:labuser", "logs_into", "asset:gd-ssh")]
    assert (e["count"], e["evidence_alert_id"]) == (2, first)
    assert (e["first_seen"], e["last_seen"]) == (T0, T0 + timedelta(minutes=5))


def test_finding_without_asset_makes_no_edges(conn, settings):
    ingest_findings(conn, [(finding(src_ip="10.0.0.1", dst_ip="10.0.0.2", user="bob"), {})], settings)
    assert _edges(conn) == {}


def test_infra_container_makes_no_edges(conn, settings):
    ingest_findings(conn, [(finding(container="gd-wazuh-manager", src_ip="10.0.0.1"), {})], settings)
    assert _edges(conn) == {}


def test_neighbours_window_and_limit(conn, settings):
    ingest_findings(conn, [(_ssh_login(0), {}), (finding(120, container="gd-dvwa", dst_ip="1.2.3.4"), {})], settings)
    ssh = conn.execute("SELECT id FROM entities WHERE type='asset' AND value='gd-ssh'").fetchone()["id"]
    got = neighbours(conn, [ssh], T0 - timedelta(minutes=1), T0 + timedelta(minutes=1))
    assert sorted((n["entity"], n["kind"], n["direction"]) for n in got) == \
        [("ip:172.18.0.6", "connects_to", "in"), ("user:labuser", "logs_into", "in")]
    assert neighbours(conn, [ssh], T0 + timedelta(minutes=10), T0 + timedelta(minutes=20)) == []
    assert len(neighbours(conn, [ssh], T0 - timedelta(minutes=1), T0 + timedelta(minutes=1), limit=1)) == 1
