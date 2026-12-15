"""Read-only evidence tools: bounded queries, fixed field allowlists, stable evidence ids."""
import json
from datetime import timedelta

import pytest

from gd.agents import tools
from gd.connectors.wazuh import WazuhConnector
from gd.pipeline.ingest import ingest_findings
from helpers import T0, falco, finding

SINCE, UNTIL = T0 - timedelta(minutes=10), T0 + timedelta(minutes=10)
FALCO_DOC = {"_id": "f1", "@timestamp": "2026-12-04T10:00:01.000Z", "location": "/var/log/falco/events.json",
             "full_log": "x", "secret_field": "nope",
             "data": {"rule": "Run shell untrusted", "priority": "Notice",
                      "output_fields": {"container.name": None, "container": {"name": "gd-dvwa"},
                                        "proc": {"cmdline": "sh -c id", "name": "sh", "pname": "apache2"},
                                        "user": {"name": "www-data"}}}}
ZEEK_DOC = {"_id": "z1", "@timestamp": "2026-12-04T10:00:02.000Z", "location": "/opt/zeek/logs/current/conn.log",
            "full_log": "x", "data": {"id_orig_h": "172.18.0.6", "id_resp_h": "172.18.0.5", "id_resp_p": 6379,
                                      "proto": "tcp", "service": None, "conn_state": "SF", "evil": "drop me"}}


class FakeSearch:
    def __init__(self, docs):
        self.docs, self.calls = docs, []

    def __call__(self, index, query, size):
        self.calls.append((index, query, size))
        return self.docs[:size]


def _range_ok(q):
    s = json.dumps(q)
    return '"gte": "2026-12-04T09:50:00.000Z"' in s and '"lte": "2026-12-04T10:10:00.000Z"' in s


def test_process_tree_queries_falco_archives_and_maps_fields():
    fs = FakeSearch([FALCO_DOC])
    out = tools.get_process_tree(fs, ["gd-dvwa"], SINCE, UNTIL, limit=5)
    index, q, size = fs.calls[0]
    assert (index, size) == ("wazuh-archives-*", 5) and _range_ok(q) and "falco" in json.dumps(q)
    assert [(e.id, e.source) for e in out] == [("proc:f1", "process")]
    assert out[0].fields["cmdline"] == "sh -c id" and out[0].fields["parent"] == "apache2"
    assert out[0].fields["container"] == "gd-dvwa"


def test_network_flows_query_zeek_by_ip():
    fs = FakeSearch([ZEEK_DOC])
    out = tools.get_network_flows(fs, ["172.18.0.6"], SINCE, UNTIL, limit=3)
    index, q, size = fs.calls[0]
    assert index == "wazuh-archives-*" and size == 3 and _range_ok(q) and "172.18.0.6" in json.dumps(q)
    assert out[0].id == "flow:z1" and out[0].fields == {
        "src": "172.18.0.6", "dst": "172.18.0.5", "dst_port": 6379, "proto": "tcp", "service": None, "state": "SF"}


def test_search_events_by_entity_values():
    fs = FakeSearch([FALCO_DOC])
    out = tools.search_events(fs, ["asset:gd-dvwa", "ip:172.18.0.6"], SINCE, UNTIL, limit=40)
    index, q, size = fs.calls[0]
    assert index == "wazuh-archives-*" and size == 40 and _range_ok(q)
    assert "gd-dvwa" in json.dumps(q) and "172.18.0.6" in json.dumps(q)
    assert out[0].id == "event:f1" and out[0].source == "event"


def test_no_entities_means_no_query():
    fs = FakeSearch([FALCO_DOC])
    assert tools.search_events(fs, [], SINCE, UNTIL) == [] and tools.get_network_flows(fs, [], SINCE, UNTIL) == []
    assert tools.get_process_tree(fs, [], SINCE, UNTIL) == [] and fs.calls == []


@pytest.mark.parametrize("fn, doc", [(tools.get_process_tree, FALCO_DOC), (tools.get_network_flows, ZEEK_DOC),
                                     (tools.search_events, FALCO_DOC)])
def test_tools_never_return_raw_doc(fn, doc):
    arg = ["172.18.0.6"] if fn is tools.get_network_flows else (["asset:gd-dvwa"] if fn is tools.search_events
                                                                 else ["gd-dvwa"])
    e = fn(FakeSearch([doc]), arg, SINCE, UNTIL)[0]
    flat = json.dumps(e.fields)
    assert "nope" not in flat and "drop me" not in flat and set(e.fields) <= tools.ALLOWED[e.source]


@pytest.mark.parametrize("bad", [0, 101])
def test_search_caps_size(bad):
    with pytest.raises(ValueError):
        WazuhConnector("https://x", "u", "p").search("wazuh-archives-*", {}, size=bad)


@pytest.mark.core
def test_search_alerts_from_case(conn, settings):
    ids = ingest_findings(conn, [(falco("gd-dvwa", 0, attacks=["T1059.004"], message="m" * 900), {}),
                                 (falco("gd-dvwa", 1), {})], settings)
    out = tools.search_alerts(conn, 1, limit=30)
    assert [e.id for e in out] == [f"alert:{i}" for i in ids]
    assert out[0].fields["attacks"] == ["T1059.004"] and len(out[0].fields["message"]) <= 500
    assert set(out[0].fields) <= tools.ALLOWED["alert"]


@pytest.mark.core
def test_get_entity(conn, settings):
    ingest_findings(conn, [(finding(container="gd-dvwa"), {})], settings)
    e = tools.get_entity(conn, "asset", "gd-dvwa")
    assert (e["type"], e["value"], e["alerts"]) == ("asset", "gd-dvwa", 1)
    assert tools.get_entity(conn, "asset", "nope") is None
