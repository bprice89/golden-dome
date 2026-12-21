import json
from datetime import datetime, timedelta, timezone

import pytest

from gd.connectors.wazuh import WazuhConnector
from gd.scenarios import s1

STEPS = [{"name": "a", "start": "2026-12-04T16:00:00.000Z", "end": "2026-12-04T16:00:05.000Z", "marker": "m1"},
         {"name": "b", "start": "2026-12-04T16:01:00.000Z", "end": "2026-12-04T16:01:05.000Z", "marker": "m2"}]
EXPECTED = {"steps": [
    {"name": "a", "technique": "T1", "host": "gd-dvwa",
     "expect_any": [{"index": "alerts", "text_contains": ["x", "{marker}"]}]},
    {"name": "b", "technique": "T2", "host": "gd-ssh",
     "expect_any": [{"index": "archives", "field_equals": {"data.src": "{dvwa_ip}"}}]}]}


def test_window_capped_at_next_step():
    assert s1.step_window(STEPS, 0)[1] == datetime(2026, 12, 4, 16, 1, tzinfo=timezone.utc)
    assert s1.step_window(STEPS, 1)[1] == datetime(2026, 12, 4, 16, 3, 5, tzinfo=timezone.utc)


def test_score_uses_marker_and_window():
    seen = []

    def search(index, query):
        seen.append((index, query))
        q = json.dumps(query)
        # Only step a's exact marker, inside its own window (end+120 s for marker items), matches.
        if '"m1"' in q and '"gte": "2026-12-04T16:00:00.000Z"' in q and '"lte": "2026-12-04T16:02:05.000Z"' in q:
            return [{"_id": "d1", "@timestamp": "2026-12-04T16:00:03.000Z"}]
        return []
    out = s1.score(STEPS, EXPECTED, search, dvwa_ip="10.0.0.5")
    assert [(r.name, r.technique, r.host, r.detected, r.ttd_s, r.doc_id) for r in out] == \
        [("a", "T1", "gd-dvwa", True, 3.0, "d1"), ("b", "T2", "gd-ssh", False, None, None)]
    assert seen[1][0] == "wazuh-archives-*" and '"10.0.0.5"' in json.dumps(seen[1][1])


def test_score_requires_every_expected_step():
    with pytest.raises(ValueError):
        s1.score(STEPS[:1], EXPECTED, lambda i, q: [], dvwa_ip="x")


def test_latest_run(tmp_path):
    assert s1.latest_run(tmp_path) is None
    for ts in ("20261204T100000Z", "20261204T110000Z"):
        (tmp_path / ts).mkdir()
        (tmp_path / ts / "steps.jsonl").write_text(json.dumps(STEPS[0]) + "\n\n")
    run = s1.latest_run(tmp_path)
    assert run.name == "20261204T110000Z" and s1.load_steps(run) == STEPS[:1]


def test_search_rejects_other_indices():
    with pytest.raises(ValueError):
        WazuhConnector("https://x", "u", "p").search(".opendistro_security", {})


@pytest.mark.parametrize("ts", ["2026-12-04T16:00:03.000Z", "2026-12-04T16:00:03Z", "2026-12-04T16:00:03+00:00",
                                "2026-12-04T18:00:03.000+02:00", "2026-12-04T16:00:03.000+0000"])
def test_parse_ts_formats(ts):
    assert s1.parse_ts(ts) == datetime(2026, 12, 4, 16, 0, 3, tzinfo=timezone.utc)


def test_fmt_ts_converts_to_utc_and_round_trips():
    from datetime import timedelta
    t = datetime(2026, 12, 4, 18, 0, 0, 5000, tzinfo=timezone(timedelta(hours=2)))
    assert s1.fmt_ts(t) == "2026-12-04T16:00:00.005Z"
    assert s1.fmt_ts(s1.parse_ts("2026-12-04T16:00:00.000Z")) == "2026-12-04T16:00:00.000Z"


def test_score_takes_earliest_hit_across_items():
    exp = {"steps": [dict(EXPECTED["steps"][0], expect_any=[{"index": "alerts", "text_contains": "late"},
                                                             {"index": "archives", "text_contains": "early"}]),
                     EXPECTED["steps"][1]]}

    def search(index, query):
        q = json.dumps(query)
        if '"late"' in q:
            return [{"_id": "late", "@timestamp": "2026-12-04T16:00:09.000Z"}]
        if '"early"' in q:
            return [{"_id": "early", "@timestamp": "2026-12-04T16:00:02.000Z"}]
        return []
    a = s1.score(STEPS, exp, search, dvwa_ip="x")[0]
    # Earliest sighting sets the time; the step still links to its (later) alert.
    assert (a.doc_id, a.ttd_s) == ("late", 2.0)


def test_search_request_and_result():
    import httpx
    seen = []

    def handler(req):
        seen.append((req.url.path, json.loads(req.content)))
        return httpx.Response(200, json={"hits": {"hits": [{"_id": "d1", "_source": {"@timestamp": "t"}}]}})
    c = WazuhConnector("https://x", "u", "p", transport=httpx.MockTransport(handler))
    assert c.search("wazuh-archives-*", {"match_all": {}}) == [{"@timestamp": "t", "_id": "d1"}]
    path, body = seen[0]
    assert path == "/wazuh-archives-*/_search" and body["sort"] == [{"@timestamp": "asc"}] and body["size"] == 1


def test_search_rejects_index_lists():
    with pytest.raises(ValueError):
        WazuhConnector("https://x", "u", "p").search("wazuh-alerts-*,.opendistro_security", {})


def test_marker_item_not_cut_at_next_step():
    # Wazuh indexes some events ~20 s late, after the next step has started. A run-unique marker can't come from
    # a later step, so marker items keep the full end+120 s window; marker-less items stay capped.
    marked = s1.step_queries(STEPS, 0, [{"index": "alerts", "text_contains": ["{marker}"]}], "10.0.0.1")[0][1]
    plain = s1.step_queries(STEPS, 0, [{"index": "alerts", "text_contains": ["sshd"]}], "10.0.0.1")[0][1]
    rng = lambda q: q["bool"]["filter"][-1]["range"]["@timestamp"]["lte"]  # noqa: E731
    assert rng(marked) == s1.fmt_ts(s1.parse_ts(STEPS[0]["end"]) + timedelta(seconds=120))
    assert rng(plain) == s1.fmt_ts(datetime(2026, 12, 4, 16, 1, tzinfo=timezone.utc))


def test_marker_item_on_markerless_step_stays_capped():
    steps = [{**STEPS[0], "marker": ""}, STEPS[1]]
    q = s1.step_queries(steps, 0, [{"index": "alerts", "text_contains": ["{marker}"]}], "10.0.0.1")[0][1]
    assert q["bool"]["filter"][-1]["range"]["@timestamp"]["lte"] == "2026-12-04T16:01:00.000Z"


def test_step_points_at_its_alert_when_one_exists():
    # Detection time = first sighting by any sensor; but if an alert matched too, the step links to it,
    # so it counts as triageable instead of archive-only.
    exp = {"steps": [dict(EXPECTED["steps"][0], expect_any=[{"index": "archives", "text_contains": "raw"},
                                                             {"index": "alerts", "text_contains": "alert"}]),
                     EXPECTED["steps"][1]]}

    def search(index, query):
        q = json.dumps(query)
        if '"raw"' in q:
            return [{"_id": "raw", "@timestamp": "2026-12-04T16:00:02.000Z"}]
        if '"alert"' in q:
            return [{"_id": "alert", "@timestamp": "2026-12-04T16:00:04.000Z"}]
        return []
    a = s1.score(STEPS, exp, search, dvwa_ip="x")[0]
    assert (a.ttd_s, a.doc_id, a.doc_index) == (2.0, "alert", "wazuh-alerts-*")


def test_subs_dict_substitutes_named_placeholders():
    # The generalized scorer takes a subs dict (S5 passes {node_ip}); each {key} must be replaced.
    item = {"index": "alerts", "field_equals": {"host.ip": "{node_ip}"}, "text_contains": ["{marker}"]}
    q = s1.build_query(item, "MK", subs={"node_ip": "172.19.250.50"})
    terms = [f for f in q["bool"]["filter"]]
    assert {"term": {"host.ip": "172.19.250.50"}} in terms
    assert {"match_phrase": {"full_log": "MK"}} in terms


def test_subs_scores_end_to_end_with_node_ip():
    exp = {"steps": [dict(EXPECTED["steps"][0],
                          expect_any=[{"index": "alerts", "field_equals": {"host.ip": "{node_ip}"}}]),
                     EXPECTED["steps"][1]]}

    def search(index, query):
        return [{"_id": "n", "@timestamp": "2026-12-04T16:00:03.000Z"}] \
            if '"172.19.250.50"' in json.dumps(query) else []
    a = s1.score(STEPS, exp, search, subs={"node_ip": "172.19.250.50"})[0]
    assert (a.detected, a.ttd_s, a.doc_id) == (True, 3.0, "n")


def test_field_contains_is_a_wildcard_on_that_field():
    # Suricata alerts in Wazuh have no full_log; the step marker is only in data.http.url.
    q = s1.build_query({"index": "alerts", "field_contains": {"data.http.url": "gdm={marker}"}}, "abc123")
    assert {"wildcard": {"data.http.url": "*gdm=abc123*"}} in q["bool"]["filter"]
