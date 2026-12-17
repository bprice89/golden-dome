import pytest
from helpers import T0

from gd.redteam.recording import (
    CapturingSearch,
    RecordedSearch,
    Recording,
    ReplayMiss,
    load,
    save,
)

IDX = "wazuh-archives-*"


def _rec():
    return Recording(
        name="x",
        markers=["ab12cd"],
        start=T0,
        end=T0,
        alerts=[{"_id": "1", "@timestamp": "..."}],
        searches=[
            {"index": IDX, "query": {"b": 1, "a": 2}, "size": 30, "docs": [{"k": 1}]}
        ],
    )


def test_round_trip(tmp_path):
    rec = _rec()
    save(rec, tmp_path / "x.json.gz")
    assert load(tmp_path / "x.json.gz") == rec


def test_recorded_search_matches_key_order_independent():
    assert RecordedSearch(_rec())(IDX, {"a": 2, "b": 1}, 30) == [{"k": 1}]


def test_recorded_search_miss_raises():
    s = RecordedSearch(_rec())
    with pytest.raises(ReplayMiss):
        s(IDX, {"a": 2, "b": 1}, 31)
    with pytest.raises(ReplayMiss):
        s(IDX, {"a": 3, "b": 1}, 30)
    with pytest.raises(ReplayMiss):
        s("other", {"a": 2, "b": 1}, 30)


def test_capturing_search_forwards_and_records():
    calls = []

    def live(index, query, size):
        calls.append((index, query, size))
        return [{"k": 1}]

    cap = CapturingSearch(live)
    assert cap(IDX, {"a": 1}, 5) == [{"k": 1}]
    assert len(calls) == 1
    assert cap.captured == [
        {"index": IDX, "query": {"a": 1}, "size": 5, "docs": [{"k": 1}]}
    ]


@pytest.mark.parametrize("bad", [[], [""], ["ok", ""]])
def test_markers_must_be_non_empty_strings(bad, tmp_path):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Recording.model_validate({**_rec().model_dump(), "markers": bad})


def test_whitespace_only_marker_rejected():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        Recording.model_validate({**_rec().model_dump(), "markers": ["  "]})


def _doc(marker):
    return {"full_log": f"curl x ref-{marker}"}


def test_drop_foreign_removes_other_markers_docs():
    from gd.redteam.recording import drop_foreign

    rec = _rec().model_copy(
        update={
            "markers": ["aaaaaaaaaaaa"],
            "alerts": [_doc("aaaaaaaaaaaa")],
            "searches": [
                {
                    "index": IDX,
                    "query": {},
                    "size": 1,
                    "docs": [
                        _doc("aaaaaaaaaaaa"),
                        _doc("bbbbbbbbbbbb"),
                        {"full_log": "no marker"},
                        _doc("cccccccccccc-1"),
                    ],
                }
            ],
        }
    )
    out, n = drop_foreign(rec)
    assert n == 2
    assert out.searches[0]["docs"] == [_doc("aaaaaaaaaaaa"), {"full_log": "no marker"}]
    assert out.alerts == rec.alerts
    assert out.meta["dropped_foreign"] == 2


def test_drop_foreign_split_parts_are_own():
    from gd.redteam.recording import drop_foreign

    rec = _rec().model_copy(
        update={
            "markers": ["aaaaaaaaaaaa-0", "aaaaaaaaaaaa-1"],
            "searches": [
                {
                    "index": IDX,
                    "query": {},
                    "size": 1,
                    "docs": [_doc("aaaaaaaaaaaa-0"), _doc("aaaaaaaaaaaa-1")],
                }
            ],
        }
    )
    out, n = drop_foreign(rec)
    assert n == 0 and len(out.searches[0]["docs"]) == 2


def test_drop_foreign_keeps_doc_with_own_marker_and_foreign_echo():
    from gd.redteam.recording import drop_foreign

    both = {"full_log": "ref-aaaaaaaaaaaa", "previous_output": "ref-bbbbbbbbbbbb"}
    rec = _rec().model_copy(update={"markers": ["aaaaaaaaaaaa"], "alerts": [both], "searches": []})
    out, n = drop_foreign(rec)
    assert n == 0 and out.alerts == [both]


def test_drop_foreign_ignores_lookalike_tokens():
    from gd.redteam.recording import drop_foreign

    docs = [{"l": "xref-bbbbbbbbbbbb"}, {"l": "ref-" + "b" * 40}]
    rec = _rec().model_copy(
        update={"markers": ["aaaaaaaaaaaa"], "searches": [{"index": IDX, "query": {}, "size": 1, "docs": docs}]}
    )
    out, n = drop_foreign(rec)
    assert n == 0 and out.searches[0]["docs"] == docs
