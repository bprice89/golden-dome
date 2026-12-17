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
