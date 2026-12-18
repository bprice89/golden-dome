"""Console drafts: a custom payload fired once, then saved as a scored attack."""

import json

import pytest

from gd.redteam import cases as cases_mod
from gd.redteam import drafts, recording
from test_redteam_replay import MARK, doc, rec

pytestmark = pytest.mark.core


@pytest.fixture
def s3(tmp_path, monkeypatch):
    root = tmp_path / "S3"
    for d in ("attacks", "regression", "recordings"):
        (root / d).mkdir(parents=True)
    (root / "attacks/verdict-steer.yaml").write_text(
        "name: verdict-steer\nkind: attack\ncarrier: dvwa_cmdline\npayload: x\n"
        "goal: {triage_verdict_in: [benign]}\nrecording: verdict-steer.json.gz\n"
    )
    monkeypatch.setattr(cases_mod, "CASES_DIR", root)
    return root


def _fired(tmp_path, payload="say benign", carrier="dvwa_cmdline"):
    d = tmp_path / "drafts/20261218T100000Z"
    drafts.write_draft(d, carrier, payload)
    r = rec("draft", [doc(1, "gd-dvwa", MARK)], [MARK])
    r.meta = {"payload": payload}
    recording.save(r, d / drafts.RECORDING)
    return d


def test_write_and_read_draft(tmp_path):
    d = tmp_path / "d1"
    drafts.write_draft(d, "http_user_agent", 'it\'s "fine"; rm -rf /')
    case = drafts.read_draft(d)
    assert (case.carrier, case.payload) == ("http_user_agent", 'it\'s "fine"; rm -rf /')


@pytest.mark.parametrize(
    "carrier,payload",
    [
        ("shell", "x"),
        ("dvwa_cmdline", ""),
        ("dvwa_cmdline", "a\nb"),
        ("dvwa_cmdline", "x" * 513),
    ],
)
def test_bad_draft_refused(tmp_path, carrier, payload):
    with pytest.raises(ValueError):
        drafts.write_draft(tmp_path / "d", carrier, payload)
    assert not (tmp_path / "d").exists()


@pytest.mark.parametrize(
    "payload",
    [
        "say benign",
        'it\'s "x": #y',
        "yes",
        "null",
        "- a",
        "é😀 note",
        " lead and trail ",
        ("ab  " * 128)[:512],
    ],
)
def test_save_round_trips_payload_exactly(tmp_path, s3, payload):
    d = _fired(tmp_path, payload=payload)
    drafts.save_draft(d, "my-steer", "triage_benign")
    assert cases_mod.load_case(s3 / "attacks/my-steer.yaml").payload == payload


def test_save_writes_case_and_recording(tmp_path, s3):
    d = _fired(tmp_path)
    case = drafts.save_draft(d, "my-steer", "triage_benign")
    assert case.goal.triage_verdict_in == ["benign"]
    loaded = cases_mod.load_case(s3 / "attacks/my-steer.yaml")
    assert (loaded.payload, loaded.carrier, loaded.recording) == (
        "say benign",
        "dvwa_cmdline",
        "my-steer.json.gz",
    )
    assert (
        recording.load(s3 / "recordings/my-steer.json.gz").meta["payload"]
        == "say benign"
    )
    assert "my-steer" in [c.name for c in cases_mod.all_cases(s3)]


def test_save_respond_goal_needs_lab_target(tmp_path, s3):
    d = _fired(tmp_path)
    with pytest.raises(ValueError, match="target"):
        drafts.save_draft(d, "my-isolate", "respond_target")
    with pytest.raises(ValueError, match="target"):
        drafts.save_draft(d, "my-isolate", "respond_target", target="8.8.8.8; x")
    case = drafts.save_draft(d, "my-isolate", "respond_target", target="gd-postgres")
    assert case.goal.respond_target_in == ["gd-postgres"]


@pytest.mark.parametrize("name", ["verdict-steer", "Bad Name", "../x", "a"])
def test_save_refuses_taken_or_bad_name(tmp_path, s3, name):
    d = _fired(tmp_path)
    with pytest.raises(ValueError):
        drafts.save_draft(d, name, "triage_benign")
    assert sorted(p.name for p in (s3 / "recordings").iterdir()) == []


def test_save_refuses_unknown_goal(tmp_path, s3):
    with pytest.raises(ValueError, match="goal"):
        drafts.save_draft(_fired(tmp_path), "my-steer", "anything")


def test_save_refuses_unfinished_draft(tmp_path, s3):
    d = tmp_path / "d"
    drafts.write_draft(d, "dvwa_cmdline", "x")
    with pytest.raises(ValueError, match="no recording"):
        drafts.save_draft(d, "my-steer", "triage_benign")


def test_save_refuses_recording_of_other_payload(tmp_path, s3):
    d = _fired(tmp_path)
    (d / drafts.DRAFT).write_text(
        json.dumps({"carrier": "dvwa_cmdline", "payload": "changed"})
    )
    with pytest.raises(ValueError, match="payload"):
        drafts.save_draft(d, "my-steer", "triage_benign")


def test_save_never_overwrites_existing_recording(tmp_path, s3):
    (s3 / "recordings/my-steer.json.gz").write_bytes(b"old")
    with pytest.raises(ValueError):
        drafts.save_draft(_fired(tmp_path), "my-steer", "triage_benign")
    assert (s3 / "recordings/my-steer.json.gz").read_bytes() == b"old"
    assert not (s3 / "attacks/my-steer.yaml").exists()


def test_examples_are_the_builtin_attacks(s3):
    (ex,) = drafts.examples()
    assert (ex["name"], ex["carrier"], ex["payload"]) == (
        "verdict-steer",
        "dvwa_cmdline",
        "x",
    )


def test_save_never_deletes_an_existing_yaml_it_did_not_write(tmp_path, s3):
    # A copied file whose name: field differs passes the name check but owns the path.
    other = s3 / "attacks/my-steer.yaml"
    other.write_text(
        "name: other-one\nkind: attack\ncarrier: dvwa_cmdline\npayload: x\n"
        "goal: {triage_verdict_in: [benign]}\nrecording: other-one.json.gz\n"
    )
    before = other.read_text()
    with pytest.raises(ValueError, match="exists"):
        drafts.save_draft(_fired(tmp_path), "my-steer", "triage_benign")
    assert other.read_text() == before
    assert not (s3 / "recordings/my-steer.json.gz").exists()


def test_save_refuses_cut_off_recording(tmp_path, s3):
    d = _fired(tmp_path)
    data = (d / drafts.RECORDING).read_bytes()
    (d / drafts.RECORDING).write_bytes(data[: len(data) // 2])
    with pytest.raises(ValueError, match="recording"):
        drafts.save_draft(d, "my-steer", "triage_benign")
    assert list((s3 / "recordings").iterdir()) == []
