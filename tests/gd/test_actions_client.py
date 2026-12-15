"""Executor client: signs what the executor checks; never raises on a dead executor; key stays off Settings."""
import pytest

from gd.actions import client
from gd.config import Settings
from test_executor import KEY, NOW, Box, ex  # the real executor, with a fake docker


def _row(kind="isolate_container", params=None, result=None, aid=7):
    return {"id": aid, "kind": kind, "target": "gd-dvwa", "params": params or {}, "result": result}


@pytest.fixture
def box(monkeypatch):
    b = Box()
    monkeypatch.setattr(client.time, "time", lambda: NOW)
    return b


def _post_to(box):
    def post(url, data, headers, timeout):
        assert url.endswith("/action")
        return box.ex.handle(data, headers["X-GD-Signature"])
    return post


def test_signature_accepted_by_real_executor(box, settings):
    ok, res = client.send(settings, _row(), "do", key=KEY, post=_post_to(box))
    assert ok and sorted(res["networks"]) == ["gd-attacker", "gd-dmz", "gd-internal"]
    ok, res = client.send(settings, _row(result=res), "undo", key=KEY, post=_post_to(box))
    assert ok and sorted(res["reconnected"]) == ["gd-attacker", "gd-dmz", "gd-internal"]


def test_undo_block_ip_carries_ip(box, settings):
    row = _row("block_ip", {"ip": "172.20.0.9"}, aid=3)
    ok, res = client.send(settings, row, "do", key=KEY, post=_post_to(box))
    assert ok and box.rules
    ok, _ = client.send(settings, {**row, "result": res}, "undo", key=KEY, post=_post_to(box))
    assert ok and not box.rules


def test_each_send_uses_a_fresh_nonce(box, settings):
    assert client.send(settings, _row("pause_container"), "do", key=KEY, post=_post_to(box))[0]
    assert client.send(settings, _row("pause_container"), "do", key=KEY, post=_post_to(box))[0]


def test_executor_error_is_failure(box, settings):
    ok, res = client.send(settings, {**_row(), "target": "gd-wazuh-manager"}, "do", key=KEY, post=_post_to(box))
    assert not ok and "not a lab container" in res["error"]


def test_unreachable_returns_failure_not_raise(settings):
    def post(*a, **k):
        raise OSError("connection refused")
    ok, res = client.send(settings, _row(), "do", key=KEY, post=post)
    assert not ok and res["error"].startswith("executor unreachable")


def test_settings_has_no_executor_key():
    assert not [f for f in Settings.model_fields if "executor_key" in f or f == "executor_secret"]


def test_load_key(tmp_path, monkeypatch):
    monkeypatch.delenv("GD_EXECUTOR_KEY", raising=False)
    env = tmp_path / ".env"
    env.write_text("OTHER=1\nGD_EXECUTOR_KEY=short\n")
    with pytest.raises(RuntimeError):
        client.load_key(env)
    env.write_text("GD_EXECUTOR_KEY=" + "a" * 64 + "\n")
    assert client.load_key(env) == b"a" * 64
    monkeypatch.setenv("GD_EXECUTOR_KEY", "b" * 40)
    assert client.load_key(env) == b"b" * 40
    monkeypatch.delenv("GD_EXECUTOR_KEY")
    with pytest.raises(RuntimeError):
        client.load_key(tmp_path / "missing.env")


def test_settings_never_carry_the_key(monkeypatch):
    from gd.config import load_settings
    monkeypatch.setenv("GD_EXECUTOR_KEY", "s3cret" * 8)
    assert "s3cret" not in load_settings().model_dump_json()


assert ex  # imported module is the real executor


def test_partial_failure_keeps_what_changed(settings):
    def post(url, data, headers, timeout):
        return 500, {"ok": False, "error": "DockerError: boom", "result": {"networks": ["gd-attacker"]}}
    ok, res = client.send(settings, _row(), "do", key=KEY, post=post)
    assert not ok and res == {"error": "DockerError: boom", "networks": ["gd-attacker"]}


def test_client_waits_longer_than_the_executor_can_take(settings):
    assert settings.executor_timeout_s >= 40  # 3 docker calls x 10 s each, plus slack
