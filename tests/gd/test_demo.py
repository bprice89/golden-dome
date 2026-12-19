import json

import httpx
import pytest

from gd import demo


def shell(replies: dict):
    """Fake shell: first reply whose key is a substring of the joined command."""
    def sh(cmd):
        joined = " ".join(cmd)
        for k, v in replies.items():
            if k in joined:
                return v
        return 1, "unexpected"
    return sh


def test_vm_not_running():
    assert demo.check_vm(shell({"limactl list": (0, "Stopped")})).status == "fail"
    assert demo.check_vm(shell({"limactl list": (0, "Running")})).status == "ok"


def test_containers_missing_one():
    c = demo.check_containers(shell({"docker ps": (0, "gd-kali\ngd-dvwa\ngd-dvwa-db\nwazuh")}))
    assert c.status == "fail" and "gd-postgres" in c.detail


def test_containers_ok():
    assert demo.check_containers(shell({"docker ps": (0, "\n".join(demo.DEMO_CONTAINERS))})).status == "ok"


def test_orchestrator():
    assert demo.check_orchestrator(shell({"pgrep": (0, "123")})).status == "ok"
    assert demo.check_orchestrator(shell({"pgrep": (1, "")})).status == "fail"


@pytest.mark.parametrize("out,want", [
    ("active\n100000000\n400.5", 300),   # active since uptime 100 s
    ("inactive\n100000000\n400.5", None),
    ("active\n0\n400.5", None),          # never active this boot: 0 must not read as "fully warm"
    ("active\n100000000", None),
    ("active\nx\n400", None),
])
def test_falco_active_s(out, want):
    assert demo.falco_active_s(out) == want


def test_falco_cold_is_warn():
    c = demo.check_falco(shell({"falco": (0, "active\n300000000\n400")}))
    assert c.status == "warn" and "100s" in c.detail


@pytest.mark.parametrize("out,want", [("1000\n990", 10), ("1000", None), ("x\n990", None), ("", None)])
def test_conn_log_age_s(out, want):
    assert demo.conn_log_age_s(out) == want


def test_zeek_states():
    assert demo.check_zeek(shell({"conn.log": (0, "1000\n990")})).status == "ok"
    idle = demo.check_zeek(shell({"conn.log": (0, "5000\n1000")}))
    assert idle.status == "fail" and "idle" in idle.detail
    assert demo.check_zeek(shell({"conn.log": (1, "No such file")})).status == "fail"


def test_http_error_and_status():
    def boom(url, timeout):
        raise httpx.ConnectError("refused")
    assert demo.check_http("x", "http://h/", "fix", get=boom).status == "fail"
    assert demo.check_http("x", "http://h/", "fix", get=lambda u, timeout: httpx.Response(503)).status == "fail"
    assert demo.check_http("x", "http://h/", "fix", get=lambda u, timeout: httpx.Response(200)).status == "ok"


class FakeOllama:
    def __init__(self, tags, loaded):
        self.tags, self.loaded, self.posts = tags, loaded, []

    def get(self, url, timeout):
        names = self.tags if url.endswith("/api/tags") else self.loaded
        return httpx.Response(200, json={"models": [{"name": n} for n in names]})

    def post(self, url, json, timeout):
        self.posts.append(json)
        self.loaded = [json["model"]]
        return httpx.Response(200, json={}, request=httpx.Request("POST", url))


def test_ollama_states(settings):
    m = settings.ollama_model
    assert demo.check_ollama(settings, False, *_io(FakeOllama([], []))).status == "fail"
    assert demo.check_ollama(settings, False, *_io(FakeOllama([m], []))).status == "warn"
    fake = FakeOllama([m], [])
    assert demo.check_ollama(settings, True, *_io(fake)).status == "ok"
    assert fake.posts[0]["keep_alive"] and fake.posts[0]["options"]["num_predict"] == 1
    assert fake.posts[0]["options"]["num_ctx"] == settings.ollama_num_ctx  # same context the agents load
    loaded = FakeOllama([m], [m])
    assert demo.check_ollama(settings, False, *_io(loaded)).status == "ok" and not loaded.posts


def _io(fake):
    return fake.get, fake.post


def test_indexer_error(settings):
    def bad(index, query):
        raise httpx.ConnectError("down")
    assert demo.check_indexer(settings, search=bad).status == "fail"
    assert demo.check_indexer(settings, search=lambda i, q: []).status == "ok"


def write_score(root, name, rows):
    (root / name).mkdir()
    (root / name / "score.json").write_text(rows if isinstance(rows, str) else json.dumps(rows))


def test_redteam_picks_what_the_panel_shows(tmp_path):
    assert demo.check_redteam(tmp_path / "missing").status == "warn"
    full = [{"name": n} for n in demo.REDTEAM_CASES]
    write_score(tmp_path, "20261217T000000Z", full)
    write_score(tmp_path, "20261218T000000Z", "[]")        # empty: panel skips it
    write_score(tmp_path, "20261218T100000Z", "not json")  # broken: panel skips it
    (tmp_path / "20261219T000000Z").mkdir()                # unscored
    c = demo.check_redteam(tmp_path)
    assert c.status == "ok" and "20261217T000000Z" in c.detail


def test_redteam_partial_run_warns(tmp_path):
    write_score(tmp_path, "20261219T000000Z", [{"name": "s4-loud"}])
    c = demo.check_redteam(tmp_path)
    assert c.status == "warn" and "verdict-steer" in c.detail


def test_report_exit_code(capsys):
    assert demo.report([demo.Check("a", "ok", ""), demo.Check("b", "warn", "w", "fix")]) == 0
    assert demo.report([demo.Check("a", "fail", "f", "fix")]) == 1
    assert "NOT READY" in capsys.readouterr().out


READ_ONLY_VM = ("docker ps", "systemctl is-active", "systemctl show", "/proc/uptime", "date +%s", "stat -c")


@pytest.mark.parametrize("warm", [False, True])
def test_run_checks_sends_no_lab_traffic(settings, warm):
    cmds, gets, posts, searches = [], [], [], []

    def sh(cmd):
        cmds.append(cmd)
        return 0, "Running" if cmd[:2] == ["limactl", "list"] else ""

    def get(url, timeout):
        gets.append(url)
        return httpx.Response(200, json={"models": []})

    def post(url, json, timeout):
        posts.append(url)
        return httpx.Response(200, request=httpx.Request("POST", url))

    def connect(_settings):
        raise OSError("no db in this test")

    demo.run_checks(settings, warm=warm, sh=sh, get=get, post=post,
                    search=lambda i, q: searches.append((i, q)), connect=connect)
    for cmd in cmds:
        joined = " ".join(cmd)
        if cmd[:2] == ["limactl", "shell"]:
            script = cmd[-1]
            assert cmd[3:7] == ["--", "sudo", "sh", "-c"]
            for part in script.split(";"):
                assert any(ok in part for ok in READ_ONLY_VM), part
        else:
            assert cmd[0] in ("limactl", "pgrep") and (cmd[1] == "list" or cmd[0] == "pgrep"), joined
    assert searches == [("wazuh-alerts-*", {"match_all": {}})]
    assert all(u.startswith(("http://127.0.0.1", settings.ollama_url.rstrip("/"))) for u in gets)
    assert posts == []  # model not pulled in this fake, so even --warm never posts


def test_run_checks_store_down_is_fail(settings):
    def connect(_settings):
        raise OSError("refused")
    by = {c.name: c for c in demo.run_checks(settings, sh=lambda c: (1, ""), get=lambda u, timeout: httpx.Response(200),
                                             search=lambda i, q: [], connect=connect)}
    assert by["store"].status == "fail" and by["lab VM"].status == "fail"


def add_case(conn, status, asset=None):
    cid = conn.execute("INSERT INTO cases (title, status, severity_id, last_seen) VALUES ('t', %s, 3, now()) "
                       "RETURNING id", (status,)).fetchone()["id"]
    if asset:  # one alert on the asset, linked to the case
        aid = conn.execute("INSERT INTO alerts (uid, source, time, title, severity_id, rule_id) "
                           "VALUES (%s, 't', now(), 't', 3, 'r') RETURNING id", (f"a{cid}",)).fetchone()["id"]
        eid = conn.execute("INSERT INTO entities (type, value) VALUES ('asset', %s) ON CONFLICT (type, value) "
                           "DO UPDATE SET value = EXCLUDED.value RETURNING id", (asset,)).fetchone()["id"]
        conn.execute("INSERT INTO alert_entities (alert_id, entity_id) VALUES (%s, %s)", (aid, eid))
        conn.execute("INSERT INTO case_alerts (case_id, alert_id) VALUES (%s, %s)", (cid, aid))
    return cid


def add_action(conn, cid, status, kind="isolate_container"):
    conn.execute("INSERT INTO actions (case_id, kind, target, rationale, proposed_by, status, executed_at) "
                 "VALUES (%s, %s, 'gd-dvwa', 'r', 'agent', %s, now())", (cid, kind, status))


@pytest.mark.core
def test_db_state_empty(conn):
    by = {c.name: c for c in demo.check_db_state(conn)}
    assert by["open cases"].status == "ok"
    assert by["fallback S1 case"].status == "warn" and by["S2 memory"].status == "warn"
    assert by["S2 case"].status == "warn" and "gd-dvwa" not in by


@pytest.mark.core
def test_db_state_seeded(conn):
    fb = add_case(conn, "closed", "gd-dvwa")
    add_action(conn, fb, "undone")
    confirmed = add_case(conn, "closed", "gd-postgres")
    conn.execute("INSERT INTO memory (case_id, verdict, notes, entities, signature, source, confirmed_by, confirmed_at) "
                 "VALUES (%s, 'benign', 'backup', ARRAY['asset:gd-postgres'], 's', 'analyst', 'me', now())", (confirmed,))
    s2 = add_case(conn, "open", "gd-postgres")
    by = {c.name: c for c in demo.check_db_state(conn)}
    assert by["open cases"].status == "ok"  # the scene 5 case isn't clutter
    assert by["fallback S1 case"].status == "ok" and f"#{fb}" in by["fallback S1 case"].detail
    assert by["S2 memory"].status == "ok"
    assert by["S2 case"].status == "ok" and f"#{s2}" in by["S2 case"].detail
    assert "gd-dvwa" not in by

    noise = add_case(conn, "open", "gd-redis")
    by = {c.name: c for c in demo.check_db_state(conn)}
    assert by["open cases"].status == "warn" and by["open cases"].detail.endswith(f": {noise}")


@pytest.mark.core
@pytest.mark.parametrize("kind", ["isolate_container", "pause_container"])
def test_db_state_dvwa_left_contained(conn, kind):
    cid = add_case(conn, "open", "gd-dvwa")
    add_action(conn, cid, "executed", kind)
    by = {c.name: c for c in demo.check_db_state(conn)}
    assert by["gd-dvwa"].status == "fail"


@pytest.mark.core
def test_db_state_flags_stale_proposal_on_closed_case(conn):
    old = add_case(conn, "closed", "gd-dvwa")
    add_action(conn, old, "proposed")
    by = {c.name: c for c in demo.check_db_state(conn)}
    assert by["stale proposals"].status == "warn" and "gd-dvwa" in by["stale proposals"].detail


@pytest.mark.core
def test_db_state_open_case_proposal_is_not_stale(conn):
    assert "stale proposals" not in {c.name for c in demo.check_db_state(conn)}
    add_action(conn, add_case(conn, "open", "gd-dvwa"), "proposed")
    assert "stale proposals" not in {c.name for c in demo.check_db_state(conn)}


@pytest.mark.core
def test_db_state_stale_count_shown(conn):
    old = add_case(conn, "closed", "gd-dvwa")
    for _ in range(7):
        add_action(conn, old, "proposed")
    detail = {c.name: c for c in demo.check_db_state(conn)}["stale proposals"].detail
    assert detail.startswith("7: ") and detail.endswith("+2 more")


@pytest.mark.core
def test_db_state_fallback_accepts_a_pause(conn):
    cid = add_case(conn, "closed", "gd-dvwa")
    add_action(conn, cid, "undone", kind="pause_container")
    assert {c.name: c for c in demo.check_db_state(conn)}["fallback S1 case"].status == "ok"
