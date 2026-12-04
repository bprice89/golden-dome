# Mission Control v0 (M2.5) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A read-only, localhost "war room" dashboard over the Golden Dome store, Wazuh and the lab, with a slide-over case drawer, replacing the `mission/` spike.

**Architecture:** `gd/mission/` is a Starlette app (GET-only JSON + static files) that reads Postgres as a SELECT-only role, Wazuh as `gd_reader`, and lab container state through a forced-command SSH user in the VM. Vanilla JS polls the endpoints and renders an SVG network map, alert stream, cases and the drawer, with all data inserted as text.

**Tech Stack:** Python 3.12+, Starlette 1.10.0, uvicorn 0.55.0, psycopg 3.3.9, httpx 0.28.1 (TestClient + Wazuh), vanilla HTML/CSS/JS/SVG, bash provisioning in the Lima VM.

**Spec:** `docs/superpowers/specs/2026-12-04-mission-control-v0-design.md` (parent: `docs/superpowers/specs/2026-12-03-golden-dome-design.md`)

## Global Constraints

- Bind `127.0.0.1` only; port `8900`.
- GET only. Every non-GET request returns 405.
- Postgres access as role `gd_mission`: `LOGIN`, `SELECT` only, `default_transaction_read_only = on`. Password `GD_MISSION_PASSWORD` in `.env`.
- Wazuh access as `gd_reader` only. No admin creds anywhere in `gd/mission/`.
- Lab access only via `gd-inspect` user + `gd-lab-inspect` wrapper (`ps`, `net <lab network>`).
- Pin exact versions: `starlette==1.10.0`, `uvicorn==0.55.0`. No CDN, no frontend build, no framework.
- Every dynamic string reaches the DOM via `textContent` (or `esc()` for attribute-free text in templates). Never `innerHTML` with data.
- On backend error an endpoint returns `502 {"error": <ExceptionClass>, "detail": <≤200 chars>}`; the panel greys out and shows it. Never stale data as live.
- S1 numbers = latest run in `runs/S1/<ts>/steps.jsonl`, exact markers, windows per `scenarios/S1/expected.yaml` (`[start, min(end+120s, next.start)]`).
- Style: war room (deep navy radial bg, neon cyan, glowing red malicious, amber suspicious); animations off under `prefers-reduced-motion`.
- Repo rules (owner CLAUDE.md): short comments, run `ruff check` on changed files only, pr-reviewer before every commit, never commit to `main`.

## Review Focus

1. **Hostile text** (`<img src=x onerror=…>`, `</script>`, RTL override) in alert titles, container names, model summaries, prompts → shown literally, never executed. Pinned in Task 6 (`test_app_js_never_puts_data_in_innerhtml`) and Task 4 (`test_api_returns_hostile_text_verbatim`).
2. **A dependency is down** (Postgres stopped, Wazuh down, VM stopped) → that endpoint returns 502 with the error; the others still answer. Pinned in Task 4 (`test_db_down_is_502_not_crash`) and Task 5 (`test_lab_unreachable_is_502`).
3. **Empty world** (fresh store, no S1 run yet) → endpoints return empty lists / nulls and the scoreboard says "no S1 run yet". Pinned in Task 4 (`test_empty_store`) and Task 5 (`test_coverage_without_runs`).
4. **Huge case** (5,000 alerts, 30 KB prompt) → `/api/case` returns at most the newest 200 alerts plus `total`; the prompt only via `/api/step/{id}/prompt`. Pinned in Task 4 (`test_case_caps_alerts`).
5. **Wrapper argument injection** (`net "gd-dmz;id"`, `ps --format x`, `bash`) → refused, non-zero exit, nothing run. Pinned in Task 3 (`test_inspect_refuses_other_commands`).

---

### Task 1: Store: read-only role, stored prompts, shared FRESH rule

**Files:**
- Create: `gd/store/migrations/003_mission_role.sql`, `gd/store/migrations/004_step_prompt.sql`, `gd/cases.py`
- Modify: `gd/config.py`, `gd/store/db.py`, `gd/agents/triage.py`, `gd/cli.py`, `Makefile` (`core-up`), `.env.example`, `tests/gd/conftest.py`
- Test: `tests/gd/test_mission_store.py`

**Interfaces:**
- Produces: `Settings.mission_dsn: str` (user `gd_mission`, same host/port/db as `pg_dsn`, password `GD_MISSION_PASSWORD`, default `""`); `db.set_mission_password(conn, password: str) -> None`; `gd.cases.FRESH_SQL: str` (SQL scalar subquery over alias `c`, moved verbatim from `gd/cli.py`); `agent_steps.prompt text NULL`; `triage_case` stores the user prompt in it.

- [ ] **Step 1: Write the failing tests** in `tests/gd/test_mission_store.py` (`pytestmark = pytest.mark.core`). Fixture `mission_conn(conn, settings)`: `set_mission_password(conn, "test-mission-pw")`, commit, connect with `settings.mission_dsn` built for that password.

```python
def test_mission_role_can_read(mission_conn):
    assert mission_conn.execute("SELECT count(*) AS n FROM cases").fetchone()["n"] == 0

@pytest.mark.parametrize("sql", ["INSERT INTO cases (last_seen, severity_id, title) VALUES (now(), 1, 'x')",
                                 "DELETE FROM audit_log", "CREATE TABLE x (i int)"])
def test_mission_role_cannot_write(mission_conn, sql):
    with pytest.raises(psycopg.Error):
        mission_conn.execute(sql)

def test_triage_stores_prompt(conn, settings):
    case_id, ids = make_case(conn, settings)          # from test_triage
    triage_case(conn, case_id, FakeLLM(note(ids)), settings)
    s = step(conn)
    assert s["prompt"].startswith(f"Case {case_id}:") and f'<alert_data id="{ids[0]}"' in s["prompt"]

def test_fresh_sql_shared_with_cli():
    from gd import cli, cases
    assert cli.FRESH is cases.FRESH_SQL
```

- [ ] **Step 2: Run** `uv run pytest tests/gd/test_mission_store.py -q` — Expected: FAIL (no `mission_dsn` / column / role).
- [ ] **Step 3: Implement.**
  - `003_mission_role.sql`: `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='gd_mission') THEN CREATE ROLE gd_mission LOGIN; END IF; END $$;` then `ALTER ROLE gd_mission SET default_transaction_read_only = on; GRANT CONNECT ON DATABASE … ` via `current_database()` in a DO block, `GRANT USAGE ON SCHEMA public`, `GRANT SELECT ON ALL TABLES IN SCHEMA public`, `ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO gd_mission`. Role is cluster-wide, so the guard keeps `gd_test` migrations idempotent.
  - `004_step_prompt.sql`: `ALTER TABLE agent_steps ADD COLUMN prompt text;` (comment: user prompt as sent; system prompt is versioned by prompt_version).
  - `set_mission_password` uses `psycopg.sql` with `ALTER ROLE gd_mission PASSWORD {}` and a `Literal`. `db.__main__ migrate` also sets it when `GD_MISSION_PASSWORD` is in `.env`.
  - `triage._step(...)` gains `prompt: str | None`; pass the prompt on rejected and ok runs, `None` for budget_exceeded.
  - `.env.example`: `GD_MISSION_PASSWORD=`. Generate a value in the local `.env` (hex, 32 bytes) — never commit `.env`.
- [ ] **Step 4: Run** `uv run pytest tests/gd -q` — Expected: all pass.
- [ ] **Step 5: Commit** `feat(m2.5): read-only mission role, stored prompts`.

---

### Task 2: S1 scoring as a library

**Files:**
- Create: `gd/scenarios/__init__.py`, `gd/scenarios/s1.py`
- Modify: `gd/connectors/wazuh.py`, `tests/lab/test_s1.py` (import from library), `tests/lab/test_m2_s1.py`
- Test: `tests/gd/test_s1_scoring.py`

**Interfaces:**
- Produces:
  - `WazuhConnector.search(index: str, query: dict, size: int = 1) -> list[dict]` (returns `_source` dicts; `index` must be `wazuh-alerts-*` or `wazuh-archives-*`, else `ValueError`).
  - `s1.latest_run(runs_dir: Path = ROOT/"runs/S1") -> Path | None`
  - `s1.load_steps(run: Path) -> list[dict]` (`name,start,end,marker`)
  - `s1.build_query(item: dict, marker: str, dvwa_ip: str) -> dict` (moved from `test_s1._build_query`, unchanged behavior)
  - `s1.step_window(steps: list[dict], i: int) -> tuple[datetime, datetime]`
  - `s1.score(steps, expected: dict, search: Callable[[str, dict], list[dict]], dvwa_ip: str) -> list[StepScore]`, where `StepScore` is a dataclass `name, technique, host, start: datetime, detected: bool, first_seen: datetime | None, ttd_s: float | None`.

- [ ] **Step 1: Write failing tests** (pure, no lab):

```python
def test_window_capped_at_next_step():
    steps = [{"name": "a", "start": "2026-12-04T16:00:00.000Z", "end": "2026-12-04T16:00:05.000Z", "marker": "m1"},
             {"name": "b", "start": "2026-12-04T16:01:00.000Z", "end": "2026-12-04T16:01:05.000Z", "marker": "m2"}]
    assert s1.step_window(steps, 0)[1] == datetime(2026, 12, 4, 16, 1, tzinfo=timezone.utc)
    assert s1.step_window(steps, 1)[1] == datetime(2026, 12, 4, 16, 3, 5, tzinfo=timezone.utc)

def test_score_uses_marker_and_window():
    # fake search returns a doc only when the query contains the step's marker and its @timestamp range
    ...
    assert [(r.name, r.detected, r.ttd_s) for r in out] == [("a", True, 3.0), ("b", False, None)]

def test_latest_run_none_when_empty(tmp_path):
    assert s1.latest_run(tmp_path) is None

def test_search_rejects_other_indices():
    with pytest.raises(ValueError):
        WazuhConnector("https://x", "u", "p").search(".opendistro_security", {})
```

- [ ] **Step 2: Run** `uv run pytest tests/gd/test_s1_scoring.py -q` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement** `gd/scenarios/s1.py`; `ttd_s` = `first_seen - start` where `first_seen` is the earliest `@timestamp` among matching docs (query with `sort @timestamp asc`, size 1). Point `tests/lab/test_s1.py` and `test_m2_s1.py` at the library and delete their private copies.
- [ ] **Step 4: Run** `uv run pytest tests/gd -q` and `uv run pytest tests/lab/test_s1.py -q -k structure` — Expected: pass.
- [ ] **Step 5: Commit** `refactor(s1): scoring library shared by tests and mission control`.

---

### Task 3: Locked-down lab inspection

**Files:**
- Create: `lab/provision/inspect.sh` (VM, run as root, pubkey on stdin), `lab/sensors/gd-lab-inspect` (wrapper), `gd/mission/lab.py`
- Modify: `Makefile` (new `lab-inspect` target; `.PHONY`), `.gitignore` if the key path is in-repo (it is not: key lives at `~/.ssh/gd_lab_inspect`)
- Test: `tests/lab/test_inspect.py` (`lab` marker), `tests/gd/test_mission_lab.py` (unit)

**Interfaces:**
- Produces: `class LabInspector(vm: str = "gd-lab", key: Path = ~/.ssh/gd_lab_inspect)` with `ps() -> dict[str, dict]` (`name -> {state, status}`) and `ips() -> dict[str, str]` (`ip -> node name`, across `gd-attacker`, `gd-dmz`, `gd-internal`); both cached (4 s / 60 s); raises `LabUnavailable` on SSH failure/timeout (10 s).
- Wrapper contract: `gd-lab-inspect ps` → `docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}'`; `gd-lab-inspect net <gd-attacker|gd-dmz|gd-internal>` → container name/IPv4 lines. Anything else: message on stderr, exit 64.

- [ ] **Step 1: Write failing tests.**

```python
# tests/lab/test_inspect.py
@pytest.mark.parametrize("cmd", ["bash", "ps --format x", "net gd-dmz;id", "net gd-wazuh", "net", "", "id"])
def test_inspect_refuses_other_commands(cmd):
    r = inspect_ssh(cmd)               # ssh -i key -p <lima port> gd-inspect@127.0.0.1 <cmd>
    assert r.returncode != 0 and "uid=" not in r.stdout

def test_inspect_user_has_no_other_sudo():
    r = vm("sudo -l -U gd-inspect")
    assert "/usr/local/bin/gd-lab-inspect" in r.stdout and "ALL) ALL" not in r.stdout

def test_inspector_lists_lab_nodes():
    assert {"gd-kali", "gd-dvwa", "gd-ssh"} <= set(LabInspector().ps())
```

  Unit (`tests/gd/test_mission_lab.py`): parse fixtures of wrapper output into `ps()` / `ips()` dicts via an injected runner; SSH failure → `LabUnavailable`.
- [ ] **Step 2: Run** both — Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `inspect.sh` (idempotent): create system user `gd-inspect` (`/usr/sbin/nologin` is not usable with forced commands → use `/bin/sh`, no password, not in `docker`), install wrapper `0755 root:root` at `/usr/local/bin/gd-lab-inspect`, sudoers drop-in `/etc/sudoers.d/gd-inspect` = `gd-inspect ALL=(root) NOPASSWD: /usr/local/bin/gd-lab-inspect` (validate with `visudo -cf`), `authorized_keys` = `restrict,command="sudo /usr/local/bin/gd-lab-inspect $SSH_ORIGINAL_COMMAND" <pubkey>`.
  - Wrapper parses `$*` with a strict `case`; never passes user text to a shell or docker except the whitelisted network name.
  - `make lab-inspect`: create `~/.ssh/gd_lab_inspect` (ed25519, no passphrase) if missing, then `limactl shell $(VM) -- sudo bash /mnt/lab/provision/inspect.sh < ~/.ssh/gd_lab_inspect.pub`.
  - `LabInspector` gets the port from `limactl list gd-lab --format '{{.SSHLocalPort}}'`, uses `-o BatchMode=yes -o UserKnownHostsFile=~/.ssh/gd_lab_inspect_known_hosts -o StrictHostKeyChecking=accept-new`.
- [ ] **Step 4: Run** `make lab-inspect && uv run pytest tests/lab/test_inspect.py tests/gd/test_mission_lab.py -q` — Expected: pass.
- [ ] **Step 5: Commit** `feat(lab): forced-command inspect user for read-only lab state`.

---

### Task 4: Mission app and Postgres endpoints

**Files:**
- Create: `gd/mission/__init__.py`, `gd/mission/__main__.py`, `gd/mission/app.py`, `gd/mission/queries.py`
- Modify: `pyproject.toml` (`starlette==1.10.0`, `uvicorn==0.55.0`), `uv.lock`
- Test: `tests/gd/test_mission_api.py`

**Interfaces:**
- Consumes: Task 1 (`mission_dsn`, `FRESH_SQL`, `agent_steps.prompt`), Task 3 (`LabInspector`, `LabUnavailable`).
- Produces: `create_app(settings: Settings, lab: LabInspector | None = None, wazuh: WazuhConnector | None = None, runs_dir: Path | None = None) -> Starlette`. Queries in `queries.py`, each `(conn, ...) -> dict | list`:
  - `scoreboard_db(conn) -> {"alerts_1h", "open_cases", "queue": {"pending","running","dead"}, "audit_ok": bool, "audit_broken_at": int|None}`
  - `stream(conn, after: int | None, limit: int = 50) -> list[{id,time,severity_id,title,observer,container,injection_flags}]` (newest first)
  - `cases(conn) -> list[{id,title,severity_id,verdict,summary,n,fresh,entities,last_seen}]` (open, `last_seen DESC`)
  - `case(conn, case_id: int, max_alerts: int = 200) -> dict | None` (§6 drawer fields; `alerts` newest-first capped, `total`, `cited` from latest ok step output, `runs` = `[{id,created_at,status,input_tokens,output_tokens,error,has_prompt}]`)
  - `step_prompt(conn, step_id: int) -> str | None`
  - `attack_paths(conn, ip_to_node: dict[str, str], now: datetime, window_s: int = 900) -> list[{src,dst,count}]` (alerts in window whose `finding->>'src_ip'` maps to node A and that have an `asset` entity naming node B ≠ A)
- Routes: `GET /api/scoreboard`, `/api/stream?after=`, `/api/cases`, `/api/case/{id:int}`, `/api/step/{id:int}/prompt`, `/api/paths`, plus static files at `/` from `gd/mission/static/`. Each request opens a `gd_mission` connection (`application_name='gd-mission'`) and closes it.

- [ ] **Step 1: Write failing tests** with `starlette.testclient.TestClient`, seeded via existing helpers (`ingest_findings`, `triage_case`, `FakeLLM`):

```python
def test_only_get(client):
    for path in ["/api/cases", "/api/case/1", "/api/scoreboard", "/"]:
        for m in ("post", "put", "delete", "patch"):
            assert getattr(client, m)(path).status_code == 405, (m, path)

def test_cases_and_drawer(client, seeded):           # seeded: 2 dvwa alerts triaged malicious + 1 newer
    c = client.get("/api/cases").json()[0]
    assert (c["verdict"], c["fresh"]) == ("malicious", 1)
    d = client.get(f"/api/case/{c['id']}").json()
    assert d["cited"] == seeded.cited and d["runs"][0]["has_prompt"] and "prompt" not in d["runs"][0]
    assert client.get(f"/api/step/{d['runs'][0]['id']}/prompt").json()["prompt"].startswith("Case ")

def test_api_returns_hostile_text_verbatim(client, conn, settings):
    evil = '<img src=x onerror=alert(1)></script>‮'
    ingest_findings(conn, [(falco("gd-dvwa", title=evil), {})], settings)
    assert client.get("/api/stream").json()[0]["title"] == evil

def test_case_caps_alerts(client, conn, settings):   # 250 alerts in one case
    d = client.get("/api/case/1").json()
    assert len(d["alerts"]) == 200 and d["total"] == 250

def test_empty_store(client):
    assert client.get("/api/cases").json() == [] and client.get("/api/stream").json() == []
    assert client.get("/api/scoreboard").json()["open_cases"] == 0

def test_db_down_is_502_not_crash(settings):
    bad = settings.model_copy(update={"mission_dsn": settings.mission_dsn.replace("5433", "1")})
    r = TestClient(create_app(bad)).get("/api/cases")
    assert r.status_code == 502 and r.json()["error"]

def test_paths_from_src_ip(conn, settings):          # kali IP -> dvwa asset, inside window
    assert attack_paths(conn, {"172.18.0.9": "gd-kali", "172.19.0.5": "gd-dvwa"}, now=T0 + timedelta(minutes=1)) \
        == [{"src": "gd-kali", "dst": "gd-dvwa", "count": 1}]

def test_unknown_case_404(client):
    assert client.get("/api/case/999").status_code == 404
```

- [ ] **Step 2: Run** `uv run pytest tests/gd/test_mission_api.py -q` — Expected: FAIL (module missing).
- [ ] **Step 3: Implement** app, queries and `__main__` (`uvicorn.run(create_app(load_settings(), LabInspector(), WazuhConnector(...gd_reader...)), host="127.0.0.1", port=8900)`). `/api/paths` uses `lab.ips()`; `LabUnavailable` → 502. Error handler maps any exception in a route to the 502 JSON shape.
- [ ] **Step 4: Run** `uv run pytest tests/gd -q` — Expected: all pass.
- [ ] **Step 5: Commit** `feat(m2.5): mission control API over the store`.

---

### Task 5: Nodes, coverage and full scoreboard

**Files:**
- Modify: `gd/mission/app.py`, `gd/mission/queries.py`
- Test: `tests/gd/test_mission_api.py` (unit with fakes), `tests/lab/test_mission_live.py` (`lab` marker)

**Interfaces:**
- Consumes: Task 2 (`s1.*`, `WazuhConnector.search`), Task 3 (`LabInspector`).
- Produces: `GET /api/nodes` → `[{name, zone: "attacker"|"dmz"|"internal", state, status, alerts_15m}]` for the 8 lab nodes (zone membership as in the spike's `NODES`, moved to `gd/mission/lab.py` as `NODES`); `GET /api/coverage` → `{"run": "<ts>"|None, "steps": [{name, technique, host, start, detected, ttd_s, ttt_s}], "caught": int, "total": int, "median_ttd_s", "median_ttt_s"}` where `ttt_s` = step start → `created_at` of the first `ok` triage step on a case containing an alert whose `uid` is the matched Wazuh doc `_id` (search must return `_id`; extend `search` to include it as `"_id"` in each dict). `/api/scoreboard` merges `scoreboard_db` with `caught,total,median_ttd_s,median_ttt_s,run`. Coverage result cached 15 s.

- [ ] **Step 1: Write failing tests.**

```python
def test_coverage_without_runs(client_no_runs):
    assert client_no_runs.get("/api/coverage").json() == {"run": None, "steps": [], "caught": 0, "total": 0,
                                                         "median_ttd_s": None, "median_ttt_s": None}

def test_coverage_scores_latest_run(client_with_fake_run):   # tmp runs dir, fake wazuh: step 1 found at +4s
    j = client_with_fake_run.get("/api/coverage").json()
    assert (j["caught"], j["total"], j["steps"][0]["ttd_s"]) == (1, 6, 4.0)

def test_lab_unreachable_is_502(client_bad_lab):
    r = client_bad_lab.get("/api/nodes")
    assert r.status_code == 502 and r.json()["error"] == "LabUnavailable"
    assert client_bad_lab.get("/api/cases").status_code == 200   # others unaffected

# tests/lab/test_mission_live.py
def test_live_nodes_and_coverage():
    app = TestClient(create_app(load_settings(), LabInspector(), reader_connector()))
    assert {n["name"] for n in app.get("/api/nodes").json() if n["state"] == "running"} >= {"gd-kali", "gd-dvwa"}
    assert app.get("/api/coverage").json()["total"] == 6
```

- [ ] **Step 2: Run** — Expected: FAIL (routes missing).
- [ ] **Step 3: Implement** routes; `alerts_15m` per node from the store (asset entities and observer).
- [ ] **Step 4: Run** `uv run pytest tests/gd -q && uv run pytest tests/lab/test_mission_live.py -q` — Expected: pass.
- [ ] **Step 5: Commit** `feat(m2.5): lab nodes and S1 coverage endpoints`.

---

### Task 6: War-room frontend

**Files:**
- Create: `gd/mission/static/index.html`, `gd/mission/static/app.js`, `gd/mission/static/style.css`
- Test: `tests/gd/test_mission_static.py`

**Interfaces:**
- Consumes: Task 4–5 endpoints exactly as their Produces blocks define.
- Produces: the page. Layout: scoreboard strip (alerts 1h, open cases, S1 caught x/y, median time to detect, median time to triage, queue pending/running/dead, audit chain ✓/✗); three columns (map, stream, cases); bottom strip (S1 step timeline + ATT&CK tiles). Drawer per design §6, opened by clicking a case card, closed by Esc / backdrop; prompt loaded on demand from `/api/step/{id}/prompt` into a `<pre>` via `textContent`.

- [ ] **Step 1: Write failing tests** (static checks, run without a browser):

```python
JS = (STATIC / "app.js").read_text()

def test_app_js_never_puts_data_in_innerhtml():
    # innerHTML only with string literals / templates built from esc(...) calls; no raw ${x} of data
    for m in re.finditer(r"innerHTML\s*=\s*(.+)", JS):
        assert not re.search(r"\$\{(?!esc\()", m.group(1)), m.group(0)

def test_no_remote_assets():
    for f in STATIC.iterdir():
        assert not re.search(r"https?://", f.read_text()), f.name

def test_reduced_motion_respected():
    assert "prefers-reduced-motion" in (STATIC / "style.css").read_text()

def test_index_served(client):
    r = client.get("/")
    assert r.status_code == 200 and "MISSION CONTROL" in r.text
```

- [ ] **Step 2: Run** `uv run pytest tests/gd/test_mission_static.py -q` — Expected: FAIL (files missing).
- [ ] **Step 3: Implement** the page in the war-room style (mockup A in `.superpowers/brainstorm/*/content/visual-style.html` and drawer mockup A in `case-drilldown.html` are the visual reference). Poll every 2.5 s; `/api/stream?after=<last id>` appends; panels track "updated Ns ago" and grey out with the error text on failure. Map: hand-placed SVG coordinates per zone (attacker left, dmz middle, internal right), glow by state (red = alerts_15m > 0, cyan = running, grey = not running), animated dashed red edges from `/api/paths`.
- [ ] **Step 4: Run** tests, then `uv run python -m gd.mission` with the lab up and look at it in a browser: every panel fills, drawer opens/closes, prompt shows. Expected: no console errors.
- [ ] **Step 5: Commit** `feat(m2.5): war-room mission control UI`.

---

### Task 7: Replace spike, docs, acceptance

**Files:**
- Delete: `mission/` (spike)
- Modify: `Makefile` (`mission: uv run python -m gd.mission`), `README.md` (M2.5 section: `make lab-inspect` once, `make mission`, URL), `docs/superpowers/specs/2026-12-03-golden-dome-design.md` (§7.4 → reference v0 design, drop "per the existing mockup"; §10 add M2.5 row, M5 = "Mission control polish + full 10-minute demo")
- Test: `tests/lab/test_mission_live.py` (add acceptance test)

- [ ] **Step 1: Write the failing acceptance test** (`slow`, `lab`, `llm`, own DB `gd_s1_test` via monkeypatch like `test_m2_s1`): run orchestrator + S1, then poll the app until `/api/cases` holds cases naming gd-dvwa/gd-ssh with verdicts, `/api/paths` contains an edge into gd-dvwa, and `/api/coverage` reports `caught == total` with `median_ttt_s` not None. Timeout 10 min.
- [ ] **Step 2: Run** `uv run pytest tests/lab/test_mission_live.py -q -m slow` — Expected: FAIL until docs/Makefile wiring is done only if it depends on them; otherwise PASS confirms Tasks 1–6 end to end (record which).
- [ ] **Step 3: Delete the spike, update Makefile/README/spec.**
- [ ] **Step 4: Run** `uv run pytest tests -m "not slow" -q` — Expected: all pass. Manual: `make mission`, run `make s1` in another terminal, watch it live.
- [ ] **Step 5: Commit** `feat(m2.5): mission control replaces spike; spec phases updated`.
