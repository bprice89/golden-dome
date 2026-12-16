# Agent Lanes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A board-wide mission control panel with one lane per agent (triage, investigate, respond).

**Architecture:** One read-only query `queries.agent_lanes` over `jobs`, `agent_steps`, `actions` and `alerts`,
served at `GET /api/agents` via the existing `@route` helper (read-only `gd_mission` role). The bottom strip
becomes two tabs; the Agents tab renders lanes with `el()` text nodes, polled by the existing `every()` loop.

**Tech Stack:** Python 3.13, psycopg 3, Starlette, Postgres; plain JS (no framework).

**Spec:** `docs/superpowers/specs/2026-12-16-agent-lanes-design.md`

## Global Constraints

- Read-only: GET only; no new tables or columns.
- Re-render only on change (`changed()`); no animation.
- Agents and job kinds: exactly `triage`, `investigate`, `respond` (no `memory_embed` lane).
- Up to 5 items per lane.
- Red statuses: `rejected`, `budget_exceeded`, `error`.
- Tabs: **Agents** (default) and **S1 attack run**; last pick in `localStorage` key `gd.bottomTab`.
- All API text into the DOM as text nodes (existing `test_mission_static.py` rules).

## Review Focus

1. Empty store: three lanes, zero counts, no items; UI shows "idle", not an error.
2. A failed step with `output` null or without `error`: item still renders, `error` is null, no 500.
3. More than 5 candidates: running jobs and waiting actions are kept ahead of old steps.
4. `dead` and `done` jobs never count as running or pending.
5. Hostile text in `error` / action `target` comes back verbatim from the API and is rendered as text.

---

### Task 1: `agent_lanes` query and `GET /api/agents`

**Files:**
- Modify: `gd/mission/queries.py` (add `agent_lanes`, `AGENTS`)
- Modify: `gd/mission/app.py` (add route after `/api/cases`)
- Test: `tests/gd/test_mission_api.py`

**Interfaces:**
- Produces: `AGENTS = ("triage", "investigate", "respond")` and
  `agent_lanes(conn: psycopg.Connection, limit: int = 5) -> list[dict]` in `gd/mission/queries.py`.
  Returns one dict per agent in `AGENTS` order:
  `{"agent": str, "pending": int, "running": int, "tokens_1h": int, "items": list[dict]}`.
  Item shapes (`kind` discriminates):
  - `{"kind": "action", "id", "case_id", "status": "proposed", "label": "<action kind> <target>", "at"}` (respond lane only, status `proposed`)
  - `{"kind": "job", "id", "case_id", "status": "running", "at"}` (jobs with status `running`)
  - `{"kind": "step", "id", "case_id", "status", "verdict", "tokens", "at", "injected": bool, "error"}`
  Order within a lane: actions (oldest first), running jobs (oldest first), steps (newest first); then cut to `limit`.
  `verdict`: triage `output->>'verdict'`; investigate `output->'note'->>'verdict'`; respond
  `"<n> proposed"` from `jsonb_array_length(output->'action_ids')`, else null.
  `tokens` = `input_tokens + output_tokens`. `injected` = any alert in `input_alert_ids` with non-empty
  `injection_flags`. `error` = `output->>'error'`.
  `pending` / `running` = count of `jobs` with that status and `kind = agent`.
  `tokens_1h` = sum of tokens over that agent's `agent_steps` with `created_at > now() - interval '1 hour'`.
- Produces: `GET /api/agents` -> JSON list above.

- [ ] **Step 1: Write the failing tests** (in `tests/gd/test_mission_api.py`; seed with `seeded` + direct SQL)

```python
def test_agents_empty_store(client):
    lanes = client.get("/api/agents").json()
    assert [l["agent"] for l in lanes] == ["triage", "investigate", "respond"]
    assert all(l["pending"] == l["running"] == l["tokens_1h"] == 0 and l["items"] == [] for l in lanes)


def test_agents_lanes(client, conn, seeded):
    # seeded: one ok triage step (verdict malicious) on case 1, plus a pending triage job from the 3rd alert.
    conn.execute("UPDATE alerts SET injection_flags = '{ignore_previous}' WHERE id = %s", (seeded[0],))
    conn.execute("INSERT INTO jobs (kind, case_id, status) VALUES ('investigate', 1, 'running'), "
                 "('respond', 1, 'dead')")
    conn.execute("INSERT INTO agent_steps (case_id, agent, status, output) VALUES "
                 "(1, 'respond', 'rejected', NULL), (1, 'respond', 'error', '{\"error\": \"<b>boom</b>\"}')")
    conn.execute("INSERT INTO actions (case_id, kind, target, rationale, proposed_by, status) VALUES "
                 "(1, 'isolate_container', 'gd-dvwa<script>', 'r', 'agent', 'proposed'), "
                 "(1, 'block_ip', '10.0.0.9', 'r', 'agent', 'executed')")
    conn.commit()
    t, i, r = client.get("/api/agents").json()
    step = next(x for x in t["items"] if x["kind"] == "step")
    assert (step["case_id"], step["status"], step["verdict"], step["injected"]) == (1, "ok", "malicious", True)
    want = conn.execute("SELECT count(*) AS n FROM jobs WHERE kind = 'triage' AND status = 'pending'").fetchone()["n"]
    assert t["pending"] == want and t["tokens_1h"] == step["tokens"]
    assert i["running"] == 1 and i["items"][0] == {**i["items"][0], "kind": "job", "case_id": 1}
    assert r["running"] == 0 and r["pending"] == 0                      # dead job not counted
    assert r["items"][0]["kind"] == "action" and r["items"][0]["label"] == "isolate_container gd-dvwa<script>"
    assert [x["status"] for x in r["items"][1:]] == ["error", "rejected"]  # newest first
    assert r["items"][1]["error"] == "<b>boom</b>" and r["items"][2]["error"] is None


def test_agents_caps_and_keeps_live_items_first(client, conn, seeded):
    for _ in range(6):
        conn.execute("INSERT INTO agent_steps (case_id, agent, status) VALUES (1, 'investigate', 'ok')")
    conn.execute("INSERT INTO jobs (kind, case_id, status) VALUES ('investigate', 1, 'running')")
    conn.commit()
    items = client.get("/api/agents").json()[1]["items"]
    assert len(items) == 5 and items[0]["kind"] == "job"
```

Also add `"/api/agents"` to the path list in `test_only_get`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `uv run pytest tests/gd/test_mission_api.py -k "agents or only_get" -v`
Expected: FAIL (404 on `/api/agents`).

- [ ] **Step 3: Implement `agent_lanes` in `gd/mission/queries.py` and the route in `gd/mission/app.py`**

One query per lane part is fine (3 agents x 4 small queries); per-agent `LIMIT %s` on each part, merge in
Python in the order above, slice to `limit`. Route mirrors `/api/cases`: `with db() as c: return _json(queries.agent_lanes(c))`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `uv run pytest tests/gd/test_mission_api.py -v`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add gd/mission/queries.py gd/mission/app.py tests/gd/test_mission_api.py
git commit -m "feat(mission): agent lanes API"
```

### Task 2: Bottom tabs and lane rendering

**Files:**
- Modify: `gd/mission/static/index.html` (bottom section: tab bar, `#agents` container, wrap S1 content)
- Modify: `gd/mission/static/app.js` (tabs, `renderAgents`, polling)
- Modify: `gd/mission/static/style.css` (tabs, lanes, red/⚠ states)
- Test: `tests/gd/test_mission_static.py`

**Interfaces:**
- Consumes: `GET /api/agents` (Task 1 shape).
- Produces: `index.html` ids: `tab-agents`, `tab-s1` (buttons), `p-agents` (panel, `data-name="agents"`),
  `agents` (lane container); existing `p-s1` stays as the S1 panel. JS: `renderAgents(lanes)`, `showTab(name)`
  with `name` in `"agents" | "s1"`.

- [ ] **Step 1: Write the failing static test**

```python
def test_bottom_tabs_and_agents_panel():
    html = (STATIC / "index.html").read_text()
    for id_ in ("tab-agents", "tab-s1", "p-agents", "agents", "p-s1"):
        assert f'id="{id_}"' in html, id_
    js = _js()
    assert '"/api/agents"' in js and "renderAgents" in js and "gd.bottomTab" in js
```

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest tests/gd/test_mission_static.py -v`
Expected: new test FAILS; existing ones pass.

- [ ] **Step 3: Implement**

- Tabs: two buttons; `showTab` toggles `hidden` on `p-agents` / `p-s1`, sets `aria-selected`, saves to
  `localStorage["gd.bottomTab"]`; default `"agents"`; unknown stored value falls back to `"agents"`.
  Both panels keep polling (S1 KPIs in the scoreboard depend on coverage data).
- Polling: `every(() => load("p-agents", "/api/agents", renderAgents))`; `renderAgents` returns early on
  `!changed("p-agents", lanes)`.
- Lane row: name, `pending / running`, `tokens_1h` (format `2.1k tok`), then items, or `idle` when empty.
- Item text: action `○ case N · <label> · waiting for you`; job `◐ case N · running`; step
  `● case N · <verdict or status> · <tokens> tok · <ago(at)>`, with ` · <error>` when present.
  Class `bad` for red statuses; a `⚠ injected text in input` span when `injected`.
- Click on an item calls `openCase(case_id)` (add the listener in JS, never an `on*` attribute).

- [ ] **Step 4: Run tests and check in the real board**

Run: `uv run pytest tests/gd/test_mission_static.py tests/gd/test_mission_api.py -v` -> all PASS.
Then start mission control (`make mission`) and load the board: Agents tab shows three lanes; switch to S1
and reload: S1 stays selected; click an item: case drawer opens.

- [ ] **Step 5: Commit**

```bash
git add gd/mission/static/index.html gd/mission/static/app.js gd/mission/static/style.css tests/gd/test_mission_static.py
git commit -m "feat(mission): agent lanes tab on the board"
```
