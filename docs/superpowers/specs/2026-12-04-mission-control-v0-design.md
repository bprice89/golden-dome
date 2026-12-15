# Mission Control v0 (M2.5) — Design

Date: 2026-12-04. Parent spec: `2026-12-03-golden-dome-design.md` (§7.4 Mission control UI, §10 Phases, §11 Hardening).

## 1. Intent

The owner wants to **see what Golden Dome is doing while it runs**: alerts arriving, cases opening, the local model's triage verdicts, and when something goes wrong (rejected runs, dead jobs, stale verdicts). Today the only views are `gd cases` in a terminal and Wazuh's dashboard. This milestone moves the UI forward from M5 so every later milestone (M3 investigate, M4 respond) is visible as it lands.

It must **look awesome**: this is also the demo surface (spec §2 goal 5, the "10-minute demo").

Primary use: watching live during an attack run (S1). Secondary: digging into one case to debug the agents.

## 2. Goals

1. One live screen, "war room" style (owner's pick, mockup A in `.superpowers/brainstorm/`, described in §6), updating every 2–3 s.
2. Click a case → slide-over drawer with everything about that case and its triage runs, including the exact prompt the model saw.
3. Replace the `mission/` throwaway spike; keep its useful panels (S1 timeline, ATT&CK coverage, node states).
4. Read-only end to end: the UI can't change Golden Dome, the lab, or Wazuh. (Superseded 2026-12-15: closing a case is allowed; see Amendment.)

## 3. Non-goals

- Approve/deny buttons, auth, multi-user (M4 adds approvals behind the policy gate).
- Investigation output panes (M3 adds them to the drawer).
- Historical analytics, search, filtering beyond what's listed here.
- Mobile layout. Target: one laptop/desktop screen, 1440×900 and up.

## 4. Anti-goals (failure even if it "works")

- Any write path: a POST endpoint, a DB role with more than SELECT, Wazuh admin credentials in the process.
- Rendering alert or model text as HTML. Log text is attacker-controlled (spec §11); every string is inserted as text.
- Pretty but lying: a panel that shows stale or fake data without saying so. On backend error a panel shows the error, never old numbers dressed as live.
- Listening on anything but 127.0.0.1.

## 5. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| 1 | Grow the spike: stdlib `http.server` + vanilla JS polling | Zero deps; hand-rolled routing, CSRF and auth get risky at M4. |
| **2** | **Starlette on uvicorn (pinned) + vanilla JS/CSS/SVG, polling** | **One small, well-tested dependency; standard security pieces ready for M4; no frontend build. Picked by owner.** |
| 3 | React/Vite SPA | Best for heavy interactive graphs; adds Node toolchain, build step and supply-chain surface. Overkill for a solo lab. |

Polling (not websockets/SSE) for v0; switching to SSE later is contained in the client fetch loop.

## 6. What the owner decided

- **Approach 2** (Starlette + vanilla JS).
- **Visual style: "War room"** — deep navy radial background, neon cyan accents, glowing red for malicious/attack, amber for suspicious, KPI numbers with glow, animated dashed attack paths on the node map.
- **Layout:** scoreboard strip on top; three columns below: lab network map (left), live alert stream (middle), cases (right).
- **Case drill-down: slide-over drawer** (~60% width) over the live screen, which keeps updating behind it. Esc / click-outside closes. Drawer contents, top to bottom:
  - header: case id, title, verdict badge, alert count, time span, entities, model name;
  - triage suggestion: severity, summary, reasons;
  - timeline strip of the case's alerts, alerts the latest ok run cited glow red;
  - alert list (cited ones highlighted; injection-flag badge where `injection_flags` is non-empty);
  - triage runs: time, status (ok / rejected / budget_exceeded), tokens in+out, rejection reason;
  - "Prompt the model saw" (collapsible, monospace, scrollable) for the selected run.
- **Local model stays** (qwen3:8b via Ollama), shown by name; nothing in the UI assumes a specific model.
- **S1 numbers describe the latest S1 run only**, scored with that run's exact markers from `runs/S1/<ts>/steps.jsonl` against `scenarios/S1/expected.yaml` (same matching as `tests/lab/test_s1.py`). No rolling windows, no dropped markers. Per step, two timings:
  - **time to detect** = step start (from steps.jsonl) → first matching Wazuh doc;
  - **time to triage** = step start → first `ok` triage step on the case containing that alert (blank until it exists).
  Scoreboard shows steps caught / total and the median of each timing. If no run exists, the strip says so.
- **Lab access is locked down:** the UI must not hold root over the lab VM. A wrapper installed in the VM (`/usr/local/bin/gd-lab-inspect`) runs only `docker ps -a --format …` and `docker network inspect <lab network> --format …`. The Lima default user has unrestricted sudo, so the UI does not use it: a dedicated VM user `gd-inspect` (no docker group, no shell access) may `sudo` only that wrapper, and the UI reaches it over Lima's local SSH port with a key whose `authorized_keys` entry is `restrict,command="…gd-lab-inspect $SSH_ORIGINAL_COMMAND"`. A lab test proves other subcommands, arguments, and shell commands are refused.

## 7. Builder's design (my calls; owner can override)

### 7.1 Placement and run
- New package `gd/mission/` (app, queries, static assets). Delete `mission/` spike and its `make mission` target; new `make mission` runs `uv run python -m gd.mission`. Port **8900**, bind 127.0.0.1 (same as spike).
- Starlette and uvicorn pinned to exact versions in `pyproject.toml` (no `:latest`-style ranges).

### 7.2 Read-only data access
- **Postgres:** new migration creates role `gd_mission` with `LOGIN` and `SELECT` only on the gd tables (and default privileges for future tables); password `GD_MISSION_PASSWORD` in `.env` (+ `.env.example`). The app connects as `gd_mission` with `default_transaction_read_only = on` as a second guard.
- **Wazuh:** use `gd_reader` (read-only, already exists) via `gd.connectors` settings — never the admin creds the spike used.
- **Lab node state:** via the `gd-lab-inspect` wrapper (§6), cached 4 s; network membership/IPs cached 60 s. Wrapper and sudoers rule are installed by `lab/provision/` (idempotent, part of `make sensors-up` or a new provision step).
- **Endpoints:** GET only. Starlette app exposes no other methods; a test asserts POST/PUT/DELETE return 405 on every route. (Except the close route; see Amendment.)

### 7.3 Endpoints (JSON)
| Path | Source | Content |
|---|---|---|
| `/api/scoreboard` | Postgres + run files | alerts last 1h (store), open cases, latest S1 run: steps caught / total and median time to detect / to triage (from `/api/coverage`), audit chain ok/broken, queue: pending / running / dead |
| `/api/stream?after=<alert_id>` | Postgres | newest alerts (max 50), id, time, severity_id, title, observer, container, injection_flags |
| `/api/cases` | Postgres | open cases ordered by last_seen: id, title, severity, verdict, summary, alert count, entities, "+N new" (same FRESH rule as `gd/cli.py`) |
| `/api/case/{id}` | Postgres | drawer data (§6), runs list with prompt **omitted** |
| `/api/step/{id}/prompt` | Postgres | stored prompt text for one agent step |
| `/api/nodes` | docker ps + Postgres | each lab node: state, alerts in last 15 min, network membership |
| `/api/paths` | Postgres | attack edges in last 15 min: (src node, dst node, count) from alerts whose src_ip maps to a lab node and whose subject asset is another node |
| `/api/coverage` | run files + Wazuh (`gd_reader`) + Postgres | latest S1 run: per step technique, host, start, detected (exact-marker match), time to detect, time to triage; ATT&CK tiles lit from these steps |

Node ↔ IP mapping: `gd-lab-inspect net <name>` per lab network, cached 60 s. S1 matching code is shared with `tests/lab/test_s1.py` (move `_build_query` into an importable module rather than duplicating it).

### 7.4 Prompt storage (pipeline change)
`agent_steps` gains a `prompt text` column (new migration). `triage_case` stores the exact user prompt it sent (system prompt is versioned by `prompt_version`, not stored per row). Old rows show "not recorded".

### 7.5 Frontend
- `index.html`, `app.js`, `style.css`; no framework, no build, no CDN (everything served locally).
- All dynamic text set via `textContent` / an `esc()` helper; no `innerHTML` with data. A unit test feeds `<script>`/`<img onerror>` payloads through `/api/stream` and `/api/case` and asserts the JSON is unchanged (escaping is the client's job) — plus a lint-style test that `app.js` never assigns data to `innerHTML` without `esc()`.
- Node map: inline SVG, fixed hand-placed coordinates per network zone (attacker / dmz / internal), nodes glow by state; `/api/paths` edges drawn as animated dashed red lines.
- Bottom strip below the three columns: S1 step timeline + ATT&CK technique tiles (from `/api/coverage`).
- New stream rows slide in; new cases pulse once. Animations respect `prefers-reduced-motion`.
- Each panel shows "updated Ns ago"; if its fetch fails it shows the error in place and greys out (anti-goal: no stale-as-live).

### 7.6 Tests
- Unit (no lab): every endpoint against seeded `gd_test` data; role is SELECT-only (INSERT as `gd_mission` fails); non-GET returns 405; FRESH matches CLI; `/api/paths` from seeded alerts.
- Lab (marked `lab`): `/api/nodes` lists running lab containers; `/api/coverage` scores the latest S1 run with every step detected; `gd-lab-inspect` refuses other subcommands/args, and the VM user cannot `sudo` anything else.
- Manual acceptance: run S1 with `make mission` open; cases, verdicts and attack paths appear within ~30 s of the alerts.

## 8. Success criteria

1. During an S1 run, the owner sees within ~30 s: alerts streaming, the gd-dvwa and gd-ssh cases opening, verdicts arriving, kali→dvwa→ssh paths lighting up.
2. Clicking a case shows why the model said what it said, including the prompt.
3. Rejected and dead work is visible without opening a terminal.
4. No write path exists (tests prove it). (Superseded 2026-12-15: one guarded close route; see Amendment.)

## 9. Spec updates in the same branch

- §10 phase table: insert **M2.5 Mission control v0** (this doc) before M3; M5 becomes "Mission control polish + full 10-minute demo".
- §7.4 drops "per the existing mockup" (no mockup is in the repo); references this doc.

## 10. Left to the builder

Exact pixel layout, colors within the war-room palette, animation timing, polling interval (2–3 s), component structure inside `gd/mission/`, query shapes.

## Amendment (2026-12-15): closing a case from the board

One write route: `POST /api/case/{id}/close` with `{"reason": "..."}` (1-500 chars). Every read still uses
the SELECT-only `gd_mission` role; this handler alone opens a connection as the core role and calls
`gd.cases.close_case` (grouping lock, audited as actor `mission-control`). Guards, same as the attack
console: TrustedHost (127.0.0.1/localhost), a custom `X-GD-Action: 1` header (forces a CORS preflight the
app never answers) and an `Origin` of the page itself. Cost: the mission process now holds core-role
credentials, so a bug in that one handler could write; reads cannot.
