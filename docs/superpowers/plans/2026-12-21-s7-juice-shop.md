# S7 Juice Shop Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Load a pinned ET Open web ruleset into the lab's Suricata, attack Juice Shop with 7 scripted web attacks, and score which ones the lab catches.

**Architecture:** Rules are fetched once on the host and committed; provisioning copies them (no `suricata-update`). `scenarios/S7/run.sh` follows S6's `step()` pattern from gd-kali. Scoring reuses `s1.score` via a thin `gd/scenarios/s7.py` and plugs into `gd score-live`.

**Tech Stack:** bash, Suricata 7.0.3 (apt), Wazuh, Python 3 (uv, pytest), Juice Shop 20.5.0.

**Spec:** `docs/superpowers/specs/2026-12-21-s7-juice-shop-design.md`

## Global Constraints

- ET source: `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz`; files kept: `emerging-web_server`, `emerging-web_specific_apps`, `emerging-sql`, `emerging-exploit`, `emerging-attack_response`, `emerging-scan`, `emerging-user_agents` (`.rules`).
- No rule written for our attack strings; ET tuning = disabling SIDs only, each with a reason in `disable.txt`.
- No runtime download; provisioning never runs `suricata-update`.
- `contain: []` for S7 (containment not scored; spec finding).
- Every live step (sensor reprovision, noise soak, S7 run) needs the user's go-ahead first.
- Depends on PR #30 (`gd/scenarios/score_live.py`): branch from main after it merges.

## Review Focus

1. `disable.txt` lists a SID that isn't in any file → provisioning should fail loudly, not silently keep the rule. (Task 1 test.)
2. A SID in `disable.txt` that also appears as a substring of another SID (e.g. `2001` vs `20011`) → only the exact SID is disabled. (Task 1 test.)
3. run.sh with gd-juice down → exit non-zero before any step, so score-live reports an error, not 0/7. (Task 3: preflight `curl` check, same shape as S6's `nc -z`.)
4. A step whose request fails (Juice 500) still writes its steps.jsonl line (S6's `step()` already does `|| true`). (Task 3, reuse.)
5. Marker vs tool-chosen URLs: nmap/sqlmap steps match by IPs + window, never by marker. (Task 3 expected.yaml test.)

---

### Task 1: Vendor ET Open web rules and load them

**Files:**
- Create: `lab/sensors/suricata/fetch-et.sh`, `lab/sensors/suricata/et/*.rules` (generated), `lab/sensors/suricata/et/SOURCE`, `lab/sensors/suricata/disable.txt`, `lab/sensors/suricata/apply-disable.py`
- Modify: `lab/sensors/suricata/suricata.yaml:77-78` (`rule-files`), `lab/provision/sensors.sh:72-76`
- Test: `tests/gd/test_suricata_rules.py`

**Interfaces:**
- Produces: `apply-disable.py <rules_in_dir> <disable.txt> <out_dir>`; exit 1 naming any SID not found. `disable.txt` lines: `<sid>  # reason`, blank/`#` lines ignored.

- [ ] **Step 1: Write failing tests** in `tests/gd/test_suricata_rules.py`:
  - `test_yaml_loads_each_et_file`: every file in the Global Constraints list is in `suricata.yaml` `rule-files` as `et/<name>.rules` and exists in `lab/sensors/suricata/et/`; `local.rules` still listed.
  - `test_source_pins_sha256`: `et/SOURCE` has a line `sha256 <64 hex>` and the URL above.
  - `test_disable_comments_exact_sid` (tmp files): rules with `sid:2001;` and `sid:20011;`, disable `2001` → only the first line starts with `# `.
  - `test_disable_unknown_sid_fails`: disable `999` → exit code 1, message names `999`.
- [ ] **Step 2: Run** `uv run pytest tests/gd/test_suricata_rules.py -q` → FAIL (files missing).
- [ ] **Step 3: Implement** `fetch-et.sh` (curl to a temp dir, `sha256sum`, extract only the listed files into `et/`, write `SOURCE` with URL, sha256, UTC date) and `apply-disable.py` (regex `\bsid:<n>;`). Run `bash lab/sensors/suricata/fetch-et.sh` once on the host. Add the files to `rule-files` as `et/<name>.rules`. In `sensors.sh`: copy `et/` through `apply-disable.py` into `/etc/suricata/rules/et/`, keep `suricata -T`.
- [ ] **Step 4: Run** the tests → PASS. `bash -n lab/provision/sensors.sh` → no output.
- [ ] **Step 5: Ask the user, then reprovision sensors** (`make sensors-up`). Check: `limactl shell gd-lab -- sudo suricata -T -c /etc/suricata/suricata.yaml` exits 0; `tests/lab/test_sensors.py::test_suricata_selftest_signature` passes.
- [ ] **Step 6: Commit** (pr-reviewer on the diff first).

### Task 2: Noise soak (live, ask first)

**Files:** Modify: `lab/sensors/suricata/disable.txt`

- [ ] **Step 1: Ask the user.** Then with the orchestrator running and no attacks, wait 30 min.
- [ ] **Step 2: Count**: Suricata alerts in `wazuh-alerts-*` (location `/var/log/suricata/eve.json`, last 30 min) grouped by `data.alert.signature_id`; and cases opened in the window (`gd cases`).
- [ ] **Step 3:** If more than 5 cases opened from idle traffic, add the top SIDs to `disable.txt` with the reason (e.g. `2013504  # fires on apt from the VM, idle soak 2026-12-xx`), reprovision, repeat once. Close the idle cases (`gd close <id> --reason "S7 noise soak"`).
- [ ] **Step 4: Commit** `disable.txt` (even if empty: note the soak result in the commit message).

### Task 3: S7 scenario (run.sh, expected.yaml, scoring)

**Files:**
- Create: `scenarios/S7/run.sh`, `scenarios/S7/expected.yaml`, `gd/scenarios/s7.py`
- Modify: `lab/compose/lab.yml` (gd-juice `environment: NODE_CONFIG: '{"challenges":{"safetyMode":"disabled"}}'`), `gd/cli.py` (`_BOXES["S7"]`, `s7-score` parser), `gd/scenarios/score_live.py` (`SCENARIOS["S7"]`), `Makefile` (`s7:` target), `scenarios/S3/regression` untouched
- Test: `tests/gd/test_s7_scenario.py`

**Interfaces:**
- Consumes: `s1.score(steps, expected, search, subs=...)`, `score_live.Scen(runs_dir, expected, subs, script)`.
- Produces: `s7.RUNS_DIR = ROOT/"runs"/"S7"`, `s7.load_expected() -> dict`, `s7.load_ips(run: Path) -> dict` returning `{"kali_ip": ..., "juice_ip": ...}` from files `kali_ip`, `juice_ip` that run.sh writes (empty string if missing).

Steps, in order (names are the contract between run.sh and expected.yaml): `recon`, `sqli_login`, `sqli_dump`, `jwt_none`, `nosql_tamper`, `ssrf`, `xxe_read`. All `host: gd-juice`. Techniques per the spec table.

- [ ] **Step 1: Write failing tests** in `tests/gd/test_s7_scenario.py`:
  - `test_expected_step_names`: `[s["name"] for s in s7.load_expected()["steps"]] == [the 7 names]` and `load_expected()["contain"] == []`.
  - `test_run_sh_steps_match_expected`: every name appears in `scenarios/S7/run.sh` as `step <name> ` and the file has `set -euo pipefail`.
  - `test_tool_steps_match_by_ip_not_marker`: for `recon` and `sqli_dump`, no `expect_any` item contains `{marker}`, and each has `field_equals` with `{kali_ip}` and `{juice_ip}`.
  - `test_marker_steps_use_marker`: the other 5 steps each have an item whose `text_contains` includes `{marker}`.
  - `test_s7_registered`: `"S7" in score_live.SCENARIOS` and `cli.main(["s7-score", "--help"])` raises `SystemExit(0)`.
  - `test_juice_safety_mode_off`: `lab/compose/lab.yml` service `juice` env `NODE_CONFIG` parses as JSON with `challenges.safetyMode == "disabled"`.
- [ ] **Step 2: Run** `uv run pytest tests/gd/test_s7_scenario.py -q` → FAIL.
- [ ] **Step 3: Implement.** run.sh copies S6's `vm`/`kali`/`marker`/`step()` helpers; writes `kali_ip`, `juice_ip`; preflight `kali gd-kali curl -s -m 5 -o /dev/null -w '%{http_code}' http://$JUICE_IP:3000/` must be `200` else exit 1. Curl requests append `?gdm=$mk` (or `&gdm=`). recon = `nmap -p3000 --script http-enum`; sqli_dump = `sqlmap --batch` on `/rest/products/search?q=` limited to the Users table. Expected items match Suricata alerts: `location_contains: suricata/eve.json`, marker in `full_log` for curl steps; `field_equals: {data.src_ip: "{kali_ip}", data.dest_ip: "{juice_ip}"}` for tool steps (confirm field names against `tests/gd/fixtures/wazuh/suricata_selftest.json`). `s7.py` mirrors `s6.py`.
- [ ] **Step 4: Run** the tests → PASS; `bash -n scenarios/S7/run.sh`.
- [ ] **Step 5: Commit** (pr-reviewer first). Recreating gd-juice for `NODE_CONFIG` is a lab change: ask before `make lab-up`.

### Task 4: First live S7 run and write-up (live, ask first)

**Files:** Create: `docs/s7-results.md`. Possibly modify: `scenarios/S7/expected.yaml` (field names only, never to make a miss pass)

- [ ] **Step 1: Ask the user.** Run `make score-live SL_SCEN=S7`.
- [ ] **Step 2:** For each missed step, check with `gd s7-score runs/S7/<ts>` and the indexer whether ET fired at all. If it fired but expected.yaml's field names were wrong, fix the field names. If ET didn't fire, it's a miss: leave it.
- [ ] **Step 3: Write** `docs/s7-results.md`: table (step, caught?, SID + msg, TTD, triage verdict), 2-3 lines on why misses are missed, and the finding "network-only detections can't be contained by the agents (policy gate needs a named machine)".
- [ ] **Step 4: Commit, PR.** Then the user decides when to run `make score-live BASELINE=1` for all four.
