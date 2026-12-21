# S7: Juice Shop web attacks vs. a real IDS ruleset

## Why

See which real web attacks the lab catches and which it misses. The misses are a result, not a bug to fix.
Today the lab would catch almost none: Suricata loads only two self-test rules (`lab/sensors/suricata/local.rules`),
and Juice Shop attacks don't spawn shells, so Falco sees nothing either.

## Decided (user, 2026-12-21)

- **Detection = the free Emerging Threats (ET Open) ruleset in Suricata.** Not hand-written rules per attack and
  not Juice Shop's "challenge solved" log: both would catch everything by construction and prove nothing.
- Juice Shop stays in the scenario list (not dropped).
- The local model is weak: one live run, misses go in the write-up as limits, no prompt tuning.
- **No containment for S7; recorded as a finding.** Suricata alerts carry only IPs, never a container, observer
  or host name (`gd/ocsf.py` fills those from Falco, the VM agent and gd-hosts logs). The policy gate only lets an
  agent act on a machine named in the case's structured alert fields (`gd/actions/policy.py` `_ungrounded`), so
  every agent proposal on a network-only case is `rejected_by_policy`. Not changing the gate. The write-up says
  "network-only detections can't be contained by the agents" as a finding.

## Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **1 (picked)** | ET Open web rule files in Suricata | Honest score, real-world setup; adds noise, will miss logic bugs (forged JWT) |
| 2 | Our own Suricata rule per attack | 100 % caught; grades our own homework |
| 3 | Juice Shop's own log ("challenge solved") | Least work; real apps don't announce being hacked |

## Calls made while designing (assistant, correct if wrong)

- **ET changes every scenario, not just S7** (Suricata watches all three bridges). No score-live baseline exists
  yet, so order the work: ET in first, then the first live `make score-live BASELINE=1` sets S1/S5/S6/S7 together.
  No re-baseline step needed.
- **Steps whose tool picks its own URLs** (recon scanner, maybe sqlmap) can't carry the marker everywhere. Those
  steps match by window plus `field_equals` on src/dst IP (gd-kali -> gd-juice), like S1's Zeek items. Marker items
  stay where the request is ours (curl).
- **score-live preflight gap:** `node_cases` only sees machine-named cases, so an old Suricata-only case won't
  block a run. Accepted for now; score-live already leaves pre-run cases open and lists them (`older_cases`).

## Goals

1. Suricata loads a pinned subset of ET Open (web-attack categories only) on the lab bridges.
2. `scenarios/S7/run.sh`: a scripted attack chain from gd-kali against gd-juice, same step format as S1/S6
   (`runs/S7/<ts>/steps.jsonl`, one marker per step). Kali has nmap, curl, nc, sqlmap
   (`lab/compose/kali/Dockerfile`): recon = nmap http scripts.
3. `scenarios/S7/expected.yaml` + `gd/scenarios/s7.py`, scored by the existing `s1.score`; S7 added to
   `gd score-live` with `contain: []` (containment not scored; see the finding above).
4. A short results write-up: per step, caught or missed, by which rule, and why a miss is missed.

## Non-goals / anti-goals

- No rules written for our own attack strings (anti-goal: it would fake the score).
- No tuning ET to catch a missed step. Only *disabling* noisy rules is allowed (see noise budget).
- No new mission-control panel work beyond what is one line (adding S7 to the coverage `SCEN` map is optional).
- No N>1 runs, no prompt tuning.

## Constraints

- Suricata 7.0.3 from Ubuntu apt (`lab/versions.env`), af-packet on gd-attacker/gd-dmz/gd-internal. Provisioning
  (`lab/provision/sensors.sh`) deliberately avoids `suricata-update`; keep it that way.
- Lab networks are `internal: true`: no runtime download. Rules are fetched once on the host and committed.
- Juice Shop 20.5.0 (pinned digest), distroless (no shell inside).
- Live attacks need the user's go-ahead each time (project rule).

## Design

### Ruleset (pinned, vendored)

- `lab/sensors/suricata/fetch-et.sh`: downloads `https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz`
  (reachable, checked 2026-12-21), extracts only these files into `lab/sensors/suricata/et/`:
  `emerging-web_server`, `emerging-web_specific_apps`, `emerging-sql`, `emerging-exploit`,
  `emerging-attack_response`, `emerging-scan`, `emerging-user_agents` (`.rules`). Writes the tarball's sha256 and
  date to `lab/sensors/suricata/et/SOURCE`. Run by hand to refresh; never by provisioning.
- `suricata.yaml` `rule-files:` adds those files; `sensors.sh` copies `et/*.rules` and still runs `suricata -T`.
- `lab/sensors/suricata/disable.txt`: SIDs to switch off, one per line with a reason. `sensors.sh` comments them
  out when copying. Starts empty.

### Noise budget

After enabling, let the lab idle 30 min (orchestrator running, no attacks) and count Suricata alerts in
`wazuh-alerts-*`. If more than ~5 cases open from idle traffic, disable the noisiest SIDs (reason in
`disable.txt`) and repeat once. This is the only tuning allowed.

### Juice Shop

- Set `NODE_CONFIG={"challenges":{"safetyMode":"disabled"}}` on gd-juice in `lab/compose/lab.yml`, so XXE works in
  Docker (verified: `getChallengeEnablementStatus` returns enabled when `safetyMode` is `disabled`). gd-juice
  stays on attacker + dmz only.

### Attack chain (gd-kali → gd-juice:3000), one step each

Each request carries the step's marker as a query parameter (`?gdm=<marker>`) so it shows in Suricata's
`http.url`. Tool user-agents are left as the tools send them (realistic).

| # | Step | Technique | Juice Shop bug |
|---|---|---|---|
| 1 | recon | T1595.003 | short directory/endpoint scan with a real scanner (e.g. ffuf/nikto/dirb, whatever Kali image has) |
| 2 | sqli_login | T1190 | `admin@juice-sh.op'--` login bypass |
| 3 | sqli_dump | T1190 | union SQLi on `/rest/products/search?q=` dumping Users (sqlmap or curl) |
| 4 | jwt_none | T1550.001 | unsigned (`alg: none`) JWT as another user |
| 5 | nosql_tamper | T1190 | `$ne` operator on the reviews PATCH endpoint |
| 6 | ssrf | T1190 | profile image URL pointing at an internal address |
| 7 | xxe_read | T1190 | XML complaint upload reading `/etc/passwd` |

Expected outcome (guess, unverified): 1–3 and 7 likely caught by ET; 4–6 likely missed (they look like normal
API calls). That is the finding.

### Scoring

- `expected.yaml`: each step `expect_any` = a Suricata alert (`location_contains: suricata` or the decoder's
  field) whose `full_log` contains the step marker. `host: gd-juice`. `contain: []`.
- `gd/scenarios/s7.py` like `s6.py`; `gd s7-score` via `_BOXES` in `gd/cli.py`; S7 in `score_live.SCENARIOS`.

### Results write-up

`docs/s7-results.md`: one table (step, caught?, rule sid/msg, time to detect, agent verdict) plus two or three
lines on why the misses are missed, and the containment finding. Written after the first live run.

## Left to the builder

- Exact payloads and tools per step (check what the Kali image has; prefer what's installed).
- How Wazuh labels Suricata alerts (`location`, rule ids) for the `expect_any` items: check a self-test alert.
- Whether the marker survives in `full_log` for each step (POST bodies: put it in the URL).
- Order of work: ruleset + noise soak (live, ask first) → run.sh → scoring → write-up.
