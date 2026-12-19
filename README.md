# Golden Dome

Isolated local security lab (vulnerable containers, attacker tools, real sensors, Wazuh SIEM) that later gets AI defender agents.
See `docs/superpowers/specs/` for the design.

## Quick start

```
make vm-up                              # create/start the Lima VM (Ubuntu 24.04 arm64, Docker, auditd)
cp .env.example .env                    # fill in Wazuh passwords (gitignored)
make lab-up wazuh-up sensors-up         # bring up the vulnerable containers, Wazuh SIEM, and sensors
make test                               # run lab tests (fast; excludes `slow`)
make s1                                 # run the S1 attack chain end-to-end from gd-kali
uv run pytest tests/lab/test_s1.py -v   # assert every S1 step produced a Wazuh detection
make vm-down                            # stop the VM
```

Requires macOS on Apple Silicon, `lima` (version in `lab/versions.env`) and `uv`.
Only `lab/` is mounted into the VM, read-only. Runtime state lives in `/opt/gd` inside the VM.
Copy `.env.example` to `.env` for secrets (gitignored).

Network scope: the lab targets and the attacker are air-gapped (`internal: true` networks). The Wazuh
manager is not: it sits on `gd-wazuh` (plus `gd-internal` for the SSH box agent) and has internet egress
for vulnerability-detection feeds. The SIEM is not air-gapped.

Wazuh dashboard: `https://127.0.0.1:8443` (self-signed cert; credentials in `.env`).
`make s1` drives attack scenario S1 (DVWA command injection -> internal foothold)
from `gd-kali` and records a run under `runs/S1/<UTC timestamp>/` (gitignored).
See `scenarios/S1/runbook.md` for the manual walkthrough, what to look for in the
dashboard at each step, and documented deviations from the original plan.

## Cases and triage (M2)

Golden Dome runs on the Mac. It pulls Wazuh alerts as a read-only indexer user, groups them into cases
(shared machine, IP or user within 30 min), and asks a local model for a triage suggestion. Suggestions
only: nothing is closed or changed automatically.

Needs Docker Desktop running and Ollama on `127.0.0.1:11434`. Model and image pins: `core/versions.env`.

```bash
make wazuh-up                  # also creates the gd_reader indexer user
make core-up                   # Postgres on 127.0.0.1:5433 + migrations
ollama pull qwen3:8b           # check the digest matches core/versions.env
make gd-run                    # poller + worker; Ctrl-C to stop
make s1                        # in another shell
uv run gd cases                # cases with triage verdicts
uv run gd case <id>            # alerts, injection flags, triage steps
```

Tests: `make test-unit` (no services), `make test-core` (Postgres + Ollama),
`uv run pytest tests/lab/test_m2_s1.py` (full S1 run end to end, ~2-5 min).

## Mission control (M2.5)

A live view of everything above (read-only except closing a case): scoreboard, lab map with attack paths, alert stream, cases,
and the latest S1 run's coverage (time to detect / time to triage per step). Click a case for its alerts,
the model's suggestion, every triage run and the exact prompt the model saw.

```bash
make lab-inspect               # once per VM: key-only gd-inspect user, read-only lab state
make mission                   # http://127.0.0.1:8900
make s1                        # in another shell, with `make gd-run` running, to watch an attack live
```

It connects to Postgres as `gd_mission` (SELECT only), to Wazuh as `gd_reader`, and to the lab VM as
`gd-inspect`, which can only list containers and lab network members. GET only, except one guarded
POST to close a case (reason required, audited); localhost only.
Design: `docs/superpowers/specs/2026-12-04-mission-control-v0-design.md`.
Acceptance (real S1 + local model, ~10 min): `uv run pytest tests/lab/test_mission_live.py -m slow`.

The centre of the screen is the battlefield: every lab machine, its connections, and live attack paths with shots
flying along them. A machine pulses red when it's under attack, gets a dashed amber ring once Golden Dome opens a
case on it, and a gold shield once the local model has judged it. Click a machine to open its case. (Blocking
attacks arrives with M4.)

### Attack console

```bash
make attack                    # http://127.0.0.1:8901
```

A separate app, so mission control never launches attacks. Pick a scenario, ARM, FIRE: it runs the scenario script
(today `scenarios/S1/run.sh`) against the lab VM, lights up each kill-chain step as it's recorded, and streams the
operator log. One run at a time; STOP ends the whole run. It only launches allowlisted scenarios and only from its
own page (custom header + Origin check), and listens on 127.0.0.1 only.

## The 10-minute demo (M5)

Script, click path and talk track: `docs/demo.md`. Before presenting, with `make gd-run`, `make mission` and
`make attack` running:

```bash
make demo-prep                 # read-only checks (lab, sensors incl. a blind Zeek, model, apps, seeded cases); warms the model
```
