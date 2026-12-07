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

A live, read-only view of everything above: scoreboard, lab map with attack paths, alert stream, cases,
and the latest S1 run's coverage (time to detect / time to triage per step). Click a case for its alerts,
the model's suggestion, every triage run and the exact prompt the model saw.

```bash
make lab-inspect               # once per VM: key-only gd-inspect user, read-only lab state
make mission                   # http://127.0.0.1:8900
make s1                        # in another shell, with `make gd-run` running, to watch an attack live
```

It connects to Postgres as `gd_mission` (SELECT only), to Wazuh as `gd_reader`, and to the lab VM as
`gd-inspect`, which can only list containers and lab network members. GET only; localhost only.
Design: `docs/superpowers/specs/2026-12-04-mission-control-v0-design.md`.
Acceptance (real S1 + local model, ~10 min): `uv run pytest tests/lab/test_mission_live.py -m slow`.
