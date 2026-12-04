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
