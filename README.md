# Golden Dome

Isolated local security lab (vulnerable containers, attacker tools, real sensors, Wazuh SIEM) that later gets AI defender agents.
See `docs/superpowers/specs/` for the design.

## Quick start

```
make vm-up     # create/start the Lima VM (Ubuntu 24.04 arm64, Docker, auditd)
make test      # run lab tests
make vm-down   # stop the VM
```

Requires macOS on Apple Silicon, `lima` (version in `lab/versions.env`) and `uv`.
Only `lab/` is mounted into the VM, read-only. Runtime state lives in `/opt/gd` inside the VM.
Copy `.env.example` to `.env` for secrets (gitignored).
