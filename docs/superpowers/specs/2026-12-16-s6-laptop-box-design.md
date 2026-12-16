# S6 "Laptop" box — design

## Intent / why

Answer the standing question: *a laptop running the Wazuh agent, where someone does something bad on the
laptop — does it show up?* S6 is an HTB-style endpoint box: a simulated employee laptop that runs the same
endpoint sensors a managed fleet would (osquery + Wazuh agent + auditd), gets phished, and has credentials
and SSH keys stolen, then pivots to an internal host. It exercises the **endpoint** input slot end to end
and gives the laptop adapter (project 3) a live source.

## Goals

- A laptop container (`gd-laptop`) running Wazuh agent + osquery + auditd, enrolled like a real endpoint.
- A phish → execute → credential/key theft → pivot attack chain, attackable by hand and as a scripted
  walkthrough (S6), scored on the board like S1/S5.
- Endpoint detections that fire on the laptop: suspicious child process of a "mail" open, SSH private-key
  read, credential-store access, new persistence (launch agent / cron), outbound beacon, and the pivot.
- Reuse: the pivot lands on the existing `gd-ssh` internal target with a stolen key — laptop → internal
  lateral movement, tying the boxes together.

## Non-goals

- Not a real macOS/Windows laptop. The lab laptop is a Linux container standing in for a managed endpoint;
  osquery and the Wazuh agent are the same cross-platform sensors a real fleet runs. Documented as a stand-in.
- No new agent/board code — S6 scores through the existing coverage endpoint (now scenario-generic) and the
  Attack-run tab's selector gains an S6 entry.
- No real user data, corp secrets, or JumpCloud/SentinelOne integration (those are the drop-in, project 3).

## Anti-goals

- A laptop that can reach the crown-jewel `gd-internal` segment freely — it should reach only what a pivot
  earns (the one host the stolen key opens), or the "lateral movement" step is meaningless.
- Detections that only fire because the scenario script announces itself — they must key on the real
  behavior (key read, persistence write, anomalous child process).

## Topology

- New `gd-corp` bridge (172.21.0.0/16), internal, no egress — the "corporate LAN".
- `gd-laptop` sits on `gd-corp` and `gd-attacker` (the attacker delivers the phish from Kali, as an
  external sender would reach a mailbox). It does **not** sit on `gd-internal`.
- The pivot: the stolen SSH key opens `gd-ssh`, which already lives on `gd-internal`. `gd-laptop` reaches
  `gd-ssh` through a single routed hop added for this box (a documented, narrow corp→internal path to one
  host), so lateral movement is real but scoped to the one target the key earns.

## Attack chain (S6)

| # | Step | Detection source |
|---|---|---|
| 1 | initial_access: user opens a phished attachment; it spawns a shell | osquery (process_events: shell child of the opener) + auditd execve |
| 2 | execution: the payload writes persistence (cron / `.config/autostart`) | osquery (new scheduled/autostart row) |
| 3 | credential_access: reads `~/.ssh/id_*` and a browser credential store | auditd (watch on key paths) |
| 4 | discovery/beacon: outbound connection to the attacker | Zeek/Suricata (network), osquery (socket_events) |
| 5 | lateral_movement: SSH to `gd-ssh` on `gd-internal` with the stolen key | gd-ssh auth log (accepted key) + laptop egress |

## How it's built (reusing S5's shape)

- `lab/compose/laptop/` — Dockerfile for `gd-laptop`: a Linux image with a fake home, an `~/.ssh` key that
  also authorizes into `gd-ssh`, a "mail" opener script, auditd, and osquery.
- `lab/compose/laptop.yml` — the `gd-laptop` service on `gd-corp` + `gd-attacker`; osquery/Wazuh-agent/auditd
  configs under `lab/sensors/`.
- osquery scheduled queries (`lab/sensors/osquery/`) for process_events, socket_events, crontab, autostart;
  Wazuh rules (new ids in the lab range) for the osquery + auditd events; auditd watches on `~/.ssh` and the
  credential store.
- `scenarios/S6/run.sh` + `expected.yaml` + `gd/scenarios/s6.py` (thin, reuses the generic scorer with the
  laptop's host as the subs), `make s6`, `make box-score SCEN=S6` — mirrors S5.
- Board: add S6 to the Attack-run selector and the coverage `SCEN` registry.
- The endpoint adapter (project 3) is documented as the direct-ingest alternative; the lab scores via Wazuh
  for parity with the other boxes.

## Approaches considered

- **Self-contained laptop, pivot into existing gd-ssh (picked).** Reuses infra, shows real laptop→internal
  lateral movement, one new network + one routed hop.
- **Fully self-contained (laptop + its own internal host).** More isolated, but duplicates gd-ssh and shows
  no cross-box movement.
- **No pivot, endpoint-only.** Simplest, but drops the "pivot" half of the story Bryan asked about.

## Left to the builder

- Exact osquery pack queries and Wazuh rule ids within the lab range.
- The phish payload's exact behavior (keep it obviously benign-but-suspicious: read keys, write persistence,
  curl the attacker — no real malware).
- Whether the credential-store read uses a real browser profile layout or a stand-in file.
