# Detection map: who notices what

Plain-language record of which sensor sees each kind of activity, and how S1 is caught.
Source of truth for S1: `scenarios/S1/expected.yaml` (update this file when that changes).

## The sensors

| Sensor | Watches | Like | Example it catches |
|---|---|---|---|
| **Falco** | Programs starting and files opened inside machines, live | A camera inside each room | dvwa's web server starts a shell |
| **auditd** | Linux's own record of programs run and key files touched | The building's door-badge log | `tee /tmp/cred.<marker>` was run |
| **Zeek** | Network connections: who talked to whom, on which port | A log of every phone call (not the content) | dvwa connected to redis on port 6379 |
| **Suricata** | Network traffic matched against known-attack signatures | A guard who knows burglars' faces | A known exploit string in a web request |
| **Wazuh (itself)** | System log files, periodic checks, file changes | The security desk reading the logbooks | ssh log: "Accepted password for labuser from dvwa" |

**Wazuh** also collects everything above, scores it against rules, and stores it:
- **alerts** (`wazuh-alerts-*`): matched a rule. These become Golden Dome cases.
- **archives** (`wazuh-archives-*`): every raw event, alert or not. Searchable, but no case.

**Golden Dome** reads Wazuh alerts, groups them into cases, adds an AI verdict, scores S1.

## S1, step by step

| # | Step | What the attacker does | Noticed by | Stored as |
|---|---|---|---|---|
| 1 | initial_access | Types `127.0.0.1 ; <command>` into dvwa's ping form; dvwa runs the command | Falco (built-in rule "Run shell untrusted") | **alert** |
| 2 | discovery | From dvwa, probes back-office ports: redis 6379, ssh 22, postgres 5432 | Zeek | archive only |
| 3 | credential_access | Reads dvwa's database config file (`config.inc.php`) | auditd | archive only |
| 4 | lateral_movement | Logs into ssh from dvwa as `labuser` | Wazuh, reading ssh's log | **alert** |
| 5 | collection_redis | Pulls data from redis | Zeek | archive only |
| 6 | persistence | Writes a cron-style "run me later" line on ssh | auditd | archive only |

"Archive only" = recorded and counted as caught by the S1 score, but no Wazuh rule
raises an alert, so no case and no AI verdict. That's the "archive-only" number on the
S1 tile. Turning these into alerts (new Wazuh rules, or M3's network sensors into cases)
is open work.

## Known gaps

- Falco's built-in rules (e.g. step 1's "Run shell untrusted") don't carry the container
  name, so those alerts show as **gd-lab-vm** instead of the real machine.
- Falco misses events for ~15 s after it restarts.
- Nothing blocks attacks yet (M4).
