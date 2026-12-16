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
| 1 | initial_access | Types `127.0.0.1 ; <command>` into dvwa's ping form; dvwa runs the command | Falco (built-in "Run shell untrusted") | alert |
| 2 | discovery | From dvwa, probes back-office ports: redis 6379, ssh 22, postgres 5432 | Falco `gd_web_child_network`; Zeek (archive) | alert |
| 3 | credential_access | Reads dvwa's database config file (`config.inc.php`) | Falco `gd_web_child_reads_secrets`; auditd (archive) | alert |
| 4 | lateral_movement | Logs into ssh from dvwa as `labuser` (weak password `labuser`) | Wazuh, reading ssh's log | alert |
| 5 | collection_redis | Pulls data from redis | Falco `gd_web_child_network`; Zeek (archive) | alert |
| 6 | persistence | Writes a cron-style "run me later" line on ssh | Falco `gd_persistence_write`; auditd (archive) | alert |

Every step now raises a Wazuh alert, so each becomes part of a case with an AI verdict.
The S1 score times a step from its first sighting by any sensor, and links it to its alert.
Zeek and Suricata events still stay archive-only (no case) until M3.

## Our Falco rules (`lab/sensors/falco/gd_rules.yaml`)

| Rule | Fires when | Why it's suspicious |
|---|---|---|
| `gd_shell_in_container` | A shell starts in a container (not its own startup) | Containers rarely need an interactive shell |
| `gd_web_child_network` | A process started by a web server opens a network connection | Web servers talk to their DB themselves; a child doing it is a web shell probing or pivoting |
| `gd_web_child_reads_secrets` | A web server's child reads a config/credentials file (`config.inc.php`, `.env`, `wp-config.php`, ssh keys...) | The app reads its config itself; a child reading it is stealing it |
| `gd_persistence_write` | Something writes cron files, `authorized_keys` or shell startup files in a container | That's how attackers make code run again later |
| `gd_security_tool_tampered` | A sensor's program, rules or config changes | Blinding the sensors |

Rules tagged with an ATT&CK id (T1046, T1552.001, T1053.003) get it copied into Wazuh's `rule.mitre`
(`lab/wazuh/config/gd_falco_rules.xml`, rules 100110-100112), so the dashboard's ATT&CK views and
Golden Dome's cases show the technique.

## After detection: what Golden Dome does (M3)

1. **Triage** (every case): one AI call reads the case's newest alerts, plus up to 3 verdicts an analyst
   confirmed on similar past cases, and suggests benign / suspicious / malicious.
2. **Investigate** (suspicious or malicious only, a minute later): code collects the evidence around
   the case (its alerts, the processes and network flows near them in the Wazuh archive, which
   machines it links to), builds a timeline, and one AI call maps it to ATT&CK techniques and scope.
   Every technique must cite evidence the AI was shown.
3. **Memory**: when you confirm a verdict (`gd confirm` or the case drawer), it is saved and used next
   time a similar case appears. Serious cases (severity 4+) never see memory, and a pattern confirmed
   benign 3+ times in 14 days is flagged and kept out.

## Known gaps

- Some events really happen on the VM itself (sensor setup, Docker networking, logins to the
  VM) and show as **gd-lab-vm**. Container events now carry the container name on every
  Falco rule (`append_output` in `lab/sensors/falco/falco.yaml`).
- S1's launcher (`run.sh`) opens a shell in kali for each step, so kali gets its own case.
- The web-child rules only see processes *started by* the web server. A web shell that works inside
  the server process (PHP `fsockopen`, `file_get_contents`) is never a child, and an orphan adopted by a
  non-server PID 1 (tini, catalina.sh) loses the web-server ancestry.
- Falco misses events for ~15 s after it restarts.
- Nothing blocks attacks yet (M4).

## After detection: respond (M4)

When Investigate calls a case suspicious or malicious, the Respond agent proposes up to three containment actions
(isolate, pause, block an IP, kill a process). A code policy gate drops anything outside the lab. Each surviving
proposal waits in the case drawer for **Approve** or **Reject**; approval sends a signed request to the executor in
the VM, which makes the change. **Undo** restores it (except kill). Every step is in the audit log.
