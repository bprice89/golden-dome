# S1: DVWA command injection -> internal foothold

Attacker: gd-kali. Entry point: DVWA (`gd-dvwa`), command injection at
`/vulnerabilities/exec/` (security level low, default creds `admin`/`password`).
Automated version: `make s1` (runs `scenarios/S1/run.sh`). This file is the manual
walkthrough of the same six steps, with what to look for in the Wazuh dashboard
(`https://127.0.0.1:8443`), plus every deviation from the original plan.

Each step below is driven as an HTTP POST to DVWA's ping form (`ip` field), run
from `gd-kali`:

```
docker exec gd-kali curl -s -b /tmp/dvwa.cookies -c /tmp/dvwa.cookies \
  --data-urlencode "ip=<payload>" --data-urlencode "Submit=Submit" \
  http://gd-dvwa/vulnerabilities/exec/
```

(First log in and set security to low — see "DVWA bring-up" below.)

## Before attacking: wait for Falco to warm up

**Known gap (carried over from Task 4):** Falco misses exec events in roughly its
first 1-2 minutes after the unit (re)starts. `run.sh` polls
`systemctl show falco -p ActiveEnterTimestampMonotonic --value` against
`/proc/uptime` until Falco has been active >= 150s, before running any step.
Manual check:

```
limactl shell gd-lab -- systemctl show falco -p ActiveEnterTimestampMonotonic --value
limactl shell gd-lab -- cat /proc/uptime
```

If Falco was started less than ~2 minutes ago, wait before attacking.

**Fix round 1 hardening:** the uptime gate alone can be fooled — if Falco has
never been active this boot, `ActiveEnterTimestampMonotonic` reads `0`, and
`uptime - 0` looks "fully warm" instantly. `run.sh` now also requires
`systemctl is-active falco == active`, exits 1 (rather than attacking anyway)
if the gate times out, and adds a **positive canary**: it fires a throwaway
`docker exec gd-dvwa echo falcocanary <marker>` and confirms that exact text
shows up in Falco's own raw `/var/log/falco/events.json` (bounded retries)
before running any real attack step. This proves the sensor is actually
emitting, not just systemd-reported as active.

## DVWA bring-up (idempotent, run.sh does this automatically)

1. `GET /login.php`, scrape `user_token`, `POST username=admin&password=password&Login=Login&user_token=<t>`.
2. `GET /setup.php` — if it shows the setup form (DB not yet created), scrape its
   token and `POST create_db=Create+%2F+Reset+Database&user_token=<t>`. This resets
   the session, so log in again.
3. `GET /security.php`, scrape token, `POST security=low&seclev_submit=Submit&user_token=<t>`.

## Step 1 — initial_access (T1190): command injection spawns a shell

Payload (`ip` field): `127.0.0.1 ; echo marker <MARKER>`

DVWA's `low.php` runs `shell_exec('ping  -c 4 ' . $_REQUEST['ip'])` — the whole
string is concatenated with **no sanitization**, so `;` chains an arbitrary
second command. This is the injection; everything downstream (steps 2-6) reuses
the same mechanism.

**What to look for:** Wazuh dashboard > Alerts > filter `location: *falco*`.
Look for rule **"Run shell untrusted (Notice)"** with `full_log` containing
`marker <MARKER>`.

**Deviation — built-in rule, not the custom one.** The brief expected the custom
`gd_shell_in_container` rule (Task 4) to fire here, with `data.output_fields.container.name
= gd-dvwa`. In practice it does **not** fire for this path: when confirmed via
raw Falco JSON on the VM, the DVWA-injected shell (parent `apache2`, user
`www-data`) only trips Falco's **built-in** `Run shell untrusted` rule
(tagged `T1059.004`, MITRE execution), which has no `container.name` output field
at all. `gd_shell_in_container`'s condition includes the `container` macro
(`container.id != host`); for this specific apache-forked child the Falco event
is evaluated as host-scoped rather than container-scoped — a real container-scope
attribution gap for processes forked from an already-running, long-lived
container via PHP's `popen()`-based `shell_exec()`, as opposed to a fresh
`docker exec`. The custom rule did fire reliably for `docker exec gd-dvwa sh -c
'...'` style commands (the harness used in `test_sensors.py`) — it's specifically
the apache-forked path that falls outside its container macro. `gd_shell_in_container`
remains correct and useful for its original purpose; S1's `initial_access`
detection was adjusted to use the built-in rule instead, which is in fact a
better-labeled (MITRE-tagged) detection for this exact technique. No manager
rule changes were needed — `100104` (`Falco: $(rule) ($(priority))` for
`priority=Notice`, from `gd_falco_rules.xml`) already decodes it.

## Step 2 — discovery (T1046): port scan of gd-internal

Payload: `127.0.0.1 ; nc -z -w1 gd-redis 6379 && echo probe <MARKER> 6379 ; nc -z -w1 gd-ssh 22 && echo probe <MARKER> 22 ; nc -z -w1 gd-postgres 5432 && echo probe <MARKER> 5432`

`gd-dvwa` sits on `gd-attacker`, `gd-dmz` and `gd-internal` (the only host that
does), so it can reach all three. `nmap` isn't installed anywhere but `gd-kali`,
and `gd-kali` itself isn't on `gd-internal`, so the probe has to run from
`gd-dvwa`'s own shell (via the injection) using `netcat-openbsd` (already in the
DVWA image per Task 2).

**Fix round 1 — `nc -z` proves nothing on its own.** `nc -z` prints no output
whether it connects or not, so the original "did the HTTP call return the ping
block" assertion didn't actually prove any probe succeeded. Each probe is now
`&&`-chained with `echo probe <marker> <port>`, so the echo (and the marker)
only appears in the response if that specific `nc -z` actually connected;
`run.sh` asserts all three.

**What to look for:** Discover > `wazuh-archives-*`, filter `location: *zeek*`,
look for `conn.log` entries with `id_resp_p: 6379`, `22` or `5432` and
`id_orig_h` = gd-dvwa's `gd-internal` IP, in the few seconds after the probe.

## Step 3 — credential_access (T1552.001): read DVWA's config file

Payload: `127.0.0.1 ; cat /var/www/html/config/config.inc.php | tee /tmp/cred.<MARKER>`

**What to look for:** `wazuh-archives-*`, filter `location: *audit*`, look for
`data.audit.exe: /usr/bin/tee` (or similar) with `/tmp/cred.<MARKER>` in the
execve args / `full_log`.

**Deviation — EXECVE hex-encoding.** The VM's auditd watches every `execve`
(`-a always,exit -S execve -k gd_exec` in `lab/sensors/auditd/gd.rules`), system-
wide, so it does see the container's processes. But the *outer* shell invocation
here is `/bin/sh -c -- "ping  -c 4 127.0.0.1 ; cat ... | tee ..."` — a single
argv item containing spaces — and the Linux kernel audit subsystem **hex-encodes
any EXECVE argument that contains characters needing quoting** (spaces, quotes,
etc). That argument is then indexed by Wazuh as one long, unbroken hex token, so
neither a plain-text marker nor a partial hex substring can be matched against it
with `match_phrase` (Elasticsearch/OpenSearch phrase matching needs an exact
token, and the hex blob is one giant token). Confirmed by direct inspection of
`/var/log/audit/audit.log` on the VM during development.

The fix used throughout S1 (here and in `persistence`): put the fresh marker in
the **filename argument of a child process that has no spaces in its own argv**
(`tee /tmp/cred.<marker>`). That child's own `execve` is a separate audit event
with `a0="tee" a1="/tmp/cred.<marker>"`, in plain text, no hex-encoding, so the
marker is directly matchable. This is still the VM-level auditd detecting the
actual command that ran — not a weaker match — the hex-encoding is purely a
cosmetic/indexing side effect of the outer shell wrapper.

**Fix round 1 — proving the file was actually written.** The response-body
check (`db_password` appears, from `cat`'s own stdout) proves `cat` ran and
read the file, but not that `tee`'s write succeeded. `run.sh` now also runs
`docker exec gd-dvwa test -s /tmp/cred.<marker>` directly (not through the HTTP
response) after the step, failing the whole run if the marker file isn't there.
Same check is done for `persistence`'s file on gd-ssh.

## Step 4 — lateral_movement (T1021.004): sshpass into gd-ssh as labuser

Payload: `127.0.0.1 ; sshpass -p labuser ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no labuser@gd-ssh whoami`

**What to look for:** gd-ssh is its own Wazuh agent (`gd-ssh`), not `gd-lab-vm`.
Alerts > filter `agent.name: gd-ssh`, rule **5715** or **40112** ("Accepted
password for labuser from `<gd-dvwa internal IP>`"), same pattern as
`test_sensors.py::test_ssh_login_success_alert`.

## Step 5 — collection_redis (T1005): dump redis keys

Payload: `127.0.0.1 ; redis-cli -h gd-redis PING ; redis-cli -h gd-redis KEYS '*'`

`gd-redis` runs with no auth (`--protected-mode no`), by design (Task 2).

**What to look for:** same as discovery — `wazuh-archives-*`, `location: *zeek*`,
`id_resp_p: 6379`.

## Step 6 — persistence (T1053.003): stage a crontab entry on gd-ssh

Payload: `127.0.0.1 ; sshpass -p labuser ssh <opts> labuser@gd-ssh "printf '%s\n' '* * * * * true' | tee -a /home/labuser/crontab.<MARKER>"`

**Deviation — no cron in gd-ssh, no root for labuser.** `gd-ssh` (`lab/compose/ssh-box/Dockerfile`)
installs only `openssh-server rsyslog tini ca-certificates curl gnupg procps` plus
`wazuh-agent` — no `cron`/`cronie` package, confirmed on the running container
(`which crontab` and `which cron` both fail). `/etc/cron.d` exists but is
`root:root 0755` and `labuser` has no `sudo` (`sudo: not found`, no `/etc/sudoers`)
and no path to `/var/spool/cron` (doesn't exist, parent dir is root-owned).
Installing `cron` would mean pulling a new, unpinned package into a built image —
explicitly out of scope per the brief ("if you need a tool that isn't there,
STOP ... rather than pulling at runtime"). There is also no root path available
to `labuser` in this scenario (no privilege escalation step in S1), so even with
`cron` installed, writing to the real system crontab locations isn't reachable
with the account this scenario compromises.

Substitution used instead: `labuser` (the account actually compromised by
`lateral_movement`) writes a crontab-style line directly into a file under their
own home directory, via the same ssh pivot. This demonstrates the attacker
*staging* a persistence artifact with the access they actually have — it's not a
live, cron-daemon-enforced persistence mechanism in this lab (there is no cron
daemon to enforce it), but it is a real file write performed by the compromised
account over the real lateral-movement channel, and it's genuinely detected (not
weakened): VM auditd captures the `tee -a` child process's own execve
(`a0="tee" a1="-a" a2="/home/labuser/crontab.<marker>"`), same mechanism and same
rigor (fresh marker, post-trigger time window) as `credential_access`.

**What to look for:** `wazuh-archives-*`, filter `location: *audit*`, look for
`data.audit.exe: /usr/bin/tee` with `/home/labuser/crontab.<MARKER>` in the
execve args.

## Fix round 1 — closing the vacuous-pass gap

The first version of `test_s1.py` only filtered on `@timestamp >= start`, with
no upper bound, and some matchers (discovery, lateral_movement, persistence,
collection_redis) had no source-IP or marker pin. That meant a *later* step's
own real traffic could satisfy an *earlier* step's query — e.g. discovery's
port-22 probe query (no upper bound) was also satisfied by lateral_movement's
or persistence's real ssh connection a few seconds later, and discovery's
port-6379 probe query by collection_redis's real redis connection. The test
could pass even if an earlier step's detection never actually fired.

Fixed by capping every step's window at `min(end+120s, next_step.start)`,
enforced as an actual `@timestamp` `lte` filter on the query (not just a poll
timeout), plus pinning `data.id_orig_h` / the sshd source IP to gd-dvwa's
`gd-internal` address in `expected.yaml` for defense in depth.

**This surfaced a second, real bug:** the Wazuh pipeline (Zeek log
rotation/harvest, filebeat, auditd -> ossec -> filebeat) indexes events several
seconds *after* they actually happen — observed ~6-10s for Zeek conn.log, ~1-4s
for auditd. With steps running back-to-back (next step starting within ~0.2s
of the previous one ending), the tight `next_step.start` cap could arrive
*before* the current step's own event had even been indexed, producing a false
"missed" that had nothing to do with detection — just pipeline lag racing the
next step's start. Fixed by adding a `settle()` (15s sleep) between steps in
`run.sh`, giving the pipeline enough headroom to index each step's own events
before the next step's (now much later) start caps the window. 15s was chosen
with margin over the worst observed lag (~10s for Zeek).

### Non-vacuity proof

`run.sh` supports `S1_SKIP_ATTACK=1`, which records each step's start/end
window (and runs the Falco warm-up/canary) but skips the actual attack calls —
an explicitly idle window. `test_s1.py` supports `S1_STEPS_FILE=<path>` to
point the detection check at an already-recorded `steps.jsonl` instead of
running `run.sh` itself. Used together, this proves the detection check cannot
pass vacuously:

```
S1_SKIP_ATTACK=1 bash scenarios/S1/run.sh                 # records an idle run
S1_STEPS_FILE=runs/S1/<that-run>/steps.jsonl \
  uv run pytest tests/lab/test_s1.py::test_s1_all_steps_detected -v
# -> FAILS: steps not detected: ['initial_access', 'discovery', 'credential_access',
#           'lateral_movement', 'collection_redis', 'persistence']
```

See `task-6-report.md` for the full transcript, and the GREEN re-run that
follows it with a normal (non-skip) run.

## Running it

```
make s1                                                  # drives all 6 steps, writes runs/S1/<ts>/steps.jsonl
uv run pytest tests/lab/test_s1.py::test_s1_all_steps_detected -v   # re-runs s1, asserts every step detected
```

`tests/lab/test_s1.py::test_expected_yaml_structure` is the fast, non-`slow`
structural check (schema + run.sh present/executable); it runs as part of
`make test`.

## Other notes for M6 (replay harness)

- `expected.yaml`'s `location_contains` is matched as a substring (`wildcard`
  query) because Wazuh's `location` field is a `keyword` field (exact-match
  only, no analyzer) — a naive `match_phrase` silently returns zero hits. This
  cost real debugging time (see task-6-report.md); M6's replay code should do
  the same wildcard-based contains check, not `match_phrase`, for any
  `location`/`agent.name`-style keyword field.
- `text_contains` is matched with `match_phrase` against `full_log` (an analyzed
  text field), with `{marker}` / `{dvwa_ip}` substituted from the step's
  recorded marker / gd-dvwa's `gd-internal` IP (looked up at test time). It may
  be a list, meaning all entries must match (AND) — see `initial_access`.
- Every step's window must be capped at the next step's start (or `end+120s`
  for the last step), enforced as a query-level `@timestamp` range, not just a
  client-side poll timeout — otherwise a later step's own traffic can satisfy
  an earlier step's query. But cap it generously enough to clear the Wazuh
  pipeline's indexing lag (~10s observed for Zeek), or pad the gap between
  steps (`run.sh`'s `settle()`) — too tight a cap produces false misses that
  are purely about indexing lag, not detection. Items containing `{marker}`
  (on a step with a non-empty marker) are exempt from the cap and use
  `[start, end+120s]`: the marker can't come from another step, and a ~20s
  indexing delay past the next step's start has been observed.
- Not every step can carry a fresh marker into its *own* top-level shell
  invocation (see the EXECVE hex-encoding note above) — when that's the case,
  push the marker into a **child process's own argv** instead, keeping it
  space-free.
