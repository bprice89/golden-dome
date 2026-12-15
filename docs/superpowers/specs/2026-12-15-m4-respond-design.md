# M4: Respond agent, policy gate, executor

Status: draft for approval, 2026-12-15. Parent spec: `2026-12-03-golden-dome-design.md` (§7.2, §10, §11).

## Why

Golden Dome detects, groups, explains and remembers. It cannot yet act. M4 closes the loop:
the system proposes a containment step, a human approves it, the lab really changes, and an
attack in progress stops. Demo: fire S1, approve "isolate gd-dvwa" after step 1, the remaining
steps fail; click Undo and the lab is back.

## Goals

- A Respond agent proposes up to 3 containment actions per case, each with a reason and cited evidence.
- A policy gate in plain code decides what may even be proposed and requires approval for everything.
- An executor inside the VM is the only component that changes the lab. It accepts only signed
  requests in a fixed schema.
- Four actions plus Undo where an action is reversible.
- Approve, Reject and Undo in the case drawer; contained machines show on the board; time to contain on the scoreboard.
- Every proposal, decision, execution and undo goes to the hash-chained audit log.

## Non-goals

- No auto-run of any action (spec: "later stage").
- No actions outside the lab containers and the lab VM's firewall.
- No Caldera, replay-harness approver or `--harness` key (M6).
- Harder lab targets: queued after M4, separate design.

## Anti-goals (a failure even if it works)

- The model, or text in a log, can cause an action without a human click.
- An action can touch Wazuh, the sensors, the executor itself, Golden Dome, or the Mac.
- An executed action leaves the lab in a state Undo can't restore (except kill_process, which is labelled irreversible).

## Approaches considered

| | Approach | Verdict |
|---|---|---|
| A | Signed HTTP executor in its own container in the VM; Golden Dome sends signed requests | **Chosen** (user, 2026-12-15). Matches spec §7.2/§11. |
| B | Mission control runs `limactl shell … docker …` itself | Rejected: no "only approval can act" guarantee. |
| C | Executor polls Postgres for approved actions | Rejected: lab would connect out to Golden Dome (breaks direction of trust). |

## Actions

| Kind | Target | What the executor does | Undo |
|---|---|---|---|
| `isolate_container` | lab container | Record its lab networks, then `docker network disconnect` from each | Reconnect to the recorded networks |
| `pause_container` | lab container | `docker pause` | `docker unpause` |
| `block_ip` | IPv4 inside a lab network subnet | Insert a DROP rule for that source and destination in the `DOCKER-USER` chain, tagged with a comment holding the action id | Delete the rule by its tag |
| `kill_process` | (container, host pid) | Verify the pid belongs to that container's cgroup, then SIGKILL | None. Marked irreversible in the UI. |

Lab containers = the `gdlab` compose project: gd-kali, gd-dvwa, gd-dvwa-db, gd-juice, gd-cve, gd-ssh,
gd-redis, gd-postgres. The executor reads this allowlist from its own config, not from the request.

## Flow

1. Investigate finishes with verdict suspicious or malicious → enqueue `respond` (same delay and cooldown pattern as investigate).
2. Respond agent (local qwen3 via the existing LLM interface; spec said Sonnet, superseded by the local-model decision):
   one schema-constrained call over the case's investigation note, timeline and alerts, inside the
   existing untrusted-data blocks. Output: 0-3 proposals `{kind, target, params, rationale, cited_ids}`.
   Citations must be ids it was shown. Own per-hour token budget, same mechanism as triage.
3. Policy gate (code) validates each proposal: known kind, target on the allowlist, `block_ip` inside a
   lab subnet and not a gateway, `kill_process` pid present in the case's evidence for that container,
   no duplicate of an open action. Failures are stored as `rejected_by_policy` with the reason, never sent.
4. Survivors are stored `proposed`. The case drawer lists them with reason and citations.
5. Analyst clicks Approve (or Reject, with a note). Approve: mission control signs the request and POSTs it to the executor.
6. Executor verifies signature, expiry and nonce, re-checks the allowlist, runs the action, returns the result.
   Status becomes `executed` or `failed` with the executor's message.
7. Undo on an executed reversible action sends a signed `undo` request referencing the original action id.
8. Analysts can also propose an action themselves (CLI `gd action propose`), going through the same gate and approval.

## Signing and trust

- HMAC-SHA256 over the canonical JSON body, with `action_id`, `nonce` (random), `expires_at` (now + 60 s).
- Key `GD_EXECUTOR_KEY` in `.env`. Only the approve/undo code path loads it; the orchestrator, agents and
  read routes never do. Threat covered: model output and log text cannot produce a signed request.
  Not covered: someone with your Mac user account (they can read `.env`) — stated, accepted for a lab.
- Executor rejects: bad signature, expired, reused nonce (kept in memory for the expiry window), unknown kind,
  target off its own allowlist.
- Executor listens on VM `127.0.0.1:8902` (host network, so lab containers can't reach it), forwarded to
  the Mac's `127.0.0.1:8902` by Lima. It mounts the docker socket and has `NET_ADMIN` for iptables.
  Image pinned in `lab/versions.env`, never `:latest`.

## Data

New table `actions`: id, case_id, kind, target, params jsonb, rationale, cited text[], proposed_by
(`agent`/`analyst`), status (`proposed`, `rejected_by_policy`, `rejected`, `approved`, `executed`, `failed`,
`undone`), decided_by, decided_at, executed_at, result jsonb, undo_of, created_at. Audit events:
`action.proposed`, `action.policy_rejected`, `action.approved`, `action.rejected`, `action.executed`,
`action.failed`, `action.undone`.

## UI

- Case drawer: "Proposed actions" section; each row shows kind, target, reason, citations, and Approve/Reject,
  then status and Undo. Same write guard as close/confirm (custom header + Origin).
- Board: a contained machine (isolated or paused) gets a distinct "CONTAINED" ring; blocked IPs listed in the drawer.
- Scoreboard: time to contain = first alert of the case → first executed action.

## Acceptance

- Unit: gate rules, signing round-trip and every rejection path, respond output validation, executor action
  handlers against a fake docker client, state transitions, UI routes.
- Live (asks before running): start S1 with the hold after step 1; wait for the agent's `isolate_container gd-dvwa`
  proposal; approve it through the mission control route (the same path as a click); release the hold; S1 fails on
  step 2 because dvwa is unreachable; Undo restores networks and dvwa answers again.

## User decisions (2026-12-15)

- **Demo hold point**: S1 gets an optional hold after step 1 (`S1_HOLD_AFTER=initial_access`). It waits until
  released or 10 minutes pass. The attack console shows a "Continue attack" button while held. Default runs
  (`make s1`, lab tests) don't hold. Demo: hold → proposal appears → approve isolate → Continue → step 2 fails.
- **Process ids**: Falco alerts carry the host pid (`proc.pid`) and the in-container pid (`proc.vpid`) via
  `append_output`; the Finding keeps them; Respond may propose `kill_process` only for a pid seen in the case's
  evidence, and the executor re-checks the pid's cgroup belongs to the target container before SIGKILL.

## Builder calls (settled 2026-12-15, mine; flag if wrong)

- **Key into the VM**: `make executor-up` writes `GD_EXECUTOR_KEY` from the Mac's `.env` to a root-only
  `/opt/gd/executor/key` over `limactl shell`, the same pattern as `/opt/gd/wazuh/.env`. Rotation = change `.env`, rerun.
- **Executor lifecycle**: its own compose project `gdexec` (not `gdlab`, so it never looks like a lab target),
  own make targets `executor-up/down`.
- **Undo state**: the executor returns what it changed (e.g. the networks it disconnected) in its result; Golden Dome
  stores it in `actions.result` and sends it back inside the signed undo request. Nothing depends on executor memory,
  so a restart can't strand an action. Undo is idempotent (reconnecting an already-connected network is fine), so it
  also works after `make restart` recreated the container.
- **Lab subnets**: pinned in `lab/compose/lab.yml` (one fixed /24 per network). The gate on the Mac and the executor
  both read the same fixed list; no new read path into the lab.

## Left to the builder

Executor framework (stdlib vs a small Starlette image), exact prompt wording, drawer layout details,
respond delay and cooldown values, how the board polls contained state.
