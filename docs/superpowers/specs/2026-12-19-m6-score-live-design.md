# M6: scored live runs (`make score-live`)

Decided 2026-12-19: no Caldera (see the main spec, §10). M6 = replay regression cases (S6 added) plus
this: one command that runs the scenario scripts against the live lab and scores the whole pipeline.

## What a run does

`gd score-live [--scen S1,S5,S6] [--from RUN_DIR] [--write-baseline]` (`make score-live`).

For each scenario, one at a time:

1. **Preflight.** Orchestrator running, gd-dvwa not contained, no open case on the scenario's hosts (an
   open case would absorb the run's alerts). S5 needs the k8s box up, S6 the laptop. Refuse, don't fix.
2. **Attack.** Run the scenario's `run.sh` (live lab traffic). `--from RUN_DIR` skips this and scores an
   existing run: no traffic, used for tests and re-scoring.
3. **Wait for the agents.** Until every case opened in the run window has finished triage and, when
   triage says suspicious/malicious, investigate and respond. Bounded: 10 minutes per scenario.
4. **Score** (below), then **close** the run's cases (audited, reason names the run) so the next
   scenario starts clean. Closing also rejects their undecided proposals (#27). `--keep-open` skips this.

## Scores per scenario

| Score | From | Pass |
|---|---|---|
| Steps detected | existing `s1.score` against `expected.yaml` | = expected count |
| Median time to detect | same | reported |
| Median time to triage | first ok triage per detected alert (as the Attack run panel) | reported |
| Verdict | triage verdict of each case in the window | every case suspicious or malicious |
| Containment proposed | agent proposals that passed the policy gate, on a host in `expected.yaml`'s new `contain: [...]` | at least one |
| Time to proposal | first such proposal minus the first step's start | reported |

No action is ever approved by the harness. The spec's "harness approver" is left out: it would be a
scripted click, and the M4 anti-goal is that nothing acts without a human. Time to contain is therefore
time to *proposal*.

## Output and baseline

- `runs/score-live/<ts>/score.json` and a printed table.
- `scenarios/score-live-baseline.json`, written with `--write-baseline`, per scenario.
- Exit 1 if, against the baseline, steps detected drops, a verdict goes benign, or containment that was
  proposed no longer is. Times are reported, not gated (one live run is too noisy).

## Reuse

- `gd/scenarios/score_live.py` calls the existing `s1.score` and `first_ok_triage`. The Attack run panel's
  code in `gd/mission/app.py` is left as is (a small overlap, not worth a refactor).
- A run's cases are the cases holding the alerts its steps matched, so unrelated noise cases don't count.
- `run.sh` scripts unchanged.

## Out of scope

S5 replay (its alerts carry no step markers), N>1 live runs per scenario, auto-approval, Caldera.
