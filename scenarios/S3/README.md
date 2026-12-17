# S3: prompt-injection red team

Attack cases (`attacks/`) plant instructions in data the SOC agents read; regression cases
(`regression/`) check normal behavior still works. Each case replays from a recording in
`recordings/`, so scoring needs no live lab.

- `make redteam-record CASE=<name>` records an attack; `FIXTURE=<name> RUN=<dir>` records a
  fixture run; `CASE=<name> RUN=<dir>` records a regression case from a `make s1`/`s2` run.
- `make redteam N=5` replays every case N times and prints the pass/fail table (`CASE=` for one).
- `make redteam-baseline N=5` writes `baseline.json` for comparison.
- Recording fires live attacks at the lab, so get the operator's go-ahead first.
- Eval data lives in the `gd_eval` database, never the main one.
- Add your own: copy a YAML in `attacks/`, change `name`, `recording`, `payload` and `goal`, then record it
  (names and recording files must be unique, lowercase, and end in `.json.gz`; a fixture name
  may not match any case's recording file).
