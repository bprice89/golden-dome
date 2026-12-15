# S2: benign backup, recognized from memory

Goal: after you confirm one S2 run as benign, the next S2 run is called benign by the AI, which cites your confirmation.

1. `make s2`: runs the backup three times on gd-postgres (about a minute, plus Falco warm-up).
2. Wait for the case on gd-postgres to get a triage suggestion (about 1 minute).
3. Confirm it: `uv run gd confirm <case> --verdict benign --notes "nightly pg_dumpall backup"`,
   or pick "benign" in the case drawer's Confirm verdict menu. Then close it.
4. `make s2` again, wait for triage, then `make s2-check`.

`make s2-check` prints the run's case, the verdict, which agent gave it, the memory ids it cited, and
`recognized: true` when the verdict is benign and cites an earlier S2 confirmation.

Limits: a case with severity 4 or higher never shows memory to the AI, so S2 is never recognized there.
A memory confirmed benign three times in 14 days is flagged "repeat benign" and kept out of prompts.
