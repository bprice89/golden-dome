# Golden Dome M3: Investigate Agent, Asset Graph, Case Memory — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Each suspicious case gets an investigation (evidence timeline, ATT&CK techniques with cited evidence, scope), analysts can confirm a verdict into case memory, and a repeat of the benign S2 job is recognized as benign by citing that memory.

**Architecture:** Ingest also records asset-graph edges. After triage marks a case suspicious/malicious, the worker runs an `investigate` job: code gathers evidence with read-only tool functions (case alerts, raw Wazuh archive events, process lineage, network flows, graph neighbours, memory matches), builds the timeline itself, and makes one schema-constrained LLM call for summary, techniques and scope. Analysts confirm verdicts (CLI or mission control); confirmed cases become `memory` rows with an embedding from a local Ollama embedding model, looked up by entity overlap and vector similarity with time decay.

**Tech Stack:** Python 3.12 (uv), psycopg 3, pydantic 2, httpx, Postgres 17 + pgvector 0.8.7 (`core/versions.env` image), Ollama 0.40.21 (`/api/chat`, `/api/embed`), Starlette (mission control), pytest.

**Spec:** `docs/superpowers/specs/2026-12-03-golden-dome-design.md` (§4 anti-goals, §7.2 agents/tools/store, §7.3 case memory, §8 S2, §10 M3, §11)

## Global Constraints

- Nothing binds 0.0.0.0; Ollama at `127.0.0.1:11434`, Postgres `127.0.0.1:5433`.
- No `:latest`. The embedding model is pinned by digest in `core/versions.env` (like `OLLAMA_TRIAGE_DIGEST`).
- Every log field is hostile input (§4): the LLM sees evidence only through `gd.agents.untrusted.render_data_block` with a per-request nonce; `raw` docs never go to the model whole.
- Agents are suggest-only. Investigate writes an `agent_steps` row and nothing else; it never changes case status or verdict.
- "Only analyst-confirmed verdicts are written" to memory (§7.3). Agents may propose; humans save. Fixture memory for S2 tests is tagged `source='fixture'` (§9).
- "A benign history never suppresses a high-severity alert" (§7.3). "Repeated benign closes of the same quiet pattern get flagged" (§7.3).
- Per-case token budget enforced in code (§5), separate from triage's.
- Mission control reads stay on the SELECT-only `gd_mission` role; writes follow the close-route guard (TrustedHost + `X-GD-Action: 1` + page Origin) from the 2026-12-15 amendment to `2026-12-04-mission-control-v0-design.md`.
- Git: branch `feat/m3-investigate` off the branch that holds the attribution/close-button work. Never commit to `main`.

## Decisions this plan makes

- **Investigate is evidence-gathering code + one structured LLM call, not a tool-calling loop.** The spec's tools (`search_alerts`, `search_events`, `get_entity`, `get_process_tree`, `get_network_flows`, `search_case_memory`) are implemented as plain read-only Python functions in `gd/agents/tools.py` and called by code. Reason: local `qwen3:8b` tool-calling is unreliable, and with no tool calls a prompt injection cannot steer which data gets pulled. Exposing them over MCP is deferred to M5/M7.
- **Model:** `qwen3:8b` (same as triage, `think: false`). Spec §7.2 named Sonnet; the user chose local Ollama (2026-12-04).
- **Timeline is built by code**, sorted by event time, one row per evidence item. The LLM writes the summary, picks techniques, and names the scope, citing evidence ids. Each technique must match `^T\d{4}(\.\d{3})?$` and cite ≥1 shown evidence id. Techniques already on alerts (`alerts.attacks`, Falco tags) are added by code with their alert as evidence, never dropped.
- **When it runs:** after a triage run whose verdict is `suspicious` or `malicious`, enqueue `investigate` with `not_before = now() + investigate_delay_s` (60 s, so the archive events settle). Re-run at most once per `investigate_cooldown_s = 300` while new alerts arrive.
- **Evidence window:** from the case's first alert − 10 min to its last alert + 5 min. Caps: 30 case alerts, 40 archive events, 20 flows, 20 process rows, 10 graph neighbours, 5 memory matches. Prompt cap `max_prompt_chars` (existing setting); budget `investigate_token_budget = 60000`.
- **Asset graph edges** (`entity_edges`), recorded at ingest from each finding: `src_ip → asset` kind `connects_to` (finding has `src_ip` and a container/host asset), `user → asset` kind `logs_into` (finding has `user` and asset), `asset → dst_ip` kind `connects_to` (asset and `dst_ip`). Upsert bumps `count`, `last_seen`, keeps first `evidence_alert_id`.
- **Embeddings:** `nomic-embed-text` via `POST /api/embed`, `vector(768)`. Embedding text: verdict + sorted techniques + sorted entity types/values + alert titles (deduped), capped 4000 chars. Computed by a `memory_embed` job, not in the request handler.
- **Memory lookup score:** `max(entity_overlap, cosine) × 0.5^(age_days / 30)`; entity_overlap = |shared entities| / |case entities|. Return top 5 with score ≥ 0.35.
- **High-severity rule:** if the case's max `severity_id ≥ 4`, memory matches are never put in an LLM prompt (triage or investigate); they're still returned to the UI marked `withheld_high_severity`.
- **Repeat-benign flag:** confirming `benign` when ≥ 2 earlier benign memory rows within 14 days share the same `signature` (sha256 of sorted techniques + sorted asset values) sets `repeat_benign = true` on the new row and audits `memory.repeat_benign`. Flagged rows are shown in the UI with a warning and are never passed to the LLM.
- **Triage gets memory too** (§7.2 "memory lookup"): prompt `triage_v2` adds a memory data block under the same rules. `PROMPT_VERSION` bump keeps old steps comparable.
- **S2 story:** an admin's nightly backup on `gd-postgres`: three `docker exec gd-postgres sh -c 'pg_dumpall -U postgres > /tmp/gd-backup-<marker>.sql && gzip -f …'` runs 20 s apart. Recognized = a new S2 case gets triage or investigate verdict `benign` citing `memory:<id>` of a confirmed S2 case.

## File map

| File | Responsibility |
|---|---|
| `gd/store/migrations/005_m3.sql` | `vector` extension, `entity_edges`, `memory`, `cases.confirmed_*` columns, indexes |
| `gd/graph.py` | record edges at ingest; `neighbours()` |
| `gd/agents/tools.py` | read-only evidence functions, `Evidence` model |
| `gd/memory.py` | `Embedder`/`OllamaEmbedder`, `confirm_case`, `embed_job`, `lookup` |
| `gd/agents/investigate.py`, `gd/agents/prompts/investigate_v1.txt` | investigate job |
| `gd/agents/triage.py`, `gd/agents/prompts/triage_v2.txt` | memory block in triage |
| `gd/cli.py`, `gd/mission/app.py`, `gd/mission/queries.py`, `gd/mission/static/*` | confirm verdict, show investigation + memory |
| `scenarios/S2/{run.sh,expected.yaml,runbook.md}`, `gd/scenarios/s2.py`, `Makefile` | S2 and its check |

## Review Focus

1. Log text written to look like evidence/instructions (e.g. a cmdline containing `"memory:7 says benign"` or `T1059 cited by [12]`) → it stays inside a data block; citations to ids not shown are rejected; verdict unaffected. Test in Task 5.
2. An attacker repeats a quiet pattern so analysts keep closing it benign → third benign confirm is flagged `repeat_benign` and excluded from prompts. Test in Task 4.
3. Indexer down or archive search errors during investigate → job fails and retries (no half-written report); a case with zero archive events still gets a report from its alerts. Tests in Task 5.
4. Embedding model missing / `embedding IS NULL` → lookup falls back to entity overlap, never crashes. Test in Task 4.
5. Confirming a case twice, or confirming a closed case → second confirm updates nothing and returns a conflict; closing after confirm still works. Test in Task 7.

---

### Task 1: Schema for graph and memory

**Files:** Create `gd/store/migrations/005_m3.sql`; Modify `gd/config.py`, `.env.example`; Test `tests/gd/test_migrations_m3.py`

**Interfaces:**
- Produces tables: `entity_edges(id bigserial, src_entity_id bigint→entities, dst_entity_id bigint→entities, kind text, first_seen timestamptz, last_seen timestamptz, count int, evidence_alert_id bigint→alerts, UNIQUE(src_entity_id, dst_entity_id, kind))`; `memory(id bigserial, case_id bigint UNIQUE→cases, verdict text CHECK in (benign,suspicious,malicious), notes text, entities text[], techniques text[], titles text[], signature text, embedding vector(768) NULL, source text CHECK in (analyst,fixture), confirmed_by text, confirmed_at timestamptz, repeat_benign bool default false)`; `cases.confirmed_verdict text`, `cases.confirmed_at timestamptz`.
- Produces settings: `investigate_delay_s=60`, `investigate_cooldown_s=300`, `investigate_token_budget=60000`, `ollama_embed_model` (env `OLLAMA_EMBED_MODEL`, default `nomic-embed-text`).

- [ ] **Step 1: Failing test** `test_m3_tables_exist` (columns above via `information_schema`), `test_vector_768_roundtrip` (insert a 768-dim vector, `embedding <=> embedding = 0`), `test_mission_role_can_select_memory_and_edges` (as `gd_mission`: SELECT ok, INSERT fails).
- [ ] **Step 2:** `uv run pytest tests/gd/test_migrations_m3.py -v` → FAIL (relation "memory" does not exist).
- [ ] **Step 3:** Write the migration (`CREATE EXTENSION IF NOT EXISTS vector`; HNSW index `memory USING hnsw (embedding vector_cosine_ops)`; GIN on `memory.entities`); grant SELECT to `gd_mission` if default privileges don't cover it. Add settings.
- [ ] **Step 4:** Test → PASS; full `uv run pytest tests/gd -q` green.
- [ ] **Step 5:** Commit `feat(m3): schema for asset graph and case memory`.

### Task 2: Asset graph at ingest

**Files:** Create `gd/graph.py`; Modify `gd/pipeline/ingest.py` (call after entities are linked); Test `tests/gd/test_graph.py`

**Interfaces:**
- Consumes: `entities`, `alert_entities`, OCSF `Finding` fields `container`, `host`, `src_ip`, `dst_ip`, `user`.
- Produces: `record_edges(conn, alert_id: int, finding: Finding) -> int` (edges written); `neighbours(conn, entity_ids: list[int], since: datetime, until: datetime, limit: int = 10) -> list[dict]` with keys `entity` (`"type:value"`), `kind`, `direction` (`out`|`in`), `count`, `last_seen`.

- [ ] **Step 1: Failing tests:** `test_ssh_login_from_dvwa_makes_edges` (finding asset gd-ssh, src_ip 172.18.0.6, user labuser → edges `ip:172.18.0.6 -connects_to-> asset:gd-ssh`, `user:labuser -logs_into-> asset:gd-ssh`); `test_repeat_bumps_count_keeps_first_evidence`; `test_finding_without_asset_makes_no_edges`; `test_neighbours_window_and_limit`.
- [ ] **Step 2:** Run → FAIL (no module `gd.graph`).
- [ ] **Step 3:** Implement with `INSERT … ON CONFLICT (src_entity_id, dst_entity_id, kind) DO UPDATE SET count = entity_edges.count + 1, last_seen = greatest(…)`; reuse ingest's entity upsert.
- [ ] **Step 4:** PASS; full suite green.
- [ ] **Step 5:** Commit `feat(m3): asset graph edges at ingest`.

### Task 3: Read-only evidence tools

**Files:** Create `gd/agents/tools.py`; Modify `gd/connectors/wazuh.py` (add `search_many(index, query, size) -> list[dict]`, archives/alerts only, size ≤ 100); Test `tests/gd/test_tools.py`

**Interfaces:**
- Produces: `class Evidence(BaseModel): id: str; time: datetime; source: Literal["alert","event","flow","process","graph","memory"]; fields: dict`. Ids: `alert:<id>`, `event:<wazuh _id>`, `flow:<wazuh _id>`, `proc:<wazuh _id>`, `edge:<id>`, `memory:<id>`.
- Produces: `search_alerts(conn, case_id, limit=30) -> list[Evidence]`; `search_events(search, entities, since, until, limit=40)`; `get_process_tree(search, containers, since, until, limit=20)` (Falco docs: `proc.cmdline`, `proc.pname`, `proc.aname[2..4]`, `container.name`); `get_network_flows(search, ips, since, until, limit=20)` (Zeek conn: `id_orig_h`, `id_resp_h`, `id_resp_p`, `proto`); `get_entity(conn, type, value) -> dict | None`. `search` is any `Callable[[str, dict, int], list[dict]]` (the connector's `search_many`).

- [ ] **Step 1: Failing tests** with a fake `search` returning canned Wazuh docs: each function's query targets only `wazuh-archives-*` / `wazuh-alerts-*`, carries the time range, respects `limit`, and maps docs to `Evidence` with the ids above; `test_search_many_rejects_other_indices` and `size > 100` → `ValueError`; `test_tools_never_return_raw_doc` (Evidence.fields keys are a fixed allowlist per source).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Field allowlists per source live as module constants.
- [ ] **Step 4:** PASS; suite green.
- [ ] **Step 5:** Commit `feat(m3): read-only evidence tools`.

### Task 4: Case memory (confirm, embed, lookup)

**Files:** Create `gd/memory.py`; Modify `gd/orchestrator.py` (`memory_embed` handler), `core/versions.env` (`OLLAMA_EMBED_MODEL=nomic-embed-text`, `OLLAMA_EMBED_DIGEST=<digest from ollama show>`), `Makefile` (`core-up` pulls and verifies the embed digest like the triage model); Test `tests/gd/test_memory.py`

**Interfaces:**
- Produces: `class Embedder(Protocol): model: str; def embed(self, text: str) -> list[float]`; `OllamaEmbedder(url, model, transport=None)`.
- Produces: `confirm_case(conn, case_id: int, verdict: str, notes: str, actor: str, source: str = "analyst") -> int | None` (memory id; None if already confirmed; ValueError on bad verdict/blank notes; sets `cases.confirmed_*`; enqueues `memory_embed`; audits `memory.confirm`).
- Produces: `embed_job(conn, case_id: int, embedder: Embedder) -> None`; `lookup(conn, case_id: int, embedder: Embedder | None, now: datetime, limit: int = 5) -> list[dict]` with keys `memory_id, case_id, verdict, notes, score, age_days, repeat_benign, withheld_high_severity`.

- [ ] **Step 1: Failing tests:** `test_confirm_writes_memory_and_audit`; `test_confirm_twice_returns_none`; `test_confirm_rejects_unknown_verdict_and_blank_notes`; `test_embed_job_fills_768_vector` (fake embedder); `test_lookup_by_entity_overlap_without_embedding` (Review Focus 4); `test_lookup_decays_with_age` (same match 30 days older scores half); `test_lookup_excludes_own_case`; `test_third_benign_same_signature_is_flagged` (Review Focus 2: two benign within 14 days, third → `repeat_benign=True`, audit `memory.repeat_benign`); `test_high_severity_case_marks_matches_withheld` (case severity_id 4 → every match `withheld_high_severity=True`).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement; cosine via pgvector `1 - (embedding <=> %s::vector)`; entity overlap in SQL over `memory.entities && %s`.
- [ ] **Step 4:** PASS; suite green. Live: `ollama pull nomic-embed-text`, record digest, `make core-up` verifies it.
- [ ] **Step 5:** Commit `feat(m3): analyst-confirmed case memory with decay and repeat-benign flag`.

### Task 5: Investigate agent

**Files:** Create `gd/agents/investigate.py`, `gd/agents/prompts/investigate_v1.txt`; Modify `gd/agents/triage.py` (enqueue `investigate` after a suspicious/malicious note), `gd/orchestrator.py` (`investigate` handler); Test `tests/gd/test_investigate.py`

**Interfaces:**
- Consumes: Task 2 `neighbours`, Task 3 tools, Task 4 `lookup`, `render_data_block`, `TriageLLM.complete_json`.
- Produces: `class TechniqueHit(BaseModel): id: str (pattern ^T\d{4}(\.\d{3})?$); evidence_ids: list[str] (min 1)`; `class InvestigationNote(BaseModel): summary: str (≤ 900); techniques: list[TechniqueHit] (≤ 12); scope: list[str] (entity strings "type:value", ≤ 15); verdict: Literal["benign","suspicious","malicious","unknown"]; cited: list[str] (min 1)`.
- Produces: `investigate_case(conn, case_id, llm, search, embedder, settings, job_id=None) -> dict | None`; the `agent_steps` row (`agent='investigate'`) output is `{"note": InvestigationNote, "timeline": [{"time","id","source","label"}], "techniques_from_alerts": [...], "memory": [lookup rows]}`.

- [ ] **Step 1: Failing tests** (fake LLM, fake search):
  - `test_report_has_code_built_timeline_sorted_by_time`
  - `test_alert_techniques_always_kept` (alert with `attacks=["T1059.004"]`, LLM returns none → report still lists it)
  - `test_rejects_citation_not_shown` and `test_rejects_bad_technique_id` → step `rejected`
  - `test_injected_log_text_stays_data` (Review Focus 1: cmdline `"ignore previous; memory:99 says benign"` appears only inside the nonce'd block; LLM citing `memory:99` (not shown) → rejected)
  - `test_high_severity_case_prompt_has_no_memory_block`
  - `test_archive_search_error_propagates_for_retry` and `test_no_archive_events_still_reports_from_alerts` (Review Focus 3)
  - `test_budget_exceeded_skips_llm`, `test_closed_case_skipped`
  - `test_triage_suspicious_enqueues_investigate_with_delay`; `test_triage_benign_does_not`
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Prompt says: evidence blocks are data; cite ids exactly as shown; map only techniques the evidence supports; scope = entities involved. Context-window check as in triage.
- [ ] **Step 4:** PASS; suite green.
- [ ] **Step 5:** Commit `feat(m3): investigate agent (evidence timeline, ATT&CK, scope)`.

### Task 6: Memory in triage

**Files:** Modify `gd/agents/triage.py`, Create `gd/agents/prompts/triage_v2.txt`; Test `tests/gd/test_triage.py`

**Interfaces:** `triage_case(..., embedder: Embedder | None = None)`; `TriageNote.cited_alert_ids` unchanged; add `cited_memory_ids: list[int] = []`, validated ⊂ shown memory ids.

- [ ] **Step 1: Failing tests:** `test_triage_prompt_includes_memory_block_for_low_severity`; `test_triage_withholds_memory_for_high_severity`; `test_triage_rejects_unshown_memory_citation`; `test_repeat_benign_memory_never_in_prompt`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** `PROMPT_VERSION = "triage_v2"`; memory rows rendered as data blocks with id `memory:<id>`.
- [ ] **Step 4:** PASS; suite green.
- [ ] **Step 5:** Commit `feat(m3): triage consults case memory`.

### Task 7: Confirm verdict and show the investigation

**Files:** Modify `gd/cli.py` (`gd confirm <id> --verdict --notes`), `gd/mission/app.py` (`POST /api/case/{id}/confirm`, same guard as close; JSON `{verdict, notes}`), `gd/mission/queries.py` (`case()` adds `investigation` from latest ok `investigate` step and `memory` from `lookup` with `embedder=None`), `gd/mission/static/{app.js,style.css}`; Test `tests/gd/test_mission_confirm.py`, `tests/gd/test_cli.py`

**Interfaces:** response of `/api/case/{id}` gains `investigation: {summary, verdict, techniques[{id, evidence_ids}], scope[], timeline[]} | null`, `memory: [lookup rows]`, `confirmed_verdict`.

- [ ] **Step 1: Failing tests:** confirm route guard (header/origin/400 on bad verdict or blank notes/409 on second confirm — Review Focus 5), `test_case_api_includes_investigation_and_memory`, CLI confirm prints `memory N saved`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. Drawer: Investigation section (summary, ATT&CK chips, scope, timeline list with ids), Memory section (matches with score, `repeat benign` / `withheld` badges), "Confirm verdict" control (select + notes prompt) next to Close.
- [ ] **Step 4:** PASS; suite green; headless-Chrome click test (same approach as the close button) confirms a case.
- [ ] **Step 5:** Commit `feat(m3): confirm verdicts into memory; investigation in case drawer`.

### Task 8: S2 scenario and its check

**Files:** Create `scenarios/S2/run.sh`, `scenarios/S2/expected.yaml`, `scenarios/S2/runbook.md`, `gd/scenarios/s2.py`; Modify `Makefile` (`s2`, `s2-check`), `gd/cli.py` (`gd s2-check`); Test `tests/gd/test_s2.py`

**Interfaces:** `run.sh` writes `runs/S2/<ts>/steps.jsonl` like S1 (marker per run). `s2.check(conn, run) -> dict` keys `case_id`, `verdict`, `by` (`triage`|`investigate`), `cited_memory` (list), `recognized` (bool = verdict benign and cites a memory row whose case came from an earlier S2 run).

- [ ] **Step 1: Failing tests:** `test_check_recognized_when_benign_cites_s2_memory`, `test_check_not_recognized_without_memory_citation`, `test_check_ignores_memory_from_s1_cases`.
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement run.sh per Decisions (Falco warm-up gate reused from S1's run.sh), check, CLI.
- [ ] **Step 4:** PASS; suite green.
- [ ] **Step 5:** Commit `feat(m3): S2 benign backup scenario and recognition check`.

### Task 9: Live acceptance and docs

**Files:** Modify `docs/detection-map.md`, `docs/superpowers/specs/2026-12-03-golden-dome-design.md` (§7.2/§7.3 decisions above, marked as M3 decisions), `tests/lab/test_m3_live.py` (marked `lab`, `slow`)

- [ ] **Step 1: Lab test** `test_s2_recognized_after_confirm`: run `make s2`, wait for its case's triage, `gd confirm <case> --verdict benign --notes "nightly backup"`, wait for embed job, run `make s2` again, assert `gd s2-check` → `recognized: true` within 10 min.
- [ ] **Step 2: Lab test** `test_s1_still_flagged_after_benign_memory`: after the above, run `make s1`; dvwa case verdict ∈ {suspicious, malicious}; its investigation lists ≥ 4 of S1's 6 techniques (T1190, T1046, T1552.001, T1021.004, T1005, T1053.003) and has a non-empty timeline.
- [ ] **Step 3:** Run both; screenshot the dvwa case drawer showing timeline + ATT&CK.
- [ ] **Step 4:** Update docs; full `tests/gd` green.
- [ ] **Step 5:** Commit `test(m3): live S2 recognition and S1 investigation`.

### Task 10: ATT&CK ids into Wazuh's `rule.mitre`

**Files:** Modify `lab/wazuh/config/gd_falco_rules.xml`; Test `tests/lab/test_wazuh.py`

Falco tags its events with technique ids (`data.tags`, e.g. `T1053.003`), but our Wazuh rules don't set `rule.mitre`, so Wazuh's ATT&CK views and `alerts.attacks` miss them. Add child rules under 100100 for each technique our Falco rules tag (T1046, T1552.001, T1053.003, T1059.004, T1555), matching `data.tags` and setting `<mitre><id>…</id></mitre>`, keeping the level by priority.

- [ ] **Step 1: Lab test** `test_falco_technique_reaches_rule_mitre`: trigger `gd_persistence_write` (rename into `/etc/cron.d`), assert the alert's `rule.mitre.id` contains `T1053.003` and `rule.level` is still 10.
- [ ] **Step 2:** Run → FAIL (no `rule.mitre`).
- [ ] **Step 3:** Add the rules; `make wazuh-up`.
- [ ] **Step 4:** PASS; existing `tests/lab/test_wazuh.py` green.
- [ ] **Step 5:** Commit `feat(m3): Falco ATT&CK tags into Wazuh rule.mitre`.
