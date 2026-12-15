-- M3: asset graph edges and analyst-confirmed case memory (spec 7.2, 7.3).
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE entity_edges (
    id bigserial PRIMARY KEY,
    src_entity_id bigint NOT NULL REFERENCES entities(id),
    dst_entity_id bigint NOT NULL REFERENCES entities(id),
    kind text NOT NULL,                     -- connects_to | logs_into
    first_seen timestamptz NOT NULL,
    last_seen timestamptz NOT NULL,
    count int NOT NULL DEFAULT 1,
    evidence_alert_id bigint REFERENCES alerts(id),  -- first alert that showed this edge
    UNIQUE (src_entity_id, dst_entity_id, kind)
);
CREATE INDEX entity_edges_dst ON entity_edges (dst_entity_id);

-- Only analyst-confirmed verdicts (or test fixtures) live here; agents never write it.
CREATE TABLE memory (
    id bigserial PRIMARY KEY,
    case_id bigint NOT NULL UNIQUE REFERENCES cases(id),
    verdict text NOT NULL CHECK (verdict IN ('benign', 'suspicious', 'malicious')),
    notes text NOT NULL,
    entities text[] NOT NULL DEFAULT '{}',  -- "type:value"
    techniques text[] NOT NULL DEFAULT '{}',
    titles text[] NOT NULL DEFAULT '{}',
    signature text NOT NULL,                -- sha256(sorted techniques + sorted assets): the "pattern"
    embedding vector(768),                  -- filled by the memory_embed job
    source text NOT NULL CHECK (source IN ('analyst', 'fixture')),
    confirmed_by text NOT NULL,
    confirmed_at timestamptz NOT NULL,
    repeat_benign boolean NOT NULL DEFAULT false
);
CREATE INDEX memory_entities ON memory USING gin (entities);
CREATE INDEX memory_embedding ON memory USING hnsw (embedding vector_cosine_ops);

ALTER TABLE cases ADD COLUMN confirmed_verdict text, ADD COLUMN confirmed_at timestamptz;
