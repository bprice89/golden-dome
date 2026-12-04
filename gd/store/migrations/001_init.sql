CREATE TABLE connector_state (
    name text PRIMARY KEY,
    cursor_ts timestamptz NOT NULL
);

CREATE TABLE alerts (
    id bigserial PRIMARY KEY,
    uid text NOT NULL UNIQUE,              -- source doc id (Wazuh _id)
    source text NOT NULL,
    time timestamptz NOT NULL,
    severity_id smallint NOT NULL,
    title text NOT NULL,
    rule_id text NOT NULL,
    attacks text[] NOT NULL DEFAULT '{}',
    finding jsonb,                          -- OCSF Detection Finding
    raw jsonb,                              -- untouched source doc; never sent to an LLM whole
    injection_flags text[] NOT NULL DEFAULT '{}',
    ingested_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE entities (
    id bigserial PRIMARY KEY,
    type text NOT NULL,
    value text NOT NULL,
    UNIQUE (type, value)
);

CREATE TABLE alert_entities (
    alert_id bigint NOT NULL REFERENCES alerts(id),
    entity_id bigint NOT NULL REFERENCES entities(id),
    PRIMARY KEY (alert_id, entity_id)
);

CREATE TABLE cases (
    id bigserial PRIMARY KEY,
    status text NOT NULL DEFAULT 'open',
    opened_at timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL,
    severity_id smallint NOT NULL,
    title text NOT NULL,
    triage_verdict text,
    triage_severity text,
    triage_summary text,
    triage_at timestamptz
);

CREATE TABLE case_alerts (
    case_id bigint NOT NULL REFERENCES cases(id),
    alert_id bigint NOT NULL UNIQUE REFERENCES alerts(id),
    PRIMARY KEY (case_id, alert_id)
);

CREATE TABLE jobs (
    id bigserial PRIMARY KEY,
    kind text NOT NULL,
    case_id bigint REFERENCES cases(id),
    status text NOT NULL DEFAULT 'pending',  -- pending | running | done | dead
    attempts int NOT NULL DEFAULT 0,
    locked_until timestamptz,
    last_error text,
    not_before timestamptz NOT NULL DEFAULT now(),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX jobs_one_pending ON jobs (kind, case_id) WHERE status = 'pending';

CREATE TABLE agent_steps (
    id bigserial PRIMARY KEY,
    case_id bigint NOT NULL REFERENCES cases(id),
    job_id bigint REFERENCES jobs(id),
    agent text NOT NULL,
    model text,
    prompt_version text,
    status text NOT NULL,                   -- ok | rejected | budget_exceeded | error
    input_alert_ids bigint[] NOT NULL DEFAULT '{}',
    output jsonb,
    input_tokens int NOT NULL DEFAULT 0,
    output_tokens int NOT NULL DEFAULT 0,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE audit_log (
    id bigserial PRIMARY KEY,
    ts timestamptz NOT NULL,
    actor text NOT NULL,
    action text NOT NULL,
    payload jsonb NOT NULL,
    prev_hash text NOT NULL,
    hash text NOT NULL
);
