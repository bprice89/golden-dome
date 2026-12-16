-- M4: containment actions. Agents and analysts propose; only an approval leads to execution.
CREATE TABLE actions (
    id bigserial PRIMARY KEY,
    case_id bigint NOT NULL REFERENCES cases(id),
    kind text NOT NULL CHECK (kind IN ('isolate_container', 'pause_container', 'block_ip', 'kill_process')),
    target text NOT NULL,
    params jsonb NOT NULL DEFAULT '{}',
    rationale text NOT NULL,
    cited text[] NOT NULL DEFAULT '{}',
    proposed_by text NOT NULL CHECK (proposed_by IN ('agent', 'analyst')),
    status text NOT NULL CHECK (status IN ('proposed', 'rejected_by_policy', 'rejected', 'approved', 'executed',
                                           'failed', 'undone')),
    policy_reason text,
    decided_by text,
    decided_at timestamptz,
    decision_note text,
    executed_at timestamptz,
    result jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX actions_case_idx ON actions (case_id);
