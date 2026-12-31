CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE assets (
    asset_id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    source_system       TEXT NOT NULL CHECK (source_system IN ('azure', 'entra_id', 'github', 'hris', 'jira')),
    external_id         TEXT NOT NULL,
    asset_type          TEXT NOT NULL,
    owner_ref           TEXT,
    metadata_json       JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_system, external_id)
);

CREATE TABLE evidence_envelopes (
    evidence_id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    asset_id            UUID REFERENCES assets(asset_id) ON DELETE SET NULL,
    source_system       TEXT NOT NULL CHECK (source_system IN ('azure', 'entra_id', 'github', 'hris', 'jira')),
    idempotency_key     TEXT NOT NULL UNIQUE,
    collected_at        TIMESTAMPTZ NOT NULL,
    valid_until         TIMESTAMPTZ NOT NULL,
    sha256_hash         CHAR(64) NOT NULL,
    raw_payload         JSONB NOT NULL,
    normalized_payload  JSONB NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_evidence_asset_time ON evidence_envelopes (asset_id, collected_at DESC);
CREATE INDEX idx_evidence_validity ON evidence_envelopes (valid_until);

CREATE TABLE policies (
    policy_id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    control_code        TEXT NOT NULL,
    framework           TEXT NOT NULL,
    version             TEXT NOT NULL,
    rego_bundle_sha256  CHAR(64) NOT NULL,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (control_code, version)
);

CREATE TABLE control_evaluations (
    evaluation_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    policy_id           UUID NOT NULL REFERENCES policies(policy_id),
    asset_id            UUID NOT NULL REFERENCES assets(asset_id),
    evidence_id         UUID NOT NULL REFERENCES evidence_envelopes(evidence_id),
    status              TEXT NOT NULL CHECK (status IN ('PASS', 'FAIL', 'UNKNOWN', 'ERROR')),
    reason_codes        JSONB NOT NULL DEFAULT '[]'::jsonb,
    evaluated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    effective_from      TIMESTAMPTZ NOT NULL DEFAULT now(),
    superseded_at       TIMESTAMPTZ
);

CREATE INDEX idx_eval_current ON control_evaluations (asset_id, policy_id) WHERE superseded_at IS NULL;
CREATE INDEX idx_eval_bitemporal ON control_evaluations (effective_from, superseded_at);

CREATE TABLE findings (
    finding_id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    evaluation_id       UUID NOT NULL REFERENCES control_evaluations(evaluation_id),
    severity            TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status              TEXT NOT NULL CHECK (status IN ('OPEN', 'IN_REMEDIATION', 'EXCEPTION_PENDING', 'RESOLVED')),
    owner_email         TEXT,
    jira_issue_key      TEXT,
    opened_at           TIMESTAMPTZ NOT NULL DEFAULT now(),
    resolved_at         TIMESTAMPTZ
);

CREATE TABLE exceptions (
    exception_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    finding_id          UUID NOT NULL REFERENCES findings(finding_id),
    approved_by         TEXT NOT NULL,
    justification       TEXT NOT NULL,
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE agent_audit_logs (
    run_id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    agent_role          TEXT NOT NULL CHECK (agent_role IN ('evidence_collector', 'risk_analyst', 'audit_reviewer')),
    finding_id          UUID REFERENCES findings(finding_id),
    model_id            TEXT NOT NULL,
    cited_evidence_ids  UUID[] NOT NULL DEFAULT '{}',
    citations_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    proposed_action     JSONB NOT NULL,
    approval_status     TEXT NOT NULL CHECK (approval_status IN ('PENDING', 'APPROVED', 'REJECTED', 'EXECUTED')),
    approved_by         TEXT,
    decided_at          TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
