CREATE TABLE IF NOT EXISTS agent_runs (
    run_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    trace_id TEXT NOT NULL,
    parent_run_id UUID REFERENCES agent_runs(run_id),
    agent_name TEXT NOT NULL,
    model_provider TEXT NOT NULL,
    model_name TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    system_prompt_version TEXT NOT NULL,
    policy_id UUID REFERENCES policies(policy_id),
    policy_version TEXT,
    evidence_sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN ('STARTED', 'SUCCEEDED', 'FAILED', 'BLOCKED')),
    input_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    output_summary_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    error_detail TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_agent_runs_trace_id ON agent_runs (trace_id);
CREATE INDEX IF NOT EXISTS ix_agent_runs_policy_id ON agent_runs (policy_id);

CREATE TABLE IF NOT EXISTS tool_calls (
    tool_call_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    run_id UUID NOT NULL REFERENCES agent_runs(run_id),
    trace_id TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_version TEXT NOT NULL DEFAULT '1.0',
    request_sha256 TEXT NOT NULL,
    response_sha256 TEXT,
    status TEXT NOT NULL CHECK (status IN ('OK', 'ERROR', 'TIMEOUT', 'DENIED')),
    latency_ms INTEGER NOT NULL CHECK (latency_ms >= 0),
    request_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    response_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    called_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS ix_tool_calls_run_id ON tool_calls (run_id);
CREATE INDEX IF NOT EXISTS ix_tool_calls_trace_id ON tool_calls (trace_id);

CREATE OR REPLACE FUNCTION prevent_audit_mutation() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'Audit table % is append-only; % is forbidden', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_agent_runs_immutable ON agent_runs;
CREATE TRIGGER trg_agent_runs_immutable
    BEFORE UPDATE OR DELETE ON agent_runs
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();

DROP TRIGGER IF EXISTS trg_tool_calls_immutable ON tool_calls;
CREATE TRIGGER trg_tool_calls_immutable
    BEFORE UPDATE OR DELETE ON tool_calls
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_mutation();
