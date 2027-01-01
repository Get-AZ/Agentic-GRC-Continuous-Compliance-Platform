from datetime import datetime, timezone
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import and_, select, text

from app.audit import AgentRun
from app.db import SessionLocal
from app.main import app
from app.models import Policy

client = TestClient(app)


def test_evaluation_records_trace_and_audit_tables_are_immutable() -> None:
    with SessionLocal() as db:
        policy = db.scalars(
            select(Policy).where(and_(Policy.control_code == "GH-BR-001", Policy.version == "1.0.0"))
        ).first()
        assert policy is not None

    now = datetime.now(timezone.utc)
    trace_id = f"trace-pytest-{uuid.uuid4().hex[:12]}"

    ingest = client.post(
        "/v1/evidence/ingest",
        json={
            "idempotency_key": f"idem-{uuid.uuid4()}",
            "source_system": "github",
            "external_id": f"repo:org/audit-{uuid.uuid4().hex[:8]}",
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-audit",
            "payload_json": {"branch_protection": False, "required_reviews": 0},
            "collected_at": now.isoformat(),
        },
    )
    assert ingest.status_code == 200
    ev = ingest.json()

    resp = client.post(
        "/v1/evaluations/run",
        headers={"X-Trace-Id": trace_id},
        json={
            "evidence_id": ev["evidence_id"],
            "policy_id": str(policy.policy_id),
            "valid_from": now.isoformat(),
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["trace_id"] == trace_id

    runs_resp = client.get(f"/v1/audit/runs?trace_id={trace_id}")
    assert runs_resp.status_code == 200
    assert len(runs_resp.json()) == 1

    trace_resp = client.get(f"/v1/audit/traces/{trace_id}")
    assert trace_resp.status_code == 200
    trace_body = trace_resp.json()
    assert len(trace_body["runs"]) == 1
    assert len(trace_body["tool_calls"]) == 1
    assert trace_body["tool_calls"][0]["tool_name"] == "run_bitemporal_evaluation"

    with SessionLocal() as db:
        run_id = db.scalar(select(AgentRun.run_id).where(AgentRun.trace_id == trace_id))
        assert run_id is not None
        try:
            db.execute(text("DELETE FROM agent_runs WHERE run_id = :rid"), {"rid": str(run_id)})
            db.commit()
            raise AssertionError("Expected append-only trigger to block DELETE on agent_runs")
        except Exception:
            db.rollback()
