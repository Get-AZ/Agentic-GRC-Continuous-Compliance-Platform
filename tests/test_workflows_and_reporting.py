from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import and_, delete, select

from app.db import SessionLocal
from app.main import app
from app.models import Finding, Policy
from app.workflows import (
    OutboxJob,
    claim_due_outbox_jobs,
    enqueue_outbox_job,
    record_outbox_outcome,
)

client = TestClient(app)


def test_outbox_retry_backoff_and_dead_letter() -> None:
    dedup = f"dedup-test-{uuid.uuid4()}"
    try:
            with SessionLocal() as db:
            enqueue_outbox_job(db, topic="jira_dispatch", dedup_key=dedup, payload={"ticket": "SEC-1"})
            enqueue_outbox_job(db, topic="jira_dispatch", dedup_key=dedup, payload={"ticket": "SEC-1"})

            jobs = db.scalars(select(OutboxJob).where(OutboxJob.dedup_key == dedup)).all()
            assert len(jobs) == 1
            job_id = jobs[0].job_id
            job = db.get(OutboxJob, job_id)
            assert job is not None
            job.max_attempts = 2
            db.commit()

            claimed = claim_due_outbox_jobs(db, limit=20)
            assert any(j.job_id == job_id for j in claimed)

            after_fail = record_outbox_outcome(db, job_id=job_id, success=False, error="503 upstream")
            assert after_fail.status == "RETRYING"
            assert after_fail.attempts == 1

            job = db.get(OutboxJob, job_id)
            assert job is not None
            job.next_attempt_at = datetime.now(timezone.utc) - timedelta(seconds=1)
            db.commit()

            claim_due_outbox_jobs(db, limit=20)
            dead = record_outbox_outcome(db, job_id=job_id, success=False, error="503 upstream")
            assert dead.status == "DEAD_LETTER"
            assert dead.attempts == 2

        finally:
            with SessionLocal() as db:
                db.execute(delete(OutboxJob).where(OutboxJob.dedup_key.like("dedup-test-%")))
                db.commit()


    finally:
        with SessionLocal() as db:
            db.execute(delete(OutboxJob).where(OutboxJob.dedup_key.like("dedup-test-%")))
            db.commit()


def test_exception_approval_dashboard_and_audit_packet() -> None:
    with SessionLocal() as db:
        policy = db.scalars(
            select(Policy).where(and_(Policy.control_code == "GH-BR-001", Policy.version == "1.0.0"))
        ).first()
        assert policy is not None

    now = datetime.now(timezone.utc)
    ingest = client.post(
        "/v1/evidence/ingest",
        json={
            "idempotency_key": f"idem-{uuid.uuid4()}",
            "source_system": "github",
            "external_id": f"repo:org/wf-{uuid.uuid4().hex[:8]}",
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-wf",
            "payload_json": {"branch_protection": False, "required_reviews": 0},
            "collected_at": now.isoformat(),
        },
    )
    assert ingest.status_code == 200
    ev = ingest.json()

    eval_resp = client.post(
        "/v1/evaluations/run",
        json={
            "evidence_id": ev["evidence_id"],
            "policy_id": str(policy.policy_id),
            "valid_from": now.isoformat(),
        },
    )
    assert eval_resp.status_code == 200
    finding_id = eval_resp.json()["finding_id"]
    assert finding_id is not None

    req_exc = client.post(
        f"/v1/workflows/findings/{finding_id}/exceptions/request",
        json={
            "requested_by": "eng-lead",
            "approver_email": "ciso@example.com",
            "justification": "Temporary migration window for branch rules",
            "expires_at": (now + timedelta(days=7)).isoformat(),
        },
    )
    assert req_exc.status_code == 200, req_exc.text
    exc_body = req_exc.json()
    assert exc_body["finding_status"] == "EXCEPTION_PENDING"

    decide_exc = client.post(
        f"/v1/workflows/exceptions/{exc_body['exception_id']}/decide",
        json={"approver_email": "ciso@example.com", "approve": True},
    )
    assert decide_exc.status_code == 200, decide_exc.text
    assert decide_exc.json()["finding_status"] == "RESOLVED"

    with SessionLocal() as db:
        finding = db.get(Finding, uuid.UUID(finding_id))
        assert finding is not None
        assert finding.status == "RESOLVED"
        assert finding.resolved_at is not None

    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert "Agentic GRC Compliance Dashboard" in dash.text

    packet = client.get("/v1/audit/packets/SOC2")
    assert packet.status_code == 200
    pkt_json = packet.json()
    assert pkt_json["framework"] == "SOC2"
    assert len(pkt_json["policies"]) >= 1
