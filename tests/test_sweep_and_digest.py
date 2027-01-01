from datetime import datetime, timedelta, timezone
import hashlib
import json
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import and_, select

from app.db import SessionLocal
from app.main import app
from app.models import Finding, Policy
from app.workflows import FindingException

client = TestClient(app)


def test_sweep_expires_exception_and_packet_sha256_verifies() -> None:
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
            "external_id": f"repo:org/sweep-{uuid.uuid4().hex[:8]}",
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-sweep",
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
            "justification": "Short exception window for sweep test",
            "expires_at": (now + timedelta(hours=1)).isoformat(),
        },
    )
    assert req_exc.status_code == 200
    exc_id = req_exc.json()["exception_id"]

    decide_exc = client.post(
        f"/v1/workflows/exceptions/{exc_id}/decide",
        json={"approver_email": "ciso@example.com", "approve": True},
    )
    assert decide_exc.status_code == 200

    with SessionLocal() as db:
        exc_row = db.get(FindingException, uuid.UUID(exc_id))
        assert exc_row is not None
        exc_row.expires_at = now - timedelta(minutes=1)
        db.commit()

    sweep = client.post("/v1/evaluations/sweep")
    assert sweep.status_code == 200, sweep.text
    assert sweep.json()["expired_exceptions"] >= 1

    with SessionLocal() as db:
        finding = db.get(Finding, uuid.UUID(finding_id))
        assert finding is not None
        assert finding.status == "OPEN"
        assert finding.resolved_at is None

    packet = client.get("/v1/audit/packets/SOC2")
    assert packet.status_code == 200
    payload = packet.json()
    digest = payload.pop("packet_sha256")
    payload.pop("generated_at")
    expected = hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == expected


def test_exception_request_rejects_expires_at_beyond_max_ttl() -> None:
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
            "external_id": f"repo:org/ttl-{uuid.uuid4().hex[:8]}",
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-ttl",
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

    resp = client.post(
        f"/v1/workflows/findings/{finding_id}/exceptions/request",
        json={
            "requested_by": "eng-lead",
            "approver_email": "ciso@example.com",
            "justification": "Excessive TTL window for policy check",
            "expires_at": (now + timedelta(days=95)).isoformat(),
        },
    )
    assert resp.status_code == 400
