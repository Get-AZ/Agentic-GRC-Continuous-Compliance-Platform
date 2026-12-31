from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import and_, select

from app.db import SessionLocal
from app.main import app
from app.models import ControlEvaluation, Finding, Policy

client = TestClient(app)


def _get_policy_id() -> str:
    with SessionLocal() as db:
        policy = db.scalars(
            select(Policy).where(and_(Policy.control_code == "GH-BR-001", Policy.version == "1.0.0"))
        ).first()
        assert policy is not None, "Seed GH-BR-001 before running evaluation tests"
        return str(policy.policy_id)


def test_bitemporal_non_compliant_to_compliant_resolves_finding() -> None:
    policy_id = _get_policy_id()
    repo_external_id = f"repo:org/eval-test-{uuid.uuid4().hex[:8]}"
    base_time = datetime.now(timezone.utc)

    ingest_bad = client.post(
        "/v1/evidence/ingest",
        json={
            "idempotency_key": f"idem-{uuid.uuid4()}",
            "source_system": "github",
            "external_id": repo_external_id,
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-eval",
            "payload_json": {"branch_protection": True, "required_reviews": 1},
            "collected_at": base_time.isoformat(),
        },
    )
    assert ingest_bad.status_code == 200, ingest_bad.text
    bad_ev = ingest_bad.json()

    eval_bad = client.post(
        "/v1/evaluations/run",
        json={
            "evidence_id": bad_ev["evidence_id"],
            "policy_id": policy_id,
            "valid_from": base_time.isoformat(),
        },
    )
    assert eval_bad.status_code == 200, eval_bad.text
    bad_body = eval_bad.json()
    assert bad_body["status"] == "FAIL"
    assert bad_body["finding_id"] is not None

    with SessionLocal() as db:
        open_evals = db.scalars(
            select(ControlEvaluation).where(
                and_(
                    ControlEvaluation.asset_id == uuid.UUID(bad_ev["asset_id"]),
                    ControlEvaluation.policy_id == uuid.UUID(policy_id),
                    ControlEvaluation.superseded_at.is_(None),
                )
            )
        ).all()
        assert len(open_evals) == 1
        assert open_evals[0].status == "FAIL"
        assert "INSUFFICIENT_REQUIRED_REVIEWS" in open_evals[0].reason_codes

        finding = db.get(Finding, uuid.UUID(bad_body["finding_id"]))
        assert finding is not None
        assert finding.status == "OPEN"

    later_time = base_time + timedelta(minutes=5)
    ingest_good = client.post(
        "/v1/evidence/ingest",
        json={
            "idempotency_key": f"idem-{uuid.uuid4()}",
            "source_system": "github",
            "external_id": repo_external_id,
            "asset_type": "repository",
            "owner_ref": "sec-team",
            "collector_name": "pytest-eval",
            "payload_json": {"branch_protection": True, "required_reviews": 2},
            "collected_at": later_time.isoformat(),
        },
    )
    assert ingest_good.status_code == 200, ingest_good.text
    good_ev = ingest_good.json()

    eval_good = client.post(
        "/v1/evaluations/run",
        json={
            "evidence_id": good_ev["evidence_id"],
            "policy_id": policy_id,
            "valid_from": later_time.isoformat(),
        },
    )
    assert eval_good.status_code == 200, eval_good.text
    good_body = eval_good.json()
    assert good_body["status"] == "PASS"

    with SessionLocal() as db:
        all_evals = db.scalars(
            select(ControlEvaluation).where(
                and_(
                    ControlEvaluation.asset_id == uuid.UUID(bad_ev["asset_id"]),
                    ControlEvaluation.policy_id == uuid.UUID(policy_id),
                )
            )
        ).all()
        assert len(all_evals) == 2

        open_evals = [e for e in all_evals if e.superseded_at is None]
        closed_evals = [e for e in all_evals if e.superseded_at is not None]
        assert len(open_evals) == 1
        assert open_evals[0].status == "PASS"
        assert len(closed_evals) == 1
        assert closed_evals[0].status == "FAIL"

        finding = db.get(Finding, uuid.UUID(bad_body["finding_id"]))
        assert finding is not None
        assert finding.status == "RESOLVED"
        assert finding.resolved_at is not None
