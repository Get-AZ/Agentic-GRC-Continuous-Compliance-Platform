from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from app.db import SessionLocal
from app.main import app
from app.models import Asset, EvidenceEnvelope

client = TestClient(app)


def test_health_and_idempotent_evidence_ingest() -> None:
    health_resp = client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json() == {"status": "ok"}

    key = f"pytest-github-evidence-{uuid4()}"
    ext_id = f"repo:org/pytest-grc-repo-{uuid4()}"
    payload = {
        "idempotency_key": key,
        "source_system": "github",
        "external_id": ext_id,
        "asset_type": "repository",
        "owner_ref": "platform-sec",
        "collector_name": "branch_protection_collector",
        "payload_json": {"branch_protection": True, "required_reviews": 2},
        "collected_at": "2026-12-31T00:00:00Z",
    }

    try:
        r1 = client.post("/v1/evidence/ingest", json=payload)
        r2 = client.post("/v1/evidence/ingest", json=payload)

        assert r1.status_code == 200
        assert r2.status_code == 200

        d1 = r1.json()
        d2 = r2.json()
        assert d1["status"] == "created"
        assert d2["status"] == "duplicate"
        assert d1["evidence_id"] == d2["evidence_id"]
        assert d1["payload_sha256"] == d2["payload_sha256"]

        with SessionLocal() as db:
            rows = db.scalars(
                select(EvidenceEnvelope).where(EvidenceEnvelope.idempotency_key == key)
            ).all()
            assert len(rows) == 1
    finally:
        with SessionLocal() as db:
            db.execute(delete(EvidenceEnvelope).where(EvidenceEnvelope.idempotency_key == key))
            db.execute(
                delete(Asset).where(
                    Asset.source_system == "github",
                    Asset.external_id == ext_id,
                )
            )
            db.commit()
