from datetime import datetime, timezone
from uuid import uuid4

from fastapi.testclient import TestClient

from app.connectors import AzureConnector, EntraIdConnector, GitHubConnector, HrisConnector
from app.main import app


def test_connectors_produce_idempotent_ingest_payloads() -> None:
    run_suffix = uuid4().hex[:8]
    ts = datetime(2027, 1, 1, 12, 0, tzinfo=timezone.utc)
    connectors = [AzureConnector(), EntraIdConnector(), GitHubConnector(), HrisConnector()]
    records = [rec for conn in connectors for rec in conn.collect(collected_at=ts)]
    assert len(records) == 5

    client = TestClient(app)
    first_statuses = []
    second_statuses = []

    for rec in records:
        payload = rec.to_ingest_payload()
        payload["idempotency_key"] = f"{payload['idempotency_key']}:{run_suffix}"

        r1 = client.post("/v1/evidence/ingest", json=payload)
        assert r1.status_code == 200, r1.text
        first_statuses.append(r1.json()["status"])

        r2 = client.post("/v1/evidence/ingest", json=payload)
        assert r2.status_code == 200, r2.text
        second_statuses.append(r2.json()["status"])
        assert r2.json()["evidence_id"] == r1.json()["evidence_id"]

    assert all(s == "created" for s in first_statuses)
    assert all(s == "duplicate" for s in second_statuses)
