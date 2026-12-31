from datetime import datetime, timedelta
import hashlib
import json
from typing import Any, Literal
from uuid import UUID

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.db import get_db
from app.evaluator import run_bitemporal_evaluation
from app.models import Asset, EvidenceEnvelope

SourceSystem = Literal["azure", "entra_id", "github", "hris", "jira"]
DEFAULT_EVIDENCE_TTL = timedelta(days=1)

app = FastAPI(title="Agentic GRC Platform", version="0.1.0")


class EvidenceIngestRequest(BaseModel):
    idempotency_key: str = Field(min_length=1)
    source_system: SourceSystem
    external_id: str = Field(min_length=1)
    asset_type: str = Field(min_length=1)
    owner_ref: str | None = None
    collector_name: str = Field(min_length=1)
    payload_json: dict[str, Any]
    normalized_payload: dict[str, Any] | None = None
    collected_at: datetime
    valid_until: datetime | None = None


class EvidenceIngestResponse(BaseModel):
    evidence_id: UUID
    asset_id: UUID
    idempotency_key: str
    payload_sha256: str
    status: str


class EvaluationRunRequest(BaseModel):
    evidence_id: UUID
    policy_id: UUID
    valid_from: datetime | None = None


class EvaluationRunResponse(BaseModel):
    evaluation_id: UUID
    evidence_id: UUID
    policy_id: UUID
    status: str
    finding_id: UUID | None


def _canonical_sha256(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


@app.get("/health")
def health(db: Session = Depends(get_db)) -> dict[str, str]:
    db.execute(text("SELECT 1"))
    return {"status": "ok"}


@app.post("/v1/evidence/ingest", response_model=EvidenceIngestResponse)
def ingest_evidence(req: EvidenceIngestRequest, db: Session = Depends(get_db)) -> EvidenceIngestResponse:
    payload_sha256 = _canonical_sha256(req.payload_json)
    normalized = req.normalized_payload if req.normalized_payload is not None else req.payload_json
    effective_valid_until = req.valid_until or (req.collected_at + DEFAULT_EVIDENCE_TTL)

    asset_stmt = (
        pg_insert(Asset)
        .values(
            source_system=req.source_system,
            external_id=req.external_id,
            asset_type=req.asset_type,
            owner_ref=req.owner_ref,
            metadata_json={"collector_name": req.collector_name},
        )
        .on_conflict_do_update(
            index_elements=[Asset.source_system, Asset.external_id],
            set_={
                "asset_type": req.asset_type,
                "owner_ref": req.owner_ref,
                "updated_at": text("now()"),
            },
        )
        .returning(Asset.asset_id)
    )
    asset_id: UUID = db.execute(asset_stmt).scalar_one()

    ev_stmt = (
        pg_insert(EvidenceEnvelope)
        .values(
            asset_id=asset_id,
            source_system=req.source_system,
            idempotency_key=req.idempotency_key,
            collected_at=req.collected_at,
            valid_until=effective_valid_until,
            sha256_hash=payload_sha256,
            raw_payload=req.payload_json,
            normalized_payload=normalized,
        )
        .on_conflict_do_nothing(index_elements=[EvidenceEnvelope.idempotency_key])
        .returning(EvidenceEnvelope.evidence_id)
    )
    inserted_id: UUID | None = db.execute(ev_stmt).scalar_one_or_none()

    if inserted_id is not None:
        db.commit()
        return EvidenceIngestResponse(
            evidence_id=inserted_id,
            asset_id=asset_id,
            idempotency_key=req.idempotency_key,
            payload_sha256=payload_sha256,
            status="created",
        )

    existing = db.execute(
        select(EvidenceEnvelope).where(EvidenceEnvelope.idempotency_key == req.idempotency_key)
    ).scalar_one()
    db.commit()
    return EvidenceIngestResponse(
        evidence_id=existing.evidence_id,
        asset_id=existing.asset_id,
        idempotency_key=existing.idempotency_key,
        payload_sha256=existing.sha256_hash,
        status="duplicate",
    )


@app.post("/v1/evaluations/run", response_model=EvaluationRunResponse)
def run_evaluation(req: EvaluationRunRequest, db: Session = Depends(get_db)) -> EvaluationRunResponse:
    try:
        res = run_bitemporal_evaluation(
            db,
            evidence_id=req.evidence_id,
            policy_id=req.policy_id,
            valid_from=req.valid_from,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    return EvaluationRunResponse(
        evaluation_id=res.evaluation_id,
        evidence_id=res.evidence_id,
        policy_id=res.policy_id,
        status=res.status,
        finding_id=res.finding_id,
    )
