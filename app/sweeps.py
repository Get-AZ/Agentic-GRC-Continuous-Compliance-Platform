from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from pydantic import BaseModel
from datetime import timedelta
from sqlalchemy import and_, select, or_, update
from sqlalchemy.orm import Session

from app.db import get_db
from app.config import DEFAULT_EXCEPTION_TTL_DAYS, MAX_EXCEPTION_TTL_DAYS
from app.evaluator import run_bitemporal_evaluation
from app.models import ControlEvaluation, EvidenceEnvelope, Finding, Policy
from app.workflows import FindingException, enqueue_outbox_job, transition_finding_status

router = APIRouter(prefix="/v1/evaluations", tags=["sweeps"])


class SweepResponse(BaseModel):
    expired_exceptions: int
    re_evaluated: int
    errors: list[str]


@router.post("/sweep", response_model=SweepResponse)
def sweep_evaluations(limit: int = 100, db: Session = Depends(get_db)) -> SweepResponse:
    now = datetime.now(timezone.utc)
    errors: list[str] = []

    # 1. Expire lapsed approved exceptions and re-open findings
    expired_excs = list(
        db.scalars(
            select(FindingException).where(
                and_(
                    FindingException.status == "APPROVED",
                    or_(
                        FindingException.expires_at <= now,
                        (FindingException.expires_at - FindingException.created_at)
                        > (FindingException.max_ttl_days * timedelta(days=1)),
                    ),
                )
            )
        ).all()
    )
    expired_count = 0
    for exc in expired_excs:
        exc.status = "EXPIRED"
        exc.decided_at = now
        db.commit()
        try:
            transition_finding_status(db, finding_id=exc.finding_id, target_status="OPEN")
            enqueue_outbox_job(
                db,
                topic="exception_expired",
                dedup_key=f"exc-exp:{exc.exception_id}",
                payload={"finding_id": str(exc.finding_id), "exception_id": str(exc.exception_id)},
            )
            expired_count += 1
        except ValueError as err:
            errors.append(f"exception {exc.exception_id}: {err}")

    # 2. Find active evaluations whose evidence has expired
    stale_pairs = db.execute(
        select(ControlEvaluation.evidence_id, ControlEvaluation.policy_id)
        .join(EvidenceEnvelope, ControlEvaluation.evidence_id == EvidenceEnvelope.evidence_id)
        .join(Policy, ControlEvaluation.policy_id == Policy.policy_id)
        .where(
            and_(
                ControlEvaluation.superseded_at.is_(None),
                EvidenceEnvelope.valid_until.is_not(None),
                EvidenceEnvelope.valid_until <= now,
                Policy.is_active.is_(True),
            )
        )
        .limit(limit)
    ).all()

    reeval_count = 0
    for evidence_id, policy_id in stale_pairs:
        try:
            run_bitemporal_evaluation(db, evidence_id=evidence_id, policy_id=policy_id, valid_from=now)
            reeval_count += 1
        except Exception as err:
            db.rollback()
            errors.append(f"eval ({evidence_id}, {policy_id}): {err}")

    return SweepResponse(expired_exceptions=expired_count, re_evaluated=reeval_count, errors=errors)
