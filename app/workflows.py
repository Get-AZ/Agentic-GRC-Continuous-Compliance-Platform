from datetime import datetime, timedelta, timezone
import json
from typing import Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, ForeignKey, Integer, Text, and_, select, text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID, insert as pg_insert
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.db import Base, get_db
from app.config import DEFAULT_EXCEPTION_TTL_DAYS, MAX_EXCEPTION_TTL_DAYS
from app.models import Finding

ALLOWED_FINDING_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"IN_REMEDIATION", "EXCEPTION_PENDING", "RESOLVED"},
    "IN_REMEDIATION": {"OPEN", "EXCEPTION_PENDING", "RESOLVED"},
    "EXCEPTION_PENDING": {"OPEN", "RESOLVED"},
    "RESOLVED": {"OPEN"},
}


class OutboxJob(Base):
    __tablename__ = "outbox_jobs"

    job_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()"))
    topic: Mapped[str] = mapped_column(Text, nullable=False)
    dedup_key: Mapped[str] = mapped_column(Text, nullable=False, unique=True)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    status: Mapped[str] = mapped_column(Text, nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("5"))
    next_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))


class FindingException(Base):
    __tablename__ = "finding_exceptions"

    exception_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()"))
    finding_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), ForeignKey("findings.finding_id"), nullable=False, index=True)
    requested_by: Mapped[str] = mapped_column(Text, nullable=False)
    approver_email: Mapped[str | None] = mapped_column(Text, nullable=True)
    justification: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_ttl_days: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text(str(DEFAULT_EXCEPTION_TTL_DAYS)))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))


def transition_finding_status(db: Session, *, finding_id: UUID, target_status: str) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise ValueError(f"Finding not found: {finding_id}")

    allowed = ALLOWED_FINDING_TRANSITIONS.get(finding.status, set())
    if target_status not in allowed:
        raise ValueError(f"Invalid finding transition: {finding.status} -> {target_status}")

    finding.status = target_status
    if target_status == "RESOLVED":
        finding.resolved_at = datetime.now(timezone.utc)
    elif target_status == "OPEN":
        finding.resolved_at = None

    db.commit()
    db.refresh(finding)
    return finding


def enqueue_outbox_job(db: Session, *, topic: str, dedup_key: str, payload: dict[str, Any]) -> None:
    stmt = (
        pg_insert(OutboxJob)
        .values(
            topic=topic,
            dedup_key=dedup_key,
            payload_json=json.loads(json.dumps(payload, default=str)),
            status="PENDING",
            attempts=0,
            max_attempts=5,
            next_attempt_at=datetime.now(timezone.utc),
        )
        .on_conflict_do_nothing(index_elements=[OutboxJob.dedup_key])
    )
    db.execute(stmt)
    db.commit()


def claim_due_outbox_jobs(db: Session, *, limit: int = 10) -> list[OutboxJob]:
    now = datetime.now(timezone.utc)
    stmt = (
        select(OutboxJob)
        .where(
            and_(
                OutboxJob.status.in_(["PENDING", "RETRYING"]),
                OutboxJob.next_attempt_at <= now,
            )
        )
        .order_by(OutboxJob.next_attempt_at.asc())
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    jobs = list(db.scalars(stmt).all())
    for job in jobs:
        job.locked_at = now
        job.updated_at = now
    db.commit()
    return jobs


def record_outbox_outcome(db: Session, *, job_id: UUID, success: bool, error: str | None = None) -> OutboxJob:
    job = db.get(OutboxJob, job_id)
    if job is None:
        raise ValueError(f"OutboxJob not found: {job_id}")
    now = datetime.now(timezone.utc)
    job.locked_at = None
    job.updated_at = now
    if success:
        job.status = "SENT"
        job.last_error = None
    else:
        job.attempts += 1
        job.last_error = error or "dispatch failed"
        if job.attempts >= job.max_attempts:
            job.status = "DEAD_LETTER"
        else:
            job.status = "RETRYING"
            backoff_seconds = min(300, 10 * (2 ** (job.attempts - 1)))
            job.next_attempt_at = now + timedelta(seconds=backoff_seconds)
    db.commit()
    db.refresh(job)
    return job


class ExceptionRequestIn(BaseModel):
    requested_by: str = Field(min_length=1)
    approver_email: str = Field(min_length=3)
    justification: str = Field(min_length=5)
    expires_at: datetime


class ExceptionDecisionIn(BaseModel):
    approver_email: str = Field(min_length=3)
    approve: bool


class ExceptionOut(BaseModel):
    exception_id: UUID
    finding_id: UUID
    status: str
    finding_status: str
    expires_at: datetime


router = APIRouter(prefix="/v1/workflows", tags=["workflows"])


@router.post("/findings/{finding_id}/exceptions/request", response_model=ExceptionOut)
def request_exception(finding_id: UUID, req: ExceptionRequestIn, db: Session = Depends(get_db)) -> ExceptionOut:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail=f"Finding not found: {finding_id}")

    max_ttl_days = DEFAULT_EXCEPTION_TTL_DAYS
    max_expires_at = datetime.now(timezone.utc) + timedelta(days=max_ttl_days)
    if req.expires_at > max_expires_at:
        raise HTTPException(
            status_code=400,
            detail=f"expires_at exceeds max_ttl_days ({max_ttl_days})",
        )

    try:
        transition_finding_status(db, finding_id=finding_id, target_status="EXCEPTION_PENDING")
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    exc_row = FindingException(
        finding_id=finding_id,
        requested_by=req.requested_by,
        approver_email=req.approver_email,
        justification=req.justification,
        status="PENDING",
        expires_at=req.expires_at,
    )
    db.add(exc_row)
    enqueue_outbox_job(
        db,
        topic="exception_approval_requested",
        dedup_key=f"exc-req:{finding_id}:{req.requested_by}:{req.expires_at.isoformat()}",
        payload={"finding_id": str(finding_id), "approver_email": req.approver_email},
    )
    db.commit()
    db.refresh(exc_row)
    finding = db.get(Finding, finding_id)
    return ExceptionOut(
        exception_id=exc_row.exception_id,
        finding_id=finding_id,
        status=exc_row.status,
        finding_status=finding.status if finding else "EXCEPTION_PENDING",
        expires_at=exc_row.expires_at,
    )


@router.post("/exceptions/{exception_id}/decide", response_model=ExceptionOut)
def decide_exception(exception_id: UUID, req: ExceptionDecisionIn, db: Session = Depends(get_db)) -> ExceptionOut:
    exc_row = db.get(FindingException, exception_id)
    if exc_row is None:
        raise HTTPException(status_code=404, detail=f"Exception not found: {exception_id}")

    now = datetime.now(timezone.utc)
    exc_row.approver_email = req.approver_email
    exc_row.decided_at = now
    if req.approve:
        exc_row.status = "APPROVED"
        target_finding_status = "RESOLVED"
    else:
        exc_row.status = "REJECTED"
        target_finding_status = "OPEN"

    db.commit()
    try:
        finding = transition_finding_status(db, finding_id=exc_row.finding_id, target_status=target_finding_status)
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc

    return ExceptionOut(
        exception_id=exc_row.exception_id,
        finding_id=exc_row.finding_id,
        status=exc_row.status,
        finding_status=finding.status,
        expires_at=exc_row.expires_at,
    )
