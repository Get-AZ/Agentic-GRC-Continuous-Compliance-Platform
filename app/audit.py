from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import time
from typing import Any, Iterator
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import DateTime, ForeignKey, Integer, String, Text, select, text
from sqlalchemy.dialects.postgresql import JSONB, UUID as PG_UUID
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.db import Base, get_db


def canonical_sha256(data: Any) -> str:
    raw = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class AgentRun(Base):
    __tablename__ = "agent_runs"

    run_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()"))
    trace_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    parent_run_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), ForeignKey("agent_runs.run_id"), nullable=True)
    agent_name: Mapped[str] = mapped_column(Text, nullable=False)
    model_provider: Mapped[str] = mapped_column(Text, nullable=False)
    model_name: Mapped[str] = mapped_column(Text, nullable=False)
    prompt_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    system_prompt_version: Mapped[str] = mapped_column(Text, nullable=False)
    policy_id: Mapped[UUID | None] = mapped_column(PG_UUID(as_uuid=True), ForeignKey("policies.policy_id"), nullable=True)
    policy_version: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    input_summary_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    output_summary_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ToolCall(Base):
    __tablename__ = "tool_calls"

    tool_call_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()"))
    run_id: Mapped[UUID] = mapped_column(PG_UUID(as_uuid=True), ForeignKey("agent_runs.run_id"), nullable=False, index=True)
    trace_id: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    tool_name: Mapped[str] = mapped_column(Text, nullable=False)
    tool_version: Mapped[str] = mapped_column(Text, nullable=False, server_default=text("'1.0'"))
    request_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    response_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(Text, nullable=False)
    latency_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    request_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    response_json: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default=text("'{}'::jsonb"))
    called_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=text("now()"))


@dataclass
class RunHandle:
    run_id: UUID
    trace_id: str
    status: str = "STARTED"
    output_summary: dict[str, Any] | None = None
    error_detail: str | None = None
    pending_calls: list[ToolCall] = field(default_factory=list)


class AuditTracer:
    def __init__(self, db: Session) -> None:
        self.db = db
        self._active_handles: dict[UUID, RunHandle] = {}

    @contextmanager
    def start_run(
        self,
        *,
        agent_name: str,
        model_provider: str,
        model_name: str,
        prompt_text: str,
        system_prompt_version: str,
        trace_id: str | None = None,
        parent_run_id: UUID | None = None,
        policy_id: UUID | None = None,
        policy_version: str | None = None,
        evidence_payload: Any = None,
        input_summary: dict[str, Any] | None = None,
    ) -> Iterator[RunHandle]:
        tid = trace_id or f"trace-{uuid4().hex}"
        run_id = uuid4()
        started_at = datetime.now(timezone.utc)
        handle = RunHandle(run_id=run_id, trace_id=tid)
        self._active_handles[run_id] = handle

        try:
            yield handle
            final_status = handle.status if handle.status != "STARTED" else "SUCCEEDED"
            run = AgentRun(
                run_id=run_id,
                trace_id=tid,
                parent_run_id=parent_run_id,
                agent_name=agent_name,
                model_provider=model_provider,
                model_name=model_name,
                prompt_sha256=canonical_sha256(prompt_text),
                system_prompt_version=system_prompt_version,
                policy_id=policy_id,
                policy_version=policy_version,
                evidence_sha256=canonical_sha256(evidence_payload) if evidence_payload is not None else None,
                status=final_status,
                input_summary_json=input_summary or {},
                output_summary_json=handle.output_summary or {},
                error_detail=handle.error_detail,
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.db.add(run)
            self.db.flush()
            for call in handle.pending_calls:
                self.db.add(call)
            self.db.commit()
        except Exception as exc:
            self.db.rollback()
            failed_run = AgentRun(
                run_id=run_id,
                trace_id=tid,
                parent_run_id=parent_run_id,
                agent_name=agent_name,
                model_provider=model_provider,
                model_name=model_name,
                prompt_sha256=canonical_sha256(prompt_text),
                system_prompt_version=system_prompt_version,
                policy_id=policy_id,
                policy_version=policy_version,
                evidence_sha256=canonical_sha256(evidence_payload) if evidence_payload is not None else None,
                status="FAILED",
                input_summary_json=input_summary or {},
                output_summary_json=handle.output_summary or {},
                error_detail=str(exc),
                started_at=started_at,
                completed_at=datetime.now(timezone.utc),
            )
            self.db.add(failed_run)
            self.db.flush()
            for call in handle.pending_calls:
                self.db.add(call)
            self.db.commit()
            raise
        finally:
            self._active_handles.pop(run_id, None)

    def record_tool_call(
        self,
        *,
        run_id: UUID,
        trace_id: str,
        tool_name: str,
        request_payload: dict[str, Any],
        response_payload: dict[str, Any] | None = None,
        status: str = "OK",
        tool_version: str = "1.0",
        latency_ms: int | None = None,
        started_monotonic: float | None = None,
    ) -> UUID:
        elapsed_ms = (
            latency_ms
            if latency_ms is not None
            else max(0, int(((time.monotonic() - started_monotonic) * 1000) if started_monotonic else 0))
        )
        resp = response_payload or {}
        call_id = uuid4()
        call = ToolCall(
            tool_call_id=call_id,
            run_id=run_id,
            trace_id=trace_id,
            tool_name=tool_name,
            tool_version=tool_version,
            request_sha256=canonical_sha256(request_payload),
            response_sha256=canonical_sha256(resp) if response_payload is not None else None,
            status=status,
            latency_ms=elapsed_ms,
            request_json=request_payload,
            response_json=resp,
            called_at=datetime.now(timezone.utc),
        )
        active = self._active_handles.get(run_id)
        if active is not None:
            active.pending_calls.append(call)
        else:
            self.db.add(call)
            self.db.flush()
        return call_id


class AuditRunOut(BaseModel):
    run_id: UUID
    trace_id: str
    agent_name: str
    model_provider: str
    model_name: str
    prompt_sha256: str
    system_prompt_version: str
    policy_id: UUID | None
    policy_version: str | None
    evidence_sha256: str | None
    status: str
    started_at: datetime
    completed_at: datetime | None


class ToolCallOut(BaseModel):
    tool_call_id: UUID
    run_id: UUID
    trace_id: str
    tool_name: str
    request_sha256: str
    response_sha256: str | None
    status: str
    latency_ms: int
    called_at: datetime


class TraceDetailOut(BaseModel):
    trace_id: str
    runs: list[AuditRunOut] = Field(default_factory=list)
    tool_calls: list[ToolCallOut] = Field(default_factory=list)


router = APIRouter(prefix="/v1/audit", tags=["audit"])


@router.get("/runs", response_model=list[AuditRunOut])
def list_runs(
    trace_id: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
) -> list[AuditRunOut]:
    stmt = select(AgentRun).order_by(AgentRun.started_at.desc()).limit(limit)
    if trace_id:
        stmt = stmt.where(AgentRun.trace_id == trace_id)
    rows = db.scalars(stmt).all()
    return [AuditRunOut.model_validate(r, from_attributes=True) for r in rows]


@router.get("/traces/{trace_id}", response_model=TraceDetailOut)
def get_trace(trace_id: str, db: Session = Depends(get_db)) -> TraceDetailOut:
    runs = db.scalars(select(AgentRun).where(AgentRun.trace_id == trace_id).order_by(AgentRun.started_at.asc())).all()
    calls = db.scalars(select(ToolCall).where(ToolCall.trace_id == trace_id).order_by(ToolCall.called_at.asc())).all()
    if not runs and not calls:
        raise HTTPException(status_code=404, detail=f"Trace not found: {trace_id}")
    return TraceDetailOut(
        trace_id=trace_id,
        runs=[AuditRunOut.model_validate(r, from_attributes=True) for r in runs],
        tool_calls=[ToolCallOut.model_validate(c, from_attributes=True) for c in calls],
    )
