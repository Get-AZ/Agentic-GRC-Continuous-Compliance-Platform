from datetime import datetime, timezone
import hashlib
import json
from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from app.audit import AgentRun, ToolCall
from app.db import get_db
from app.models import Asset, ControlEvaluation, EvidenceEnvelope, Finding, Policy

router = APIRouter(tags=["reporting"])


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard(db: Session = Depends(get_db)) -> str:
    open_findings = db.execute(
        select(Finding.severity, func.count(Finding.finding_id))
        .where(Finding.status.in_(["OPEN", "IN_REMEDIATION", "EXCEPTION_PENDING"]))
        .group_by(Finding.severity)
    ).all()

    eval_counts = db.execute(
        select(ControlEvaluation.status, func.count(ControlEvaluation.evaluation_id))
        .where(ControlEvaluation.superseded_at.is_(None))
        .group_by(ControlEvaluation.status)
    ).all()

    recent_evals = db.execute(
        select(
            ControlEvaluation.evaluation_id,
            Policy.control_code,
            Asset.external_id,
            ControlEvaluation.status,
            ControlEvaluation.effective_from,
            ControlEvaluation.superseded_at,
        )
        .join(Policy, ControlEvaluation.policy_id == Policy.policy_id)
        .join(Asset, ControlEvaluation.asset_id == Asset.asset_id)
        .order_by(ControlEvaluation.evaluated_at.desc())
        .limit(20)
    ).all()

    finding_rows = "".join(
        f"<tr><td>{sev}</td><td>{cnt}</td></tr>" for sev, cnt in open_findings
    ) or "<tr><td colspan='2'>No active findings</td></tr>"

    eval_rows = "".join(
        f"<tr><td>{code}</td><td>{asset}</td><td>{status}</td><td>{eff.isoformat()}</td><td>{sup.isoformat() if sup else 'ACTIVE'}</td></tr>"
        for _, code, asset, status, eff, sup in recent_evals
    ) or "<tr><td colspan='5'>No evaluations</td></tr>"

    eval_summary = ", ".join(f"{st}: {cnt}" for st, cnt in eval_counts) or "None"

    return f"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Agentic GRC Dashboard</title></head>
<body>
  <h1>Agentic GRC Compliance Dashboard (Read-Only)</h1>
  <p>Active evaluations: {eval_summary}</p>
  <h2>Active Findings by Severity</h2>
  <table border="1" cellpadding="6"><tr><th>Severity</th><th>Count</th></tr>{finding_rows}</table>
  <h2>Recent Bitemporal Evaluations</h2>
  <table border="1" cellpadding="6">
    <tr><th>Control</th><th>Asset</th><th>Status</th><th>Effective From</th><th>Superseded At</th></tr>
    {eval_rows}
  </table>
</body>
</html>"""


@router.get("/v1/audit/packets/{framework}")
def export_audit_packet(
    framework: str,
    include_superseded: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> dict:
    policies = db.scalars(select(Policy).where(Policy.framework == framework)).all()
    policy_ids = [p.policy_id for p in policies]

    eval_filters = [ControlEvaluation.policy_id.in_(policy_ids)] if policy_ids else []
    if not include_superseded and eval_filters:
        eval_filters.append(ControlEvaluation.superseded_at.is_(None))

    evaluations = db.scalars(select(ControlEvaluation).where(and_(*eval_filters))).all() if eval_filters else []
    evidence_ids = list({e.evidence_id for e in evaluations})
    evidences = (
        db.scalars(select(EvidenceEnvelope).where(EvidenceEnvelope.evidence_id.in_(evidence_ids))).all()
        if evidence_ids
        else []
    )
    runs = db.scalars(select(AgentRun).where(AgentRun.policy_id.in_(policy_ids))).all() if policy_ids else []
    run_ids = [r.run_id for r in runs]
    calls = db.scalars(select(ToolCall).where(ToolCall.run_id.in_(run_ids))).all() if run_ids else []

    body = {
        "framework": framework,
        "policies": [
            {
                "policy_id": str(p.policy_id),
                "control_code": p.control_code,
                "version": p.version,
                "rego_bundle_sha256": p.rego_bundle_sha256,
                "is_active": p.is_active,
            }
            for p in policies
        ],
        "evaluations": [
            {
                "evaluation_id": str(e.evaluation_id),
                "policy_id": str(e.policy_id),
                "asset_id": str(e.asset_id),
                "evidence_id": str(e.evidence_id),
                "status": e.status,
                "reason_codes": e.reason_codes,
                "effective_from": e.effective_from.isoformat(),
                "evaluated_at": e.evaluated_at.isoformat(),
                "superseded_at": e.superseded_at.isoformat() if e.superseded_at else None,
            }
            for e in evaluations
        ],
        "evidence_digests": [
            {
                "evidence_id": str(ev.evidence_id),
                "source_system": ev.source_system,
                "sha256_hash": ev.sha256_hash,
                "collected_at": ev.collected_at.isoformat(),
            }
            for ev in evidences
        ],
        "agent_runs": [
            {
                "run_id": str(r.run_id),
                "trace_id": r.trace_id,
                "prompt_sha256": r.prompt_sha256,
                "evidence_sha256": r.evidence_sha256,
                "status": r.status,
            }
            for r in runs
        ],
        "tool_call_count": len(calls),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    packet_sha256 = hashlib.sha256(canonical).hexdigest()
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "packet_sha256": packet_sha256,
        **body,
    }


def _unused_return_placeholder() -> dict:
    return {
        "framework": framework,
        "policies": [
            {
                "policy_id": str(p.policy_id),
                "control_code": p.control_code,
                "version": p.version,
                "rego_bundle_sha256": p.rego_bundle_sha256,
                "is_active": p.is_active,
            }
            for p in policies
        ],
        "evaluations": [
            {
                "evaluation_id": str(e.evaluation_id),
                "policy_id": str(e.policy_id),
                "asset_id": str(e.asset_id),
                "evidence_id": str(e.evidence_id),
                "status": e.status,
                "reason_codes": e.reason_codes,
                "effective_from": e.effective_from.isoformat(),
                "evaluated_at": e.evaluated_at.isoformat(),
                "superseded_at": e.superseded_at.isoformat() if e.superseded_at else None,
            }
            for e in evaluations
        ],
        "evidence_digests": [
            {
                "evidence_id": str(ev.evidence_id),
                "source_system": ev.source_system,
                "sha256_hash": ev.sha256_hash,
                "collected_at": ev.collected_at.isoformat(),
            }
            for ev in evidences
        ],
        "agent_runs": [
            {
                "run_id": str(r.run_id),
                "trace_id": r.trace_id,
                "prompt_sha256": r.prompt_sha256,
                "evidence_sha256": r.evidence_sha256,
                "status": r.status,
            }
            for r in runs
        ],
        "tool_call_count": len(calls),
    }
