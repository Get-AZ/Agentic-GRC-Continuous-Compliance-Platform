from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import and_, select, update
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Asset, ControlEvaluation, EvidenceEnvelope, Finding, Policy

OPA_PACKAGE_BY_CONTROL: dict[str, str] = {
    "GH-BR-001": "grc/github/branch_protection",
}

SEVERITY_BY_CONTROL: dict[str, str] = {
    "GH-BR-001": "HIGH",
}


@dataclass
class EvaluationResult:
    evaluation_id: UUID
    evidence_id: UUID
    policy_id: UUID
    status: str
    finding_id: UUID | None


def _opa_package_for(policy: Policy) -> str:
    return OPA_PACKAGE_BY_CONTROL.get(policy.control_code, f"grc/{policy.control_code.lower().replace('-', '_')}")


def _severity_for(policy: Policy) -> str:
    return SEVERITY_BY_CONTROL.get(policy.control_code, "MEDIUM")


def _evaluate_via_opa(policy: Policy, asset: Asset, evidence: EvidenceEnvelope) -> tuple[bool, list[str]]:
    opa_base = getattr(settings, "opa_url", "http://127.0.0.1:8181").rstrip("/")
    opa_package = _opa_package_for(policy).strip("/")
    url = f"{opa_base}/v1/data/{opa_package}"
    payload = {
        "input": {
            "asset": {
                "asset_id": str(asset.asset_id),
                "source_system": asset.source_system,
                "external_id": asset.external_id,
                "asset_type": asset.asset_type,
                "owner_ref": asset.owner_ref,
            },
            "evidence": evidence.normalized_payload or evidence.raw_payload,
            "policy": {
                "control_code": policy.control_code,
                "version": policy.version,
                "rego_bundle_sha256": policy.rego_bundle_sha256,
            },
        }
    }
    with httpx.Client(timeout=5.0) as client:
        resp = client.post(url, json=payload)
        resp.raise_for_status()
        body: dict[str, Any] = resp.json()
    result = body.get("result", {})
    compliant = bool(result.get("compliant", False))
    reasons = [str(r) for r in result.get("reasons", [])]
    if not compliant and not reasons:
        reasons = ["OPA_POLICY_DENIED"]
    return compliant, reasons


def _evaluate_fallback(evidence: EvidenceEnvelope) -> tuple[bool, list[str]]:
    data = evidence.normalized_payload or evidence.raw_payload or {}
    reasons: list[str] = []
    if data.get("branch_protection") is not True:
        reasons.append("BRANCH_PROTECTION_DISABLED")
    if int(data.get("required_reviews", 0)) < 2:
        reasons.append("INSUFFICIENT_REQUIRED_REVIEWS")
    return len(reasons) == 0, reasons


def run_bitemporal_evaluation(
    db: Session,
    *,
    evidence_id: UUID,
    policy_id: UUID,
    valid_from: datetime | None = None,
    use_opa_fallback: bool = True,
) -> EvaluationResult:
    evidence = db.get(EvidenceEnvelope, evidence_id)
    if evidence is None:
        raise ValueError(f"EvidenceEnvelope not found: {evidence_id}")

    policy = db.get(Policy, policy_id)
    if policy is None:
        raise ValueError(f"Policy not found: {policy_id}")

    asset = db.get(Asset, evidence.asset_id)
    if asset is None:
        raise ValueError(f"Asset not found: {evidence.asset_id}")

    now = datetime.now(timezone.utc)
    effective_from = valid_from or evidence.collected_at

    try:
        compliant, reason_codes = _evaluate_via_opa(policy, asset, evidence)
    except Exception:
        if not use_opa_fallback:
            raise
        compliant, reason_codes = _evaluate_fallback(evidence)

    status = "PASS" if compliant else "FAIL"

    db.execute(
        update(ControlEvaluation)
        .where(
            and_(
                ControlEvaluation.asset_id == asset.asset_id,
                ControlEvaluation.policy_id == policy.policy_id,
                ControlEvaluation.superseded_at.is_(None),
            )
        )
        .values(superseded_at=now)
    )

    evaluation = ControlEvaluation(
        policy_id=policy.policy_id,
        asset_id=asset.asset_id,
        evidence_id=evidence.evidence_id,
        status=status,
        reason_codes=reason_codes,
        evaluated_at=now,
        effective_from=effective_from,
        superseded_at=None,
    )
    db.add(evaluation)
    db.flush()

    open_finding_ids = list(
        db.scalars(
            select(Finding.finding_id)
            .join(ControlEvaluation, Finding.evaluation_id == ControlEvaluation.evaluation_id)
            .where(
                and_(
                    ControlEvaluation.asset_id == asset.asset_id,
                    ControlEvaluation.policy_id == policy.policy_id,
                    Finding.status == "OPEN",
                )
            )
        )
    )

    finding_id: UUID | None = None
    if status == "FAIL":
        if not open_finding_ids:
            finding = Finding(
                evaluation_id=evaluation.evaluation_id,
                severity=_severity_for(policy),
                status="OPEN",
                owner_email=asset.owner_ref if asset.owner_ref and "@" in asset.owner_ref else None,
                opened_at=now,
            )
            db.add(finding)
            db.flush()
            finding_id = finding.finding_id
        else:
            finding_id = open_finding_ids[0]
    elif open_finding_ids:
        db.execute(
            update(Finding)
            .where(Finding.finding_id.in_(open_finding_ids))
            .values(status="RESOLVED", resolved_at=now)
        )

    db.commit()
    return EvaluationResult(
        evaluation_id=evaluation.evaluation_id,
        evidence_id=evidence.evidence_id,
        policy_id=policy.policy_id,
        status=status,
        finding_id=finding_id,
    )
