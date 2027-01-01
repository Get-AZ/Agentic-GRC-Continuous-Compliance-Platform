from pathlib import Path

from app.workflows import claim_due_outbox_jobs, enqueue_outbox_job, record_outbox_outcome
from app.db import SessionLocal


def test_infra_docs_and_outbox_dead_letter_recovery() -> None:
    assert Path("infra/terraform/main.tf").exists()
    assert Path("docs/runbook.md").exists()
    assert Path("docs/case-study.md").exists()

    dedup = "dedup-test-dlq-recovery-001"
    with SessionLocal() as db:
        enqueue_outbox_job(db, topic="reconcile_test", dedup_key=dedup, payload={"check": "dlq"})
        due = claim_due_outbox_jobs(db, limit=50)
        target = next((j for j in due if j.dedup_key == dedup), None)
        assert target is not None

        for _ in range(target.max_attempts):
            target = record_outbox_outcome(db, job_id=target.job_id, success=False, error="simulated_timeout")
        assert target.status == "DEAD_LETTER"
