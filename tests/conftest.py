from collections.abc import Iterator

import pytest
from sqlalchemy import delete

from app.db import SessionLocal
from app.workflows import OutboxJob


def _drain_stale_outbox_rows() -> None:
    with SessionLocal() as db:
        db.execute(delete(OutboxJob).where(OutboxJob.dedup_key.like("dedup-test-%")))
        db.execute(delete(OutboxJob).where(OutboxJob.status.in_(["PENDING", "RETRYING"])))
        db.commit()


@pytest.fixture(autouse=True)
def _cleanup_outbox_test_rows() -> Iterator[None]:
    _drain_stale_outbox_rows()
    yield
    _drain_stale_outbox_rows()
