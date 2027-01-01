from collections.abc import Iterator

import pytest
from sqlalchemy import delete

from app.db import SessionLocal
from app.workflows import OutboxJob


@pytest.fixture(autouse=True)
def _cleanup_outbox_test_rows() -> Iterator[None]:
    yield
    with SessionLocal() as db:
        db.execute(delete(OutboxJob).where(OutboxJob.dedup_key.like("dedup-test-%")))
        db.commit()
