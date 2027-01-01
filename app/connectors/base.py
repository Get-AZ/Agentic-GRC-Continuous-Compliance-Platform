from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from typing import Any, Literal

SourceSystem = Literal["azure", "entra_id", "github", "hris", "jira"]


@dataclass(frozen=True)
class EvidenceRecord:
    source_system: SourceSystem
    external_id: str
    asset_type: str
    collector_name: str
    payload_json: dict[str, Any]
    normalized_payload: dict[str, Any]
    collected_at: datetime
    owner_ref: str | None = None

    def idempotency_key(self) -> str:
        canonical = json.dumps(
            {
                "source_system": self.source_system,
                "external_id": self.external_id,
                "collector_name": self.collector_name,
                "collected_at": self.collected_at.isoformat(),
                "payload": self.normalized_payload,
            },
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()[:24]
        return f"{self.source_system}:{self.external_id}:{digest}"

    def to_ingest_payload(self) -> dict[str, Any]:
        return {
            "idempotency_key": self.idempotency_key(),
            "source_system": self.source_system,
            "external_id": self.external_id,
            "asset_type": self.asset_type,
            "owner_ref": self.owner_ref,
            "collector_name": self.collector_name,
            "payload_json": self.payload_json,
            "normalized_payload": self.normalized_payload,
            "collected_at": self.collected_at.isoformat(),
        }


class BaseConnector(ABC):
    source_system: SourceSystem
    collector_name: str

    @abstractmethod
    def collect(self, *, collected_at: datetime | None = None) -> list[EvidenceRecord]:
        raise NotImplementedError

    @staticmethod
    def _now(collected_at: datetime | None) -> datetime:
        return collected_at or datetime.now(timezone.utc)
