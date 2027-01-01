from __future__ import annotations

from datetime import datetime
from typing import Any

from app.connectors.base import BaseConnector, EvidenceRecord


class AzureConnector(BaseConnector):
    source_system = "azure"
    collector_name = "azure_resource_compliance_v1"

    def __init__(self, resources: list[dict[str, Any]] | None = None) -> None:
        self._resources = resources or [
            {"id": "sub-prod/rg-grc/kv-main", "type": "key_vault", "owner": "secops@example.com", "purge_protection": True},
            {"id": "sub-prod/rg-grc/st-logs", "type": "storage_account", "owner": "platform@example.com", "tls_min": "1.2"},
        ]

    def collect(self, *, collected_at: datetime | None = None) -> list[EvidenceRecord]:
        ts = self._now(collected_at)
        return [
            EvidenceRecord(
                source_system=self.source_system,
                external_id=item["id"],
                asset_type=item["type"],
                owner_ref=item.get("owner"),
                collector_name=self.collector_name,
                payload_json=item,
                normalized_payload={"resource_id": item["id"], "compliant": True, "attributes": item},
                collected_at=ts,
            )
            for item in self._resources
        ]


class EntraIdConnector(BaseConnector):
    source_system = "entra_id"
    collector_name = "entra_privileged_roles_v1"

    def __init__(self, principals: list[dict[str, Any]] | None = None) -> None:
        self._principals = principals or [
            {"id": "user-admin-01", "type": "iam_principal", "owner": "iam@example.com", "mfa_enforced": True, "pim_eligible": True},
        ]

    def collect(self, *, collected_at: datetime | None = None) -> list[EvidenceRecord]:
        ts = self._now(collected_at)
        return [
            EvidenceRecord(
                source_system=self.source_system,
                external_id=item["id"],
                asset_type=item["type"],
                owner_ref=item.get("owner"),
                collector_name=self.collector_name,
                payload_json=item,
                normalized_payload={"principal_id": item["id"], "mfa_enforced": bool(item.get("mfa_enforced", False))},
                collected_at=ts,
            )
            for item in self._principals
        ]


class GitHubConnector(BaseConnector):
    source_system = "github"
    collector_name = "github_repo_protection_v1"

    def __init__(self, repos: list[dict[str, Any]] | None = None) -> None:
        self._repos = repos or [
            {"id": "Get-AZ/Agentic-GRC-Continuous-Compliance-Platform", "type": "repository", "owner": "Get-AZ", "branch_protection": True, "required_reviews": 1},
        ]

    def collect(self, *, collected_at: datetime | None = None) -> list[EvidenceRecord]:
        ts = self._now(collected_at)
        return [
            EvidenceRecord(
                source_system=self.source_system,
                external_id=item["id"],
                asset_type=item["type"],
                owner_ref=item.get("owner"),
                collector_name=self.collector_name,
                payload_json=item,
                normalized_payload={"repo": item["id"], "branch_protection": bool(item.get("branch_protection", False))},
                collected_at=ts,
            )
            for item in self._repos
        ]


class HrisConnector(BaseConnector):
    source_system = "hris"
    collector_name = "hris_simulated_feed_v1"

    def __init__(self, workers: list[dict[str, Any]] | None = None) -> None:
        self._workers = workers or [
            {"id": "emp-1001", "type": "worker_status", "owner": "hr@example.com", "active": True, "department": "security"},
        ]

    def collect(self, *, collected_at: datetime | None = None) -> list[EvidenceRecord]:
        ts = self._now(collected_at)
        return [
            EvidenceRecord(
                source_system=self.source_system,
                external_id=item["id"],
                asset_type=item["type"],
                owner_ref=item.get("owner"),
                collector_name=self.collector_name,
                payload_json=item,
                normalized_payload={"worker_id": item["id"], "active": bool(item.get("active", True))},
                collected_at=ts,
            )
            for item in self._workers
        ]
