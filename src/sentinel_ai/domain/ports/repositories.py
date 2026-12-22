"""Domain repository protocols separating business logic from SQLAlchemy/SQLite/PostgreSQL."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable
from uuid import UUID

from sentinel_ai.domain.schemas.alert import AssetContext, CanonicalAlert, RawAlertEnvelope
from sentinel_ai.domain.schemas.approval import ApprovalRecord
from sentinel_ai.domain.schemas.audit import AuditEventRecord, AuditEventType
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus


@runtime_checkable
class AlertRepository(Protocol):
    """Persistence contract for inbound alerts and idempotency checks."""

    async def find_existing(
        self,
        *,
        source_system: str,
        external_alert_id: str,
        idempotency_key: str | None = None,
    ) -> CanonicalAlert | None:
        """Return an existing alert matching (source_system, external_alert_id) or key."""
        ...

    async def create(
        self,
        *,
        envelope: RawAlertEnvelope,
        canonical: CanonicalAlert,
        idempotency_key: str | None = None,
    ) -> CanonicalAlert:
        """Persist a new raw + canonical alert record."""
        ...

    async def get_by_id(self, alert_id: UUID) -> CanonicalAlert | None:
        """Fetch an alert by internal UUID."""
        ...

    async def list_recent(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> list[CanonicalAlert]:
        """Return recent alerts ordered newest first."""
        ...


@runtime_checkable
class InvestigationRepository(Protocol):
    """Persistence contract for investigation lifecycle state and final reports."""

    async def create(self, record: InvestigationRecord) -> InvestigationRecord:
        """Insert a newly queued investigation."""
        ...

    async def get_by_id(self, investigation_id: UUID) -> InvestigationRecord | None:
        """Fetch an investigation by UUID."""
        ...

    async def get_by_alert_id(self, alert_id: UUID) -> InvestigationRecord | None:
        """Fetch the investigation associated with an alert UUID."""
        ...

    async def update(self, record: InvestigationRecord) -> InvestigationRecord:
        """Persist updated status, outputs, token metrics, or final report."""
        ...

    async def list_by_status(
        self,
        status: InvestigationStatus,
        *,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        """List investigations filtered by lifecycle status."""
        ...


@runtime_checkable
class ApprovalRepository(Protocol):
    """Persistence contract for immutable analyst HITL approvals and overrides."""

    async def record(self, approval: ApprovalRecord) -> ApprovalRecord:
        """Persist a new immutable analyst approval record."""
        ...

    async def list_for_investigation(self, investigation_id: UUID) -> list[ApprovalRecord]:
        """Return all approval/override records for an investigation."""
        ...


@runtime_checkable
class AuditRepository(Protocol):
    """Append-only hash-chained audit event repository."""

    async def append_event(
        self,
        *,
        investigation_id: UUID,
        event_type: AuditEventType,
        stage_name: str,
        actor_id: str = "system",
        payload: dict[str, Any] | None = None,
    ) -> AuditEventRecord:
        """Append a monotonic seq_id event linked to the previous SHA-256 hash."""
        ...

    async def list_events(
        self,
        investigation_id: UUID,
        *,
        after_seq: int = 0,
    ) -> list[AuditEventRecord]:
        """Fetch ordered audit events with seq_id > after_seq for SSE/polling replay."""
        ...


@runtime_checkable
class AssetRepository(Protocol):
    """Persistence contract for the versioned asset inventory (YAML init + CLI reload)."""

    async def upsert_many(self, assets: list[AssetContext]) -> int:
        """Idempotently upsert assets from knowledge/assets_seed.yml."""
        ...

    async def find_by_host_or_ip(
        self,
        *,
        hostname: str | None = None,
        internal_ip: str | None = None,
    ) -> AssetContext | None:
        """Look up an asset by hostname or internal IP."""
        ...
