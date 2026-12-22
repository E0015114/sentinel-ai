"""Concrete async SQLAlchemy repositories implementing Phase 0 domain protocols."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import cast
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.domain.schemas.investigation import (
    InvestigationRecord,
    InvestigationSeverity,
    InvestigationStatus,
    VerdictType,
)
from sentinel_ai.persistence.models import AlertORM, InvestigationORM


def _ensure_utc(dt: datetime | None) -> datetime | None:
    """Normalize naive SQLite datetimes to timezone-aware UTC."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _alert_from_orm(row: AlertORM) -> CanonicalAlert:
    return CanonicalAlert.model_validate(row.canonical_alert_json)


def _investigation_from_orm(row: InvestigationORM) -> InvestigationRecord:
    snapshot = dict(row.state_snapshot_json) if isinstance(row.state_snapshot_json, dict) else {}
    snapshot.update(
        {
            "investigation_id": row.investigation_id,
            "alert_id": row.alert_id,
            "status": cast(InvestigationStatus, row.status),
            "verdict": cast(VerdictType | None, row.verdict),
            "severity": cast(InvestigationSeverity | None, row.severity),
            "confidence": row.confidence,
            "hitl_required": row.hitl_required,
            "error_code": row.error_code,
            "started_at": _ensure_utc(row.started_at),
            "completed_at": _ensure_utc(row.completed_at),
            "updated_at": _ensure_utc(row.updated_at) or datetime.now(UTC),
        }
    )
    return InvestigationRecord.model_validate(snapshot)


class SQLAlertRepository:
    """Async SQLAlchemy implementation of AlertRepository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def find_existing(
        self,
        *,
        source_system: str,
        external_alert_id: str,
        idempotency_key: str | None = None,
    ) -> CanonicalAlert | None:
        """Return an existing alert matching idempotency_key or (source_system, external_alert_id).

        Checks idempotency_key first so callers can reliably detect key reuse conflicts
        even if (source_system, external_alert_id) also matches a different alert.
        """
        if idempotency_key:
            key_stmt = (
                select(AlertORM).where(AlertORM.idempotency_key == idempotency_key).limit(1)
            )
            key_row = (await self._session.execute(key_stmt)).scalar_one_or_none()
            if key_row is not None:
                return _alert_from_orm(key_row)

        source_stmt = (
            select(AlertORM)
            .where(
                (AlertORM.source_system == source_system)
                & (AlertORM.external_alert_id == external_alert_id)
            )
            .limit(1)
        )
        source_row = (await self._session.execute(source_stmt)).scalar_one_or_none()
        return _alert_from_orm(source_row) if source_row is not None else None

    async def create(
        self,
        *,
        envelope: RawAlertEnvelope,
        canonical: CanonicalAlert,
        idempotency_key: str | None = None,
    ) -> CanonicalAlert:
        """Persist a new raw + canonical alert record."""
        row = AlertORM(
            alert_id=str(canonical.alert_id),
            source_system=canonical.source_system,
            external_alert_id=canonical.external_alert_id,
            idempotency_key=idempotency_key,
            raw_payload_hash=canonical.raw_payload_hash,
            raw_payload_json=envelope.model_dump(mode="json"),
            canonical_alert_json=canonical.model_dump(mode="json"),
            source_severity=canonical.source_severity,
            alert_timestamp=_ensure_utc(canonical.alert_timestamp) or datetime.now(UTC),
            created_at=datetime.now(UTC),
        )
        self._session.add(row)
        await self._session.flush()
        return canonical

    async def get_by_id(self, alert_id: UUID) -> CanonicalAlert | None:
        """Fetch an alert by internal UUID."""
        stmt = select(AlertORM).where(AlertORM.alert_id == str(alert_id))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _alert_from_orm(row) if row is not None else None

    async def list_recent(
        self,
        *,
        limit: int = 50,
        cursor: str | None = None,
    ) -> list[CanonicalAlert]:
        """Return recent alerts ordered newest first."""
        stmt = select(AlertORM).order_by(AlertORM.created_at.desc()).limit(limit)
        if cursor:
            stmt = stmt.where(AlertORM.alert_id < cursor)
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_alert_from_orm(row) for row in rows]

    async def count(self) -> int:
        """Return total persisted alert count."""
        stmt = select(func.count()).select_from(AlertORM)
        total = (await self._session.execute(stmt)).scalar_one()
        return int(total)


class SQLInvestigationRepository:
    """Async SQLAlchemy implementation of InvestigationRepository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create(self, record: InvestigationRecord) -> InvestigationRecord:
        """Insert a newly queued investigation."""
        now = datetime.now(UTC)
        updated_at = _ensure_utc(record.updated_at) or now
        row = InvestigationORM(
            investigation_id=str(record.investigation_id),
            alert_id=str(record.alert_id),
            status=record.status,
            verdict=record.verdict,
            severity=record.severity,
            confidence=record.confidence,
            hitl_required=record.hitl_required,
            state_snapshot_json=record.model_dump(mode="json"),
            error_code=record.error_code,
            created_at=now,
            started_at=_ensure_utc(record.started_at),
            completed_at=_ensure_utc(record.completed_at),
            updated_at=updated_at,
        )
        self._session.add(row)
        await self._session.flush()
        return _investigation_from_orm(row)

    async def get_by_id(self, investigation_id: UUID) -> InvestigationRecord | None:
        """Fetch an investigation by UUID."""
        stmt = select(InvestigationORM).where(
            InvestigationORM.investigation_id == str(investigation_id)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _investigation_from_orm(row) if row is not None else None

    async def get_by_alert_id(self, alert_id: UUID) -> InvestigationRecord | None:
        """Fetch the investigation associated with an alert UUID."""
        stmt = (
            select(InvestigationORM)
            .where(InvestigationORM.alert_id == str(alert_id))
            .order_by(InvestigationORM.created_at.desc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _investigation_from_orm(row) if row is not None else None

    async def update(self, record: InvestigationRecord) -> InvestigationRecord:
        """Persist updated status, outputs, or timestamps."""
        stmt = select(InvestigationORM).where(
            InvestigationORM.investigation_id == str(record.investigation_id)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise ResourceNotFoundError(
                f"Investigation '{record.investigation_id}' not found",
                details={"investigation_id": str(record.investigation_id)},
            )

        now = datetime.now(UTC)
        refreshed = record.model_copy(update={"updated_at": now})
        row.status = refreshed.status
        row.verdict = refreshed.verdict
        row.severity = refreshed.severity
        row.confidence = refreshed.confidence
        row.hitl_required = refreshed.hitl_required
        row.state_snapshot_json = refreshed.model_dump(mode="json")
        row.error_code = refreshed.error_code
        row.started_at = _ensure_utc(refreshed.started_at)
        row.completed_at = _ensure_utc(refreshed.completed_at)
        row.updated_at = now
        await self._session.flush()
        return _investigation_from_orm(row)

    async def list_by_status(
        self,
        status: InvestigationStatus,
        *,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        """List investigations filtered by lifecycle status."""
        stmt = (
            select(InvestigationORM)
            .where(InvestigationORM.status == status)
            .order_by(InvestigationORM.updated_at.desc())
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_investigation_from_orm(row) for row in rows]

    async def list_recent(
        self,
        *,
        status: InvestigationStatus | None = None,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        """List recent investigations, optionally filtered by status."""
        stmt = select(InvestigationORM).order_by(InvestigationORM.updated_at.desc()).limit(limit)
        if status is not None:
            stmt = stmt.where(InvestigationORM.status == status)
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_investigation_from_orm(row) for row in rows]

    async def count_by_status(self) -> dict[str, int]:
        """Return investigation counts grouped by status."""
        stmt = select(InvestigationORM.status, func.count()).group_by(InvestigationORM.status)
        rows = (await self._session.execute(stmt)).all()
        return {str(status): int(count) for status, count in rows}
