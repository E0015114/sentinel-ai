"""Concrete async SQLAlchemy repositories implementing Phase 0 domain protocols."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import cast
from uuid import UUID

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.schemas.alert import (
    AssetContext,
    AssetCriticality,
    CanonicalAlert,
    RawAlertEnvelope,
)
from sentinel_ai.domain.schemas.investigation import (
    InvestigationRecord,
    InvestigationSeverity,
    InvestigationStatus,
    VerdictType,
)
from sentinel_ai.persistence.models import AlertORM, AssetORM, InvestigationORM
from sentinel_ai.security.ioc_validator import refang_text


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


def _asset_from_orm(row: AssetORM) -> AssetContext:
    tags = [str(tag) for tag in row.tags_json] if isinstance(row.tags_json, list) else []
    return AssetContext(
        asset_id=row.asset_id,
        hostname=row.hostname,
        internal_ip=row.internal_ip,
        criticality=cast(AssetCriticality, row.criticality),
        owner_team=row.owner_team,
        tags=tags,
    )


def _alert_matches_filters(
    alert: CanonicalAlert,
    *,
    query: str | None = None,
    hostname: str | None = None,
    username: str | None = None,
    ioc_value: str | None = None,
) -> bool:
    if hostname:
        target_host = hostname.strip().lower()
        alert_host = (alert.host.hostname or "").lower() if alert.host else ""
        if target_host not in alert_host:
            return False

    if username:
        target_user = username.strip().lower()
        alert_user = (alert.user.username or "").lower() if alert.user else ""
        alert_email = (alert.user.email or "").lower() if alert.user else ""
        if target_user not in alert_user and target_user not in alert_email:
            return False

    if ioc_value:
        normalized_ioc = refang_text(ioc_value.strip()).lower()
        matched_ioc = False
        for extracted in alert.extracted_iocs:
            if (
                normalized_ioc in extracted.value.lower()
                or normalized_ioc in refang_text(extracted.defanged_value).lower()
            ):
                matched_ioc = True
                break
        if not matched_ioc and alert.network:
            net_values = (
                alert.network.src_ip,
                alert.network.dst_ip,
                alert.network.domain,
                alert.network.url,
            )
            matched_ioc = any(v and normalized_ioc in v.lower() for v in net_values)
        if not matched_ioc and alert.process and alert.process.sha256:
            matched_ioc = normalized_ioc in alert.process.sha256.lower()
        if not matched_ioc:
            return False

    if query:
        needle = refang_text(query.strip()).lower()
        haystack_parts = [
            alert.external_alert_id,
            alert.title,
            alert.description,
            alert.host.hostname if alert.host and alert.host.hostname else "",
            alert.user.username if alert.user and alert.user.username else "",
            *(ioc.value for ioc in alert.extracted_iocs),
            *alert.extracted_cves,
        ]
        if not any(needle in part.lower() for part in haystack_parts if part):
            return False

    return True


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

    async def search(
        self,
        *,
        query: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        ioc_value: str | None = None,
        severity: str | None = None,
        source_system: str | None = None,
        window_hours: int = 168,
        limit: int = 20,
    ) -> list[CanonicalAlert]:
        """Read-only search over persisted alerts bounded by time window and limit."""
        bounded_limit = max(1, min(limit, 50))
        bounded_hours = max(1, min(window_hours, 720))
        cutoff = datetime.now(UTC) - timedelta(hours=bounded_hours)

        stmt = (
            select(AlertORM)
            .where(or_(AlertORM.created_at >= cutoff, AlertORM.alert_timestamp >= cutoff))
            .order_by(AlertORM.created_at.desc())
        )
        if severity:
            stmt = stmt.where(func.lower(AlertORM.source_severity) == severity.strip().lower())
        if source_system:
            stmt = stmt.where(
                func.lower(AlertORM.source_system) == source_system.strip().lower()
            )

        # Fetch bounded recent rows to filter safely in Python without dialect-specific SQL JSON ops
        candidate_cap = max(bounded_limit * 10, 200)
        rows = (await self._session.execute(stmt.limit(candidate_cap))).scalars().all()

        results: list[CanonicalAlert] = []
        for row in rows:
            alert = _alert_from_orm(row)
            if _alert_matches_filters(
                alert,
                query=query,
                hostname=hostname,
                username=username,
                ioc_value=ioc_value,
            ):
                results.append(alert)
                if len(results) >= bounded_limit:
                    break
        return results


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

    async def list_history(
        self,
        *,
        investigation_id: UUID | None = None,
        alert_id: UUID | None = None,
        status: InvestigationStatus | None = None,
        hostname: str | None = None,
        limit: int = 20,
    ) -> list[tuple[InvestigationRecord, CanonicalAlert | None]]:
        """Read-only investigation history query paired with associated canonical alerts."""
        bounded_limit = max(1, min(limit, 50))
        stmt = (
            select(InvestigationORM, AlertORM)
            .outerjoin(AlertORM, InvestigationORM.alert_id == AlertORM.alert_id)
            .order_by(InvestigationORM.updated_at.desc())
        )
        if investigation_id is not None:
            stmt = stmt.where(InvestigationORM.investigation_id == str(investigation_id))
        if alert_id is not None:
            stmt = stmt.where(InvestigationORM.alert_id == str(alert_id))
        if status is not None:
            stmt = stmt.where(InvestigationORM.status == status)

        candidate_cap = max(bounded_limit * 5, 100) if hostname else bounded_limit
        rows = (await self._session.execute(stmt.limit(candidate_cap))).all()

        results: list[tuple[InvestigationRecord, CanonicalAlert | None]] = []
        target_host = hostname.strip().lower() if hostname else None
        for inv_row, alert_row in rows:
            inv_record = _investigation_from_orm(inv_row)
            alert = _alert_from_orm(alert_row) if alert_row is not None else None
            if target_host:
                alert_host = (
                    (alert.host.hostname or "").lower() if alert and alert.host else ""
                )
                if target_host not in alert_host:
                    continue
            results.append((inv_record, alert))
            if len(results) >= bounded_limit:
                break
        return results


class SQLAssetRepository:
    """Async SQLAlchemy implementation of Phase 0 AssetRepository."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def upsert_many(self, assets: list[AssetContext]) -> int:
        """Idempotently upsert assets from knowledge/assets_seed.yml."""
        now = datetime.now(UTC)
        count = 0
        for asset in assets:
            existing_stmt = select(AssetORM).where(AssetORM.asset_id == asset.asset_id)
            existing = (await self._session.execute(existing_stmt)).scalar_one_or_none()
            if existing is None:
                self._session.add(
                    AssetORM(
                        asset_id=asset.asset_id,
                        hostname=asset.hostname.strip().lower(),
                        internal_ip=asset.internal_ip.strip() if asset.internal_ip else None,
                        criticality=asset.criticality,
                        owner_team=asset.owner_team,
                        tags_json=list(asset.tags),
                        updated_at=now,
                    )
                )
            else:
                existing.hostname = asset.hostname.strip().lower()
                existing.internal_ip = asset.internal_ip.strip() if asset.internal_ip else None
                existing.criticality = asset.criticality
                existing.owner_team = asset.owner_team
                existing.tags_json = list(asset.tags)
                existing.updated_at = now
            count += 1
        await self._session.flush()
        return count

    async def get_by_id(self, asset_id: str) -> AssetContext | None:
        """Look up an asset by exact asset_id."""
        stmt = select(AssetORM).where(func.lower(AssetORM.asset_id) == asset_id.strip().lower())
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _asset_from_orm(row) if row is not None else None

    async def find_by_host_or_ip(
        self,
        *,
        hostname: str | None = None,
        internal_ip: str | None = None,
    ) -> AssetContext | None:
        """Look up an asset by hostname or internal IP."""
        conditions = []
        if hostname and hostname.strip():
            conditions.append(func.lower(AssetORM.hostname) == hostname.strip().lower())
        if internal_ip and internal_ip.strip():
            conditions.append(AssetORM.internal_ip == internal_ip.strip())
        if not conditions:
            return None

        stmt = select(AssetORM).where(or_(*conditions)).limit(1)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _asset_from_orm(row) if row is not None else None

    async def search(
        self,
        *,
        query: str | None = None,
        criticality: str | None = None,
        limit: int = 10,
    ) -> list[AssetContext]:
        """Read-only bounded search over the internal asset inventory."""
        bounded_limit = max(1, min(limit, 50))
        stmt = select(AssetORM).order_by(AssetORM.asset_id.asc())
        if criticality and criticality.strip():
            stmt = stmt.where(func.lower(AssetORM.criticality) == criticality.strip().lower())

        rows = (await self._session.execute(stmt.limit(200))).scalars().all()
        assets = [_asset_from_orm(row) for row in rows]
        if query and query.strip():
            needle = query.strip().lower()
            assets = [
                asset
                for asset in assets
                if needle in asset.asset_id.lower()
                or needle in asset.hostname.lower()
                or (asset.internal_ip and needle in asset.internal_ip.lower())
                or needle in asset.owner_team.lower()
                or any(needle in tag.lower() for tag in asset.tags)
            ]
        return assets[:bounded_limit]
