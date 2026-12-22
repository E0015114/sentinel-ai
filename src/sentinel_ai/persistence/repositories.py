"""Concrete async SQLAlchemy repositories implementing Phase 0 domain protocols."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, cast
from uuid import UUID

from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_ai.domain.exceptions import InvalidStateTransitionError, ResourceNotFoundError
from sentinel_ai.domain.schemas.alert import (
    AssetContext,
    AssetCriticality,
    CanonicalAlert,
    RawAlertEnvelope,
)
from sentinel_ai.domain.schemas.approval import (
    AnyApprovalDecisionType,
    ApprovalGateType,
    ApprovalRecord,
    ApprovalStatus,
    InterruptPayload,
    OverrideSeverityType,
    OverrideVerdictType,
)
from sentinel_ai.domain.schemas.audit import AuditEventRecord, AuditEventType
from sentinel_ai.domain.schemas.investigation import (
    InvestigationRecord,
    InvestigationSeverity,
    InvestigationStatus,
    VerdictType,
)
from sentinel_ai.domain.schemas.remediation import RemediationPlanOutput
from sentinel_ai.persistence.models import (
    AlertORM,
    ApprovalORM,
    AssetORM,
    AuditEventORM,
    InvestigationORM,
)
from sentinel_ai.security.audit_chain import GENESIS_HASH, build_chained_event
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
        severity: str | None = None,
        source_system: str | None = None,
    ) -> list[CanonicalAlert]:
        """Return recent alerts ordered newest first, optionally filtered by severity/source."""
        stmt = select(AlertORM).order_by(AlertORM.created_at.desc()).limit(limit)
        if cursor:
            stmt = stmt.where(AlertORM.alert_id < cursor)
        if severity:
            stmt = stmt.where(func.lower(AlertORM.source_severity) == severity.strip().lower())
        if source_system:
            stmt = stmt.where(
                func.lower(AlertORM.source_system) == source_system.strip().lower()
            )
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
        severity: str | None = None,
        limit: int = 50,
    ) -> list[InvestigationRecord]:
        """List recent investigations filtered optionally by status and severity."""
        stmt = (
            select(InvestigationORM)
            .order_by(InvestigationORM.updated_at.desc())
            .limit(limit)
        )
        if status is not None:
            stmt = stmt.where(InvestigationORM.status == status)
        if severity:
            normalized_sev = severity.strip().lower()
            stmt = stmt.outerjoin(AlertORM, InvestigationORM.alert_id == AlertORM.alert_id).where(
                func.lower(func.coalesce(InvestigationORM.severity, AlertORM.source_severity))
                == normalized_sev
            )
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


def _approval_from_orm(row: ApprovalORM) -> ApprovalRecord:
    payload = InterruptPayload.model_validate(row.proposed_payload_json)
    if payload.approval_id is None:
        payload = payload.model_copy(update={"approval_id": UUID(row.approval_id)})
    edited_rem = (
        RemediationPlanOutput.model_validate(row.edited_remediation_json)
        if row.edited_remediation_json is not None
        else None
    )
    return ApprovalRecord(
        approval_id=UUID(row.approval_id),
        investigation_id=UUID(row.investigation_id),
        gate_type=cast(ApprovalGateType, row.gate_type),
        checkpoint_interrupt_id=row.checkpoint_interrupt_id,
        status=cast(ApprovalStatus, row.status),
        idempotency_key=row.idempotency_key,
        proposed_payload=payload,
        previous_state=dict(row.previous_state_json)
        if isinstance(row.previous_state_json, dict)
        else {},
        updated_state=dict(row.updated_state_json)
        if isinstance(row.updated_state_json, dict)
        else None,
        decision=cast(AnyApprovalDecisionType | None, row.decision),
        analyst_id=row.analyst_id,
        analyst_role=row.analyst_role,
        previous_verdict=cast(OverrideVerdictType | None, row.previous_verdict),
        override_verdict=cast(OverrideVerdictType | None, row.override_verdict),
        previous_severity=cast(OverrideSeverityType | None, row.previous_severity),
        override_severity=cast(OverrideSeverityType | None, row.override_severity),
        edited_remediation=edited_rem,
        analyst_notes=row.analyst_notes,
        created_at=_ensure_utc(row.created_at) or datetime.now(UTC),
        decided_at=_ensure_utc(row.decided_at),
        resolved_at=_ensure_utc(row.resolved_at),
        updated_at=_ensure_utc(row.updated_at) or datetime.now(UTC),
    )


def _audit_event_from_orm(row: AuditEventORM) -> AuditEventRecord:
    return AuditEventRecord(
        event_id=UUID(row.event_id),
        investigation_id=UUID(row.investigation_id),
        seq_id=int(row.seq_id),
        event_type=cast(AuditEventType, row.event_type),
        stage_name=row.stage_name,
        actor_id=row.actor_id,
        payload=dict(row.payload_json) if isinstance(row.payload_json, dict) else {},
        prev_hash=row.prev_hash,
        event_hash=row.event_hash,
        created_at=_ensure_utc(row.created_at) or datetime.now(UTC),
    )


class SQLApprovalRepository:
    """Async SQLAlchemy implementation of ApprovalRepository with atomic CAS claiming."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def create_pending(self, approval: ApprovalRecord) -> ApprovalRecord:
        """Persist a newly paused pending approval (idempotent by checkpoint_interrupt_id)."""
        existing = await self.get_by_checkpoint_interrupt_id(approval.checkpoint_interrupt_id)
        if existing is not None:
            return existing

        now = datetime.now(UTC)
        payload = approval.proposed_payload.model_copy(
            update={"approval_id": approval.approval_id}
        )
        row = ApprovalORM(
            approval_id=str(approval.approval_id),
            investigation_id=str(approval.investigation_id),
            gate_type=approval.gate_type,
            checkpoint_interrupt_id=approval.checkpoint_interrupt_id,
            status="pending",
            idempotency_key=None,
            request_hash=None,
            proposed_payload_json=payload.model_dump(mode="json"),
            previous_state_json=dict(approval.previous_state),
            updated_state_json=None,
            decision=None,
            analyst_id=None,
            analyst_role=None,
            previous_verdict=approval.previous_verdict,
            override_verdict=None,
            previous_severity=approval.previous_severity,
            override_severity=None,
            edited_remediation_json=None,
            analyst_notes=None,
            created_at=_ensure_utc(approval.created_at) or now,
            decided_at=None,
            resolved_at=None,
            updated_at=now,
        )
        self._session.add(row)
        try:
            await self._session.flush()
        except IntegrityError:
            await self._session.rollback()
            fallback = await self.get_by_checkpoint_interrupt_id(
                approval.checkpoint_interrupt_id
            )
            if fallback is not None:
                return fallback
            raise
        return _approval_from_orm(row)

    async def get_by_id(self, approval_id: UUID) -> ApprovalRecord | None:
        """Fetch an approval record by UUID."""
        stmt = select(ApprovalORM).where(ApprovalORM.approval_id == str(approval_id))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _approval_from_orm(row) if row is not None else None

    async def get_request_hash(self, approval_id: UUID) -> str | None:
        """Fetch the stored canonical request_hash for an approval (for idempotency checks)."""
        stmt = select(ApprovalORM.request_hash).where(
            ApprovalORM.approval_id == str(approval_id)
        )
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def get_by_idempotency_key(self, idempotency_key: str) -> ApprovalRecord | None:
        """Fetch an approval record claimed/resolved under the given Idempotency-Key."""
        stmt = select(ApprovalORM).where(ApprovalORM.idempotency_key == idempotency_key).limit(1)
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _approval_from_orm(row) if row is not None else None

    async def get_by_checkpoint_interrupt_id(
        self,
        checkpoint_interrupt_id: str,
    ) -> ApprovalRecord | None:
        """Fetch an approval record bound to a specific LangGraph Interrupt.id."""
        stmt = (
            select(ApprovalORM)
            .where(ApprovalORM.checkpoint_interrupt_id == checkpoint_interrupt_id)
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _approval_from_orm(row) if row is not None else None

    async def get_active_for_investigation(
        self,
        investigation_id: UUID,
    ) -> ApprovalRecord | None:
        """Return the active (pending or resolving) approval for an investigation, if any."""
        stmt = (
            select(ApprovalORM)
            .where(
                (ApprovalORM.investigation_id == str(investigation_id))
                & (ApprovalORM.status.in_(("pending", "resolving")))
            )
            .order_by(ApprovalORM.created_at.desc())
            .limit(1)
        )
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        return _approval_from_orm(row) if row is not None else None

    async def list_pending(
        self,
        *,
        gate_type: ApprovalGateType | None = None,
        investigation_id: UUID | None = None,
        limit: int = 50,
    ) -> list[ApprovalRecord]:
        """List pending approvals oldest-first (FIFO triage queue)."""
        bounded = max(1, min(limit, 100))
        stmt = (
            select(ApprovalORM)
            .where(ApprovalORM.status == "pending")
            .order_by(ApprovalORM.created_at.asc())
            .limit(bounded)
        )
        if gate_type is not None:
            stmt = stmt.where(ApprovalORM.gate_type == gate_type)
        if investigation_id is not None:
            stmt = stmt.where(ApprovalORM.investigation_id == str(investigation_id))
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_approval_from_orm(row) for row in rows]

    async def list_by_status(
        self,
        status: ApprovalStatus,
        *,
        limit: int = 100,
    ) -> list[ApprovalRecord]:
        """List approval records filtered by lifecycle status."""
        stmt = (
            select(ApprovalORM)
            .where(ApprovalORM.status == status)
            .order_by(ApprovalORM.created_at.asc())
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_approval_from_orm(row) for row in rows]

    async def claim_for_resolution(
        self,
        *,
        approval_id: UUID,
        idempotency_key: str | None,
        request_hash: str,
        decision: AnyApprovalDecisionType,
        analyst_id: str,
        analyst_role: str,
        override_verdict: OverrideVerdictType | None,
        override_severity: OverrideSeverityType | None,
        edited_remediation: RemediationPlanOutput | None,
        analyst_notes: str | None,
        decided_at: datetime,
    ) -> bool:
        """Atomically transition pending -> resolving; returns True iff this caller won."""
        now = datetime.now(UTC)
        stmt = (
            update(ApprovalORM)
            .where(
                (ApprovalORM.approval_id == str(approval_id))
                & (ApprovalORM.status == "pending")
            )
            .values(
                status="resolving",
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                decision=decision,
                analyst_id=analyst_id,
                analyst_role=analyst_role,
                override_verdict=override_verdict,
                override_severity=override_severity,
                edited_remediation_json=(
                    edited_remediation.model_dump(mode="json")
                    if edited_remediation is not None
                    else None
                ),
                analyst_notes=analyst_notes,
                decided_at=_ensure_utc(decided_at) or now,
                updated_at=now,
            )
        )
        result = await self._session.execute(stmt)
        await self._session.flush()
        return bool(getattr(result, "rowcount", 0) == 1)

    async def mark_resolved(
        self,
        *,
        approval_id: UUID,
        updated_state: dict[str, Any],
        resolved_at: datetime,
    ) -> ApprovalRecord:
        """Mark a claimed resolving approval as immutably resolved."""
        stmt = select(ApprovalORM).where(ApprovalORM.approval_id == str(approval_id))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise ResourceNotFoundError(
                f"Approval '{approval_id}' not found",
                details={"approval_id": str(approval_id)},
            )
        if row.status != "resolving":
            raise InvalidStateTransitionError(
                f"Cannot mark approval '{approval_id}' resolved from status '{row.status}'",
                details={"approval_id": str(approval_id), "status": row.status},
            )
        now = datetime.now(UTC)
        row.status = "resolved"
        row.updated_state_json = dict(updated_state)
        row.resolved_at = _ensure_utc(resolved_at) or now
        row.updated_at = now
        await self._session.flush()
        return _approval_from_orm(row)

    async def reset_to_pending(self, approval_id: UUID) -> ApprovalRecord:
        """Revert an unconsumed resolving approval back to pending during crash recovery."""
        stmt = select(ApprovalORM).where(ApprovalORM.approval_id == str(approval_id))
        row = (await self._session.execute(stmt)).scalar_one_or_none()
        if row is None:
            raise ResourceNotFoundError(
                f"Approval '{approval_id}' not found",
                details={"approval_id": str(approval_id)},
            )
        if row.status != "resolving":
            raise InvalidStateTransitionError(
                f"Cannot reset approval '{approval_id}' to pending from status '{row.status}'",
                details={"approval_id": str(approval_id), "status": row.status},
            )
        now = datetime.now(UTC)
        row.status = "pending"
        row.idempotency_key = None
        row.request_hash = None
        row.decision = None
        row.analyst_id = None
        row.analyst_role = None
        row.override_verdict = None
        row.override_severity = None
        row.edited_remediation_json = None
        row.analyst_notes = None
        row.decided_at = None
        row.resolved_at = None
        row.updated_state_json = None
        row.updated_at = now
        await self._session.flush()
        return _approval_from_orm(row)

    async def list_for_investigation(self, investigation_id: UUID) -> list[ApprovalRecord]:
        """Return all approval/override records for an investigation ordered chronologically."""
        stmt = (
            select(ApprovalORM)
            .where(ApprovalORM.investigation_id == str(investigation_id))
            .order_by(ApprovalORM.created_at.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_approval_from_orm(row) for row in rows]


class SQLAuditRepository:
    """Append-only SHA-256 hash-chained audit event repository.

    Allocates seq_id, reads prev_hash, calculates event_hash, and inserts the row
    within the same BEGIN IMMEDIATE transaction to prevent sequence gaps or forks.
    """

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def append_event(
        self,
        *,
        investigation_id: UUID,
        event_type: AuditEventType,
        stage_name: str,
        actor_id: str = "system",
        payload: dict[str, Any] | None = None,
    ) -> AuditEventRecord:
        """Append a monotonic seq_id event linked to prev_hash inside BEGIN IMMEDIATE."""
        # If caller has not started a transaction yet, open a serialized BEGIN IMMEDIATE tx
        if not self._session.in_transaction():
            await self._session.connection(execution_options={"sqlite_immediate": True})

        last_stmt = (
            select(AuditEventORM.seq_id, AuditEventORM.event_hash)
            .where(AuditEventORM.investigation_id == str(investigation_id))
            .order_by(AuditEventORM.seq_id.desc())
            .limit(1)
        )
        last_row = (await self._session.execute(last_stmt)).first()
        if last_row is None:
            next_seq = 1
            prev_hash = GENESIS_HASH
        else:
            next_seq = int(last_row[0]) + 1
            prev_hash = str(last_row[1])

        chained = build_chained_event(
            investigation_id=investigation_id,
            seq_id=next_seq,
            event_type=event_type,
            stage_name=stage_name,
            prev_hash=prev_hash,
            actor_id=actor_id,
            payload=payload,
        )
        row = AuditEventORM(
            event_id=str(chained.event_id),
            investigation_id=str(chained.investigation_id),
            seq_id=chained.seq_id,
            event_type=chained.event_type,
            stage_name=chained.stage_name,
            actor_id=chained.actor_id,
            payload_json=dict(chained.payload),
            prev_hash=chained.prev_hash,
            event_hash=chained.event_hash,
            created_at=chained.created_at,
        )
        self._session.add(row)
        await self._session.flush()
        return _audit_event_from_orm(row)

    async def has_event_for_approval(
        self,
        *,
        investigation_id: UUID,
        approval_id: UUID,
        event_type: AuditEventType,
    ) -> bool:
        """Return True if an audit event of event_type was already logged for approval_id."""
        events = await self.list_events(investigation_id)
        target_id = str(approval_id)
        return any(
            ev.event_type == event_type and str(ev.payload.get("approval_id", "")) == target_id
            for ev in events
        )

    async def has_event_since_last_start(
        self,
        *,
        investigation_id: UUID,
        event_type: AuditEventType,
    ) -> bool:
        """Return True if event_type was already logged since the latest orchestration start."""
        events = await self.list_events(investigation_id)
        start_idx = 0
        for idx, ev in enumerate(events):
            if ev.event_type == "stage_started" and ev.stage_name == "orchestration":
                start_idx = idx
        return any(ev.event_type == event_type for ev in events[start_idx:])

    async def list_events(
        self,
        investigation_id: UUID,
        *,
        after_seq: int = 0,
    ) -> list[AuditEventRecord]:
        """Fetch ordered audit events with seq_id > after_seq."""
        stmt = (
            select(AuditEventORM)
            .where(
                (AuditEventORM.investigation_id == str(investigation_id))
                & (AuditEventORM.seq_id > after_seq)
            )
            .order_by(AuditEventORM.seq_id.asc())
        )
        rows = (await self._session.execute(stmt)).scalars().all()
        return [_audit_event_from_orm(row) for row in rows]
