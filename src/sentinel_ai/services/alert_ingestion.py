"""Alert ingestion workflow: idempotency check, Phase 0 normalization, and persistence."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from sqlalchemy.exc import IntegrityError

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import IdempotencyConflictError as IdempotencyConflictError
from sentinel_ai.domain.ports.repositories import (
    AlertRepository,
    AuditRepository,
    InvestigationRepository,
)
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.domain.schemas.investigation import InvestigationRecord
from sentinel_ai.orchestration.normalizers import NormalizerRegistry

logger = get_logger(__name__)


class TransactionBoundary(Protocol):
    """Minimal async commit/rollback contract satisfied by SQLAlchemy AsyncSession."""

    async def commit(self) -> None:
        """Commit pending repository operations."""
        ...

    async def rollback(self) -> None:
        """Roll back pending repository operations on conflict or error."""
        ...


@dataclass(frozen=True)
class AlertSubmissionResult:
    """Outcome of ingesting and persisting an inbound alert."""

    alert: CanonicalAlert
    investigation: InvestigationRecord
    replayed: bool


class AlertIngestionService:
    """Coordinates idempotent alert normalization and queued investigation creation.

    Phase 1 scope: synchronously validates, normalizes, and persists alerts with a
    queued investigation record (no background execution or LangGraph dispatch yet).
    """

    def __init__(
        self,
        *,
        alert_repo: AlertRepository,
        investigation_repo: InvestigationRepository,
        normalizer_registry: NormalizerRegistry,
        settings: Settings,
        transaction: TransactionBoundary,
        audit_repo: AuditRepository | None = None,
    ) -> None:
        self._alert_repo = alert_repo
        self._investigation_repo = investigation_repo
        self._normalizer_registry = normalizer_registry
        self._settings = settings
        self._transaction = transaction
        self._audit_repo = audit_repo

    async def submit_alert(
        self,
        envelope: RawAlertEnvelope,
        *,
        idempotency_key: str | None = None,
        actor_id: str = "system",
    ) -> AlertSubmissionResult:
        """Normalize and persist an alert, returning a unique queued investigation ID."""
        cleaned_key = idempotency_key.strip() if idempotency_key else None
        if cleaned_key == "":
            cleaned_key = None

        existing = await self._find_existing_pair(
            source_system=envelope.source_system,
            external_alert_id=envelope.external_alert_id,
            idempotency_key=cleaned_key,
        )
        if existing is not None:
            logger.info(
                "alert_idempotent_replay",
                alert_id=str(existing.alert.alert_id),
                investigation_id=str(existing.investigation.investigation_id),
                source_system=envelope.source_system,
                external_alert_id=envelope.external_alert_id,
                actor_id=actor_id,
            )
            return existing

        canonical = self._normalizer_registry.normalize(
            envelope,
            internal_domains=self._settings.get_internal_domains(),
            max_public_iocs=self._settings.sentinel_max_iocs_per_alert,
            max_payload_bytes=self._settings.sentinel_max_payload_bytes,
        )

        investigation = InvestigationRecord(
            alert_id=canonical.alert_id,
            status="queued",
            canonical_alert=canonical,
        )

        try:
            persisted_alert = await self._alert_repo.create(
                envelope=envelope,
                canonical=canonical,
                idempotency_key=cleaned_key,
            )
            persisted_investigation = await self._investigation_repo.create(investigation)
            if self._audit_repo is not None:
                await self._audit_repo.append_event(
                    investigation_id=persisted_investigation.investigation_id,
                    event_type="investigation_queued",
                    stage_name="ingestion",
                    actor_id=actor_id,
                    payload={
                        "alert_id": str(persisted_alert.alert_id),
                        "source_system": persisted_alert.source_system,
                        "external_alert_id": persisted_alert.external_alert_id,
                        "source_severity": persisted_alert.source_severity,
                        "status": persisted_investigation.status,
                    },
                )
            await self._transaction.commit()
        except IntegrityError:
            await self._transaction.rollback()
            replayed = await self._find_existing_pair(
                source_system=envelope.source_system,
                external_alert_id=envelope.external_alert_id,
                idempotency_key=cleaned_key,
            )
            if replayed is not None:
                return replayed
            raise

        logger.info(
            "alert_ingested",
            alert_id=str(persisted_alert.alert_id),
            investigation_id=str(persisted_investigation.investigation_id),
            source_system=persisted_alert.source_system,
            external_alert_id=persisted_alert.external_alert_id,
            extracted_iocs=len(persisted_alert.extracted_iocs),
            actor_id=actor_id,
        )
        return AlertSubmissionResult(
            alert=persisted_alert,
            investigation=persisted_investigation,
            replayed=False,
        )

    async def _find_existing_pair(
        self,
        *,
        source_system: str,
        external_alert_id: str,
        idempotency_key: str | None,
    ) -> AlertSubmissionResult | None:
        existing_alert = await self._alert_repo.find_existing(
            source_system=source_system,
            external_alert_id=external_alert_id,
            idempotency_key=idempotency_key,
        )
        if existing_alert is None:
            return None

        if (
            existing_alert.source_system != source_system
            or existing_alert.external_alert_id != external_alert_id
        ):
            raise IdempotencyConflictError(
                "Idempotency-Key was already used for a different alert",
                details={
                    "idempotency_key": idempotency_key,
                    "existing_source_system": existing_alert.source_system,
                    "existing_external_alert_id": existing_alert.external_alert_id,
                },
            )

        existing_inv = await self._investigation_repo.get_by_alert_id(existing_alert.alert_id)
        if existing_inv is None:
            existing_inv = await self._investigation_repo.create(
                InvestigationRecord(
                    alert_id=existing_alert.alert_id,
                    status="queued",
                    canonical_alert=existing_alert,
                )
            )
            await self._transaction.commit()

        return AlertSubmissionResult(
            alert=existing_alert,
            investigation=existing_inv,
            replayed=True,
        )
