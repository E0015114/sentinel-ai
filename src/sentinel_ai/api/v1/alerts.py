"""Alert submission and retrieval endpoints (/api/v1/alerts)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response, status

from sentinel_ai.api.dependencies import (
    get_alert_ingestion_service,
    get_alert_repository,
    get_normalizer_registry,
    get_settings,
    require_roles,
)
from sentinel_ai.api.schemas import (
    AlertListResponse,
    AlertSubmissionResponse,
    SampleAlertItem,
    SampleAlertListResponse,
)
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.alert import (
    CanonicalAlert,
    RawAlertEnvelope,
    SeverityLevel,
    SourceSystem,
)
from sentinel_ai.orchestration.normalizers import NormalizerRegistry
from sentinel_ai.persistence.repositories import SQLAlertRepository
from sentinel_ai.services.alert_ingestion import AlertIngestionService

router = APIRouter(prefix="/alerts", tags=["alerts"])

DEFAULT_SAMPLE_ALERTS_DIR = Path("knowledge/sample_alerts")

_INGEST_ROLES = require_roles(
    Role.SIEM_INGESTOR,
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)
_READ_ROLES = require_roles(
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)


@router.post(
    "",
    response_model=AlertSubmissionResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def submit_alert(
    envelope: RawAlertEnvelope,
    response: Response,
    auth: Annotated[AuthContext, Depends(_INGEST_ROLES)],
    service: Annotated[AlertIngestionService, Depends(get_alert_ingestion_service)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> AlertSubmissionResponse:
    """Validate, normalize, and persist an alert, returning a unique investigation ID."""
    result = await service.submit_alert(
        envelope,
        idempotency_key=idempotency_key,
        actor_id=auth.principal_id,
    )
    if result.replayed:
        response.status_code = status.HTTP_200_OK
        response.headers["X-Idempotent-Replay"] = "true"
    else:
        response.status_code = status.HTTP_202_ACCEPTED

    return AlertSubmissionResponse(
        alert_id=result.alert.alert_id,
        investigation_id=result.investigation.investigation_id,
        status=result.investigation.status,
        source_system=result.alert.source_system,
        external_alert_id=result.alert.external_alert_id,
        title=result.alert.title,
        source_severity=result.alert.source_severity,
        extracted_ioc_count=len(result.alert.extracted_iocs),
        updated_at=result.investigation.updated_at,
        replayed=result.replayed,
    )


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    alert_repo: Annotated[SQLAlertRepository, Depends(get_alert_repository)],
    severity: Annotated[SeverityLevel | None, Query()] = None,
    source_system: Annotated[SourceSystem | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AlertListResponse:
    """List recently persisted canonical alerts, optionally filtered by severity/source."""
    items = await alert_repo.list_recent(
        limit=limit,
        severity=severity,
        source_system=source_system,
    )
    return AlertListResponse(items=items, count=len(items))


@router.get("/samples", response_model=SampleAlertListResponse)
async def list_sample_alerts(
    _auth: Annotated[AuthContext, Depends(_INGEST_ROLES)],
    normalizer_registry: Annotated[NormalizerRegistry, Depends(get_normalizer_registry)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> SampleAlertListResponse:
    """Return bundled sample SIEM alert envelopes from knowledge/sample_alerts/."""
    items: list[SampleAlertItem] = []
    if DEFAULT_SAMPLE_ALERTS_DIR.is_dir():
        for path in sorted(DEFAULT_SAMPLE_ALERTS_DIR.glob("*.json")):
            raw_obj = json.loads(path.read_text(encoding="utf-8"))
            envelope = RawAlertEnvelope.model_validate(raw_obj)
            canonical = normalizer_registry.normalize(
                envelope,
                internal_domains=settings.get_internal_domains(),
                max_public_iocs=settings.sentinel_max_iocs_per_alert,
                max_payload_bytes=settings.sentinel_max_payload_bytes,
            )
            items.append(
                SampleAlertItem(
                    sample_id=path.stem,
                    filename=path.name,
                    title=canonical.title,
                    source_system=envelope.source_system,
                    external_alert_id=envelope.external_alert_id,
                    source_severity=canonical.source_severity,
                    envelope=envelope,
                )
            )
    return SampleAlertListResponse(items=items, count=len(items))


@router.get("/{alert_id}", response_model=CanonicalAlert)
async def get_alert(
    alert_id: UUID,
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    alert_repo: Annotated[SQLAlertRepository, Depends(get_alert_repository)],
) -> CanonicalAlert:
    """Fetch a persisted canonical alert by UUID."""
    alert = await alert_repo.get_by_id(alert_id)
    if alert is None:
        raise ResourceNotFoundError(
            f"Alert '{alert_id}' not found",
            details={"alert_id": str(alert_id)},
        )
    return alert
