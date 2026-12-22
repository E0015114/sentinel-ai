"""Alert submission and retrieval endpoints (/api/v1/alerts)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response, status

from sentinel_ai.api.dependencies import (
    get_alert_ingestion_service,
    get_alert_repository,
    require_roles,
)
from sentinel_ai.api.schemas import AlertListResponse, AlertSubmissionResponse
from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.alert import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.persistence.repositories import SQLAlertRepository
from sentinel_ai.services.alert_ingestion import AlertIngestionService

router = APIRouter(prefix="/alerts", tags=["alerts"])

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
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> AlertListResponse:
    """List recently persisted canonical alerts."""
    items = await alert_repo.list_recent(limit=limit)
    return AlertListResponse(items=items, count=len(items))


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
