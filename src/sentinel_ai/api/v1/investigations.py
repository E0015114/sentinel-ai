"""Investigation read endpoints (/api/v1/investigations)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from sentinel_ai.api.dependencies import get_investigation_repository, require_roles
from sentinel_ai.api.schemas import InvestigationListResponse, Phase1InvestigationStatus
from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.investigation import InvestigationRecord
from sentinel_ai.persistence.repositories import SQLInvestigationRepository

router = APIRouter(prefix="/investigations", tags=["investigations"])

_READ_ROLES = require_roles(
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)


@router.get("", response_model=InvestigationListResponse)
async def list_investigations(
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
    status: Annotated[Phase1InvestigationStatus | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> InvestigationListResponse:
    """List persisted investigations, optionally filtered by status."""
    items = await investigation_repo.list_recent(status=status, limit=limit)
    return InvestigationListResponse(items=items, count=len(items))


@router.get("/{investigation_id}", response_model=InvestigationRecord)
async def get_investigation(
    investigation_id: UUID,
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
) -> InvestigationRecord:
    """Fetch a persisted investigation record by UUID."""
    record = await investigation_repo.get_by_id(investigation_id)
    if record is None:
        raise ResourceNotFoundError(
            f"Investigation '{investigation_id}' not found",
            details={"investigation_id": str(investigation_id)},
        )
    return record
