"""Pending and historical HITL approval endpoints (/api/v1/approvals)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Query

from sentinel_ai.api.dependencies import get_approval_service, require_roles
from sentinel_ai.api.schemas import ApprovalListResponse
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.approval import ApprovalGateType, ApprovalRecord
from sentinel_ai.services.approval_service import ApprovalService

router = APIRouter(prefix="/approvals", tags=["approvals"])

_READ_ROLES = require_roles(
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)


@router.get("/pending", response_model=ApprovalListResponse)
async def list_pending_approvals(
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
    gate_type: Annotated[ApprovalGateType | None, Query()] = None,
    investigation_id: Annotated[UUID | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> ApprovalListResponse:
    """Return FIFO queue of pending HITL approvals (verdict and/or remediation)."""
    items = await service.list_pending_approvals(
        gate_type=gate_type,
        investigation_id=investigation_id,
        limit=limit,
    )
    return ApprovalListResponse(items=items, count=len(items))


@router.get("/{approval_id}", response_model=ApprovalRecord)
async def get_approval(
    approval_id: UUID,
    _auth: Annotated[AuthContext, Depends(_READ_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
) -> ApprovalRecord:
    """Fetch a single pending or resolved HITL approval record by UUID."""
    return await service.get_approval(approval_id)
