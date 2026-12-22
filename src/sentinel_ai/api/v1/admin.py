"""Admin-only operational status endpoint demonstrating RBAC separation."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends

from sentinel_ai import __version__
from sentinel_ai.api.dependencies import (
    get_alert_repository,
    get_approval_service,
    get_db_manager,
    get_investigation_repository,
    get_settings,
    require_roles,
)
from sentinel_ai.api.schemas import AdminStatusResponse
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.audit import AuditChainVerificationResult
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.persistence.repositories import SQLAlertRepository, SQLInvestigationRepository
from sentinel_ai.services.approval_service import ApprovalService

router = APIRouter(prefix="/admin", tags=["admin"])

_ADMIN_ONLY = require_roles(Role.ADMIN)
_AUDIT_VERIFY_ROLES = require_roles(Role.SOC_LEAD, Role.ADMIN)


@router.get("/status", response_model=AdminStatusResponse)
async def admin_status(
    auth: Annotated[AuthContext, Depends(_ADMIN_ONLY)],
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    alert_repo: Annotated[SQLAlertRepository, Depends(get_alert_repository)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
) -> AdminStatusResponse:
    """Return operational counts and DB status (restricted to admin role)."""
    db_ok = await db_manager.check_health()
    total_alerts = await alert_repo.count()
    by_status = await investigation_repo.count_by_status()

    return AdminStatusResponse(
        status="ok" if db_ok else "degraded",
        database_ready=db_ok,
        app_version=__version__,
        deployment_mode=settings.sentinel_deployment_mode,
        total_alerts=total_alerts,
        investigations_by_status=by_status,
        principal_id=auth.principal_id,
        role=auth.role.value,
    )


@router.get(
    "/audit/verify/{investigation_id}",
    response_model=AuditChainVerificationResult,
)
async def verify_investigation_audit_chain(
    investigation_id: UUID,
    _auth: Annotated[AuthContext, Depends(_AUDIT_VERIFY_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
) -> AuditChainVerificationResult:
    """Recompute SHA-256 hash links over persisted audit events (soc_lead / admin only)."""
    return await service.verify_audit_integrity(investigation_id)
