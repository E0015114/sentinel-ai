"""Authenticated principal introspection endpoint (/api/v1/auth)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from sentinel_ai.api.dependencies import get_auth_context
from sentinel_ai.api.schemas import AuthCapabilities, AuthMeResponse
from sentinel_ai.domain.ports.auth import AuthContext, Role

router = APIRouter(prefix="/auth", tags=["auth"])


def _capabilities_for_role(role: Role) -> AuthCapabilities:
    can_view = role in {Role.SOC_ANALYST, Role.SOC_LEAD, Role.ADMIN}
    is_lead_or_admin = role in {Role.SOC_LEAD, Role.ADMIN}
    return AuthCapabilities(
        can_submit_alerts=role in {Role.SIEM_INGESTOR, Role.SOC_ANALYST, Role.SOC_LEAD, Role.ADMIN},
        can_view_investigations=can_view,
        can_approve_standard=can_view,
        can_approve_critical=is_lead_or_admin,
        can_verify_audit=is_lead_or_admin,
        can_view_admin_status=role == Role.ADMIN,
    )


@router.get("/me", response_model=AuthMeResponse)
async def get_authenticated_principal(
    auth: Annotated[AuthContext, Depends(get_auth_context)],
) -> AuthMeResponse:
    """Return authenticated principal identity and role-derived RBAC capabilities."""
    return AuthMeResponse(
        principal_id=auth.principal_id,
        role=auth.role.value,
        capabilities=_capabilities_for_role(auth.role),
    )
