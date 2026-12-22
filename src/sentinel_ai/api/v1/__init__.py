"""Versioned /api/v1 FastAPI router composition."""

from fastapi import APIRouter

from sentinel_ai.api.v1.admin import router as admin_router
from sentinel_ai.api.v1.alerts import router as alerts_router
from sentinel_ai.api.v1.approvals import router as approvals_router
from sentinel_ai.api.v1.auth import router as auth_router
from sentinel_ai.api.v1.health import router as health_router
from sentinel_ai.api.v1.investigations import router as investigations_router

v1_router = APIRouter(prefix="/api/v1")
v1_router.include_router(health_router)
v1_router.include_router(auth_router)
v1_router.include_router(alerts_router)
v1_router.include_router(investigations_router)
v1_router.include_router(approvals_router)
v1_router.include_router(admin_router)

__all__ = ["v1_router"]
