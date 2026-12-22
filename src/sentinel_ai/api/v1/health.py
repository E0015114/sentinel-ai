"""Public health-check and API version metadata endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response, status

from sentinel_ai import __version__
from sentinel_ai.api.dependencies import (
    get_checkpointer_manager,
    get_db_manager,
    get_settings,
)
from sentinel_ai.api.schemas import HealthStatusResponse, ReadinessResponse, VersionResponse
from sentinel_ai.config.settings import Settings
from sentinel_ai.persistence.checkpointer import CheckpointerManager
from sentinel_ai.persistence.database import DatabaseManager

router = APIRouter(tags=["health"])


@router.get("/health/live", response_model=HealthStatusResponse)
async def health_live() -> HealthStatusResponse:
    """Process liveness check."""
    return HealthStatusResponse(status="ok")


@router.get("/health/ready", response_model=ReadinessResponse)
async def health_ready(
    response: Response,
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    checkpointer_manager: Annotated[
        CheckpointerManager | None, Depends(get_checkpointer_manager)
    ],
) -> ReadinessResponse:
    """Readiness check verifying SQLite domain database and checkpointer connectivity."""
    db_ok = await db_manager.check_health()
    ckpt_ok = (
        await checkpointer_manager.check_health() if checkpointer_manager is not None else True
    )
    if not db_ok or not ckpt_ok:
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return ReadinessResponse(status="degraded", database="ok" if db_ok else "error")
    return ReadinessResponse(status="ready", database="ok")


@router.get("/version", response_model=VersionResponse)
async def api_version(
    settings: Annotated[Settings, Depends(get_settings)],
) -> VersionResponse:
    """Return service, package, and API version metadata."""
    return VersionResponse(
        app_version=__version__,
        api_version="v1",
        environment=settings.sentinel_env,
        deployment_mode=settings.sentinel_deployment_mode,
    )
