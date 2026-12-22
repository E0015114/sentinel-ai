"""FastAPI dependency injection providers for persistence, services, and RBAC auth."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable, Coroutine
from typing import Annotated, Any, cast

from fastapi import Depends, Request, Security
from fastapi.security import APIKeyHeader
from sqlalchemy.ext.asyncio import AsyncSession

from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.ports.auth import AuthContext, AuthProvider, Role
from sentinel_ai.orchestration.normalizers import NormalizerRegistry
from sentinel_ai.persistence.checkpointer import CheckpointerManager
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.persistence.repositories import (
    SQLAlertRepository,
    SQLAuditRepository,
    SQLInvestigationRepository,
)
from sentinel_ai.services.alert_ingestion import AlertIngestionService
from sentinel_ai.services.approval_service import ApprovalService
from sentinel_ai.services.event_bus import InvestigationEventBus
from sentinel_ai.services.investigation_runner import InvestigationRunnerService

API_KEY_HEADER = APIKeyHeader(name="X-API-Key", auto_error=False)


def get_settings(request: Request) -> Settings:
    """Return application Settings bound to app.state."""
    return cast(Settings, request.app.state.settings)


def get_db_manager(request: Request) -> DatabaseManager:
    """Return the DatabaseManager bound to app.state."""
    return cast(DatabaseManager, request.app.state.db_manager)


def get_checkpointer_manager(request: Request) -> CheckpointerManager | None:
    """Return the CheckpointerManager bound to app.state (if configured)."""
    mgr = getattr(request.app.state, "checkpointer_manager", None)
    return cast(CheckpointerManager | None, mgr)


def get_investigation_runner(request: Request) -> InvestigationRunnerService:
    """Return the InvestigationRunnerService bound to app.state."""
    return cast(InvestigationRunnerService, request.app.state.investigation_runner)


def get_approval_service(request: Request) -> ApprovalService:
    """Return the ApprovalService bound to app.state."""
    return cast(ApprovalService, request.app.state.approval_service)


def get_event_bus(request: Request) -> InvestigationEventBus:
    """Return the single-worker InvestigationEventBus bound to app.state."""
    return cast(InvestigationEventBus, request.app.state.event_bus)


def get_auth_provider(request: Request) -> AuthProvider:
    """Return the AuthProvider bound to app.state."""
    return cast(AuthProvider, request.app.state.auth_provider)


def get_normalizer_registry(request: Request) -> NormalizerRegistry:
    """Return the Phase 0 NormalizerRegistry bound to app.state."""
    return cast(NormalizerRegistry, request.app.state.normalizer_registry)


async def get_db_session(
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
) -> AsyncIterator[AsyncSession]:
    """Yield a scoped async SQLAlchemy session for read/standard requests."""
    async with db_manager.session() as session:
        yield session


async def get_immediate_db_session(
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
) -> AsyncIterator[AsyncSession]:
    """Yield an AsyncSession started with SQLite BEGIN IMMEDIATE for atomic write+audit flows."""
    async with db_manager.session() as session:
        if db_manager.is_sqlite:
            await session.connection(execution_options={"sqlite_immediate": True})
        yield session


def get_alert_repository(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> SQLAlertRepository:
    """Build a request-scoped SQLAlertRepository."""
    return SQLAlertRepository(session)


def get_investigation_repository(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> SQLInvestigationRepository:
    """Build a request-scoped SQLInvestigationRepository."""
    return SQLInvestigationRepository(session)


def get_audit_repository(
    session: Annotated[AsyncSession, Depends(get_db_session)],
) -> SQLAuditRepository:
    """Build a request-scoped SQLAuditRepository."""
    return SQLAuditRepository(session)


def get_alert_ingestion_service(
    session: Annotated[AsyncSession, Depends(get_immediate_db_session)],
    normalizer_registry: Annotated[NormalizerRegistry, Depends(get_normalizer_registry)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> AlertIngestionService:
    """Wire AlertIngestionService over a BEGIN IMMEDIATE session (alert + inv + audit)."""
    return AlertIngestionService(
        alert_repo=SQLAlertRepository(session),
        investigation_repo=SQLInvestigationRepository(session),
        audit_repo=SQLAuditRepository(session),
        normalizer_registry=normalizer_registry,
        settings=settings,
        transaction=session,
    )


async def get_auth_context(
    api_key: Annotated[str | None, Security(API_KEY_HEADER)],
    auth_provider: Annotated[AuthProvider, Depends(get_auth_provider)],
) -> AuthContext:
    """Authenticate caller via X-API-Key header."""
    return await auth_provider.authenticate(api_key)


def require_roles(
    *roles: Role,
) -> Callable[..., Coroutine[Any, Any, AuthContext]]:
    """Dependency factory enforcing RBAC role authorization on a route."""
    allowed = frozenset(roles)

    async def _enforce(
        context: Annotated[AuthContext, Depends(get_auth_context)],
        auth_provider: Annotated[AuthProvider, Depends(get_auth_provider)],
    ) -> AuthContext:
        auth_provider.authorize(context, allowed)
        return context

    return _enforce
