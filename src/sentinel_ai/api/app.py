"""FastAPI application factory for SentinelAI (Phase 1 Backend & Persistence)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from uuid import uuid4

from fastapi import FastAPI, Request, Response

from sentinel_ai import __version__
from sentinel_ai.api.auth import ApiKeyAuthProvider
from sentinel_ai.api.errors import register_exception_handlers
from sentinel_ai.api.v1 import v1_router
from sentinel_ai.config.logging import configure_logging, get_logger
from sentinel_ai.config.settings import Settings, load_settings
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.persistence.bootstrap import initialize_soc_database
from sentinel_ai.persistence.database import create_database_manager

logger = get_logger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure a SentinelAI FastAPI application instance."""
    resolved_settings = settings if settings is not None else load_settings()

    configure_logging(
        log_level=resolved_settings.sentinel_log_level,
        log_format=resolved_settings.sentinel_log_format,
        known_secrets=resolved_settings.iter_secret_values(),
    )

    db_manager = create_database_manager(resolved_settings.sentinel_database_url)
    auth_provider = ApiKeyAuthProvider(resolved_settings)
    normalizer_registry = default_normalizer_registry()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await initialize_soc_database(db_manager)
        logger.info(
            "sentinel_api_started",
            version=__version__,
            environment=resolved_settings.sentinel_env,
            deployment_mode=resolved_settings.sentinel_deployment_mode,
        )
        try:
            yield
        finally:
            await db_manager.dispose()
            logger.info("sentinel_api_stopped")

    app = FastAPI(
        title="SentinelAI API",
        description="Agentic Cybersecurity Intelligence Platform — Phase 1 Control Plane",
        version=__version__,
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.db_manager = db_manager
    app.state.auth_provider = auth_provider
    app.state.normalizer_registry = normalizer_registry

    @app.middleware("http")
    async def attach_request_id(
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid4())
        request.state.request_id = req_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = req_id
        return response

    register_exception_handlers(app)
    app.include_router(v1_router)

    return app
