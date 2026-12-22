"""FastAPI application factory for SentinelAI (Control Plane + Phase 5 HITL)."""

from __future__ import annotations

from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request, Response

from sentinel_ai import __version__
from sentinel_ai.api.auth import ApiKeyAuthProvider
from sentinel_ai.api.errors import register_exception_handlers
from sentinel_ai.api.v1 import v1_router
from sentinel_ai.config.logging import configure_logging, get_logger
from sentinel_ai.config.settings import Settings, load_settings
from sentinel_ai.domain.exceptions import KnowledgeStoreError
from sentinel_ai.domain.ports.retriever import KnowledgeRetriever
from sentinel_ai.llm.router import StructuredLLMRunner
from sentinel_ai.orchestration.mcp_client import MCPTransportMode
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
    initialize_soc_database,
)
from sentinel_ai.persistence.checkpointer import create_checkpointer_manager
from sentinel_ai.persistence.database import create_database_manager
from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, create_knowledge_retriever
from sentinel_ai.services.approval_service import ApprovalService
from sentinel_ai.services.event_bus import InvestigationEventBus
from sentinel_ai.services.investigation_runner import InvestigationRunnerService

logger = get_logger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    llm_runner: StructuredLLMRunner | None = None,
    mcp_transport: MCPTransportMode = "stdio",
    http_transport: httpx.AsyncBaseTransport | None = None,
    knowledge_retriever: KnowledgeRetriever | None = None,
    assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
    allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH,
) -> FastAPI:
    """Create and configure a SentinelAI FastAPI application instance."""
    resolved_settings = settings if settings is not None else load_settings()

    configure_logging(
        log_level=resolved_settings.sentinel_log_level,
        log_format=resolved_settings.sentinel_log_format,
        known_secrets=resolved_settings.iter_secret_values(),
    )

    db_manager = create_database_manager(resolved_settings.sentinel_database_url)
    checkpointer_manager = create_checkpointer_manager(
        resolved_settings.sentinel_checkpointer_url
    )
    auth_provider = ApiKeyAuthProvider(resolved_settings)
    normalizer_registry = default_normalizer_registry()
    event_bus = InvestigationEventBus()
    investigation_runner = InvestigationRunnerService(
        resolved_settings,
        db_manager=db_manager,
        checkpointer_manager=checkpointer_manager,
        llm_runner=llm_runner,
        mcp_transport=mcp_transport,
        http_transport=http_transport,
        knowledge_retriever=knowledge_retriever,
        assets_seed_path=assets_seed_path,
        allowlists_path=allowlists_path,
        event_bus=event_bus,
    )
    approval_service = ApprovalService(
        settings=resolved_settings,
        db_manager=db_manager,
        runner=investigation_runner,
        event_bus=event_bus,
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        owned_retriever: QdrantKnowledgeRetriever | None = None
        persistence_initialized = False
        try:
            if knowledge_retriever is None and resolved_settings.sentinel_rag_enabled:
                try:
                    owned_retriever = create_knowledge_retriever(resolved_settings)
                    investigation_runner.set_knowledge_retriever(owned_retriever)
                    logger.info(
                        "rag_retriever_initialized",
                        qdrant_mode=resolved_settings.sentinel_qdrant_mode,
                        qdrant_path=resolved_settings.sentinel_qdrant_path,
                    )
                except (KnowledgeStoreError, OSError, ValueError) as exc:
                    owned_retriever = None
                    investigation_runner.set_knowledge_retriever(None)
                    logger.warning(
                        "rag_retriever_unavailable",
                        error_type=type(exc).__name__,
                        detail=str(exc),
                    )

            await initialize_soc_database(db_manager, assets_seed_path=assets_seed_path)
            await checkpointer_manager.initialize()
            persistence_initialized = True
            reconciled = await approval_service.reconcile_inflight_approvals()
            logger.info(
                "sentinel_api_started",
                version=__version__,
                environment=resolved_settings.sentinel_env,
                deployment_mode=resolved_settings.sentinel_deployment_mode,
                hitl_enabled=resolved_settings.sentinel_hitl_enabled,
                rag_active=investigation_runner.knowledge_retriever is not None,
                reconciled_approvals=reconciled,
            )
            yield
        finally:
            event_bus.shutdown()
            await approval_service.drain_inflight_tasks()
            await investigation_runner.drain_inflight_tasks()
            shutdown_reconciled = 0
            if persistence_initialized:
                try:
                    shutdown_reconciled = await approval_service.reconcile_inflight_approvals()
                except Exception as exc:
                    logger.warning(
                        "shutdown_reconciliation_failed",
                        error_type=type(exc).__name__,
                    )
            if owned_retriever is not None:
                owned_retriever.close()
                investigation_runner.set_knowledge_retriever(None)
            await checkpointer_manager.close()
            await db_manager.dispose()
            logger.info(
                "sentinel_api_stopped",
                shutdown_reconciled=shutdown_reconciled,
            )

    app = FastAPI(
        title="SentinelAI API",
        description="Agentic Cybersecurity Intelligence Platform — Control Plane & HITL API",
        version=__version__,
        lifespan=lifespan,
    )

    app.state.settings = resolved_settings
    app.state.db_manager = db_manager
    app.state.checkpointer_manager = checkpointer_manager
    app.state.auth_provider = auth_provider
    app.state.normalizer_registry = normalizer_registry
    app.state.event_bus = event_bus
    app.state.investigation_runner = investigation_runner
    app.state.approval_service = approval_service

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
