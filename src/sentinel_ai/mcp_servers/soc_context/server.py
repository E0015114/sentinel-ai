"""FastMCP server definition for strictly read-only SOC Context queries (STDIO)."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from sentinel_ai.config.logging import configure_logging
from sentinel_ai.config.settings import Settings, load_settings
from sentinel_ai.mcp_servers.soc_context.service import SERVER_NAME, SocContextService
from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
    initialize_soc_database,
)
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager

_READ_ONLY_LOCAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}


def create_soc_context_server(
    settings: Settings | None = None,
    *,
    db_manager: DatabaseManager | None = None,
    assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
    allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH,
) -> FastMCP:
    """Create the independent, strictly read-only SOC Context FastMCP server (4 tools)."""
    resolved_settings = settings if settings is not None else load_settings()
    service = SocContextService(
        resolved_settings,
        db_manager=db_manager,
        assets_seed_path=assets_seed_path,
        allowlists_path=allowlists_path,
    )

    mcp = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "Strictly read-only internal SOC Context MCP server for SentinelAI. "
            "Queries persisted Phase 1 SQLite alerts, investigation history, seeded internal "
            "asset inventory, and deterministic allowlist rules. Never modifies data or "
            "fabricates missing records."
        ),
    )

    @mcp.tool(
        name="soc_search_alerts",
        description=(
            "Search persisted SOC alerts in SQLite by free-text query, hostname, username, "
            "IOC value (defanged or canonical), severity, or source_system within a bounded "
            "time window (1-720 hours, max 50 results). Strictly read-only."
        ),
        annotations=_READ_ONLY_LOCAL_ANNOTATIONS,
    )
    async def soc_search_alerts(
        query: str | None = None,
        hostname: str | None = None,
        username: str | None = None,
        ioc_value: str | None = None,
        severity: str | None = None,
        source_system: str | None = None,
        window_hours: int = 168,
        limit: int = 20,
    ) -> dict[str, Any]:
        return await service.search_alerts(
            query=query,
            hostname=hostname,
            username=username,
            ioc_value=ioc_value,
            severity=severity,
            source_system=source_system,
            window_hours=window_hours,
            limit=limit,
        )

    @mcp.tool(
        name="soc_get_investigation_history",
        description=(
            "Retrieve persisted investigation history from SQLite filtered by investigation_id, "
            "alert_id, lifecycle status, or hostname (max 50 results). Strictly read-only."
        ),
        annotations=_READ_ONLY_LOCAL_ANNOTATIONS,
    )
    async def soc_get_investigation_history(
        investigation_id: str | None = None,
        alert_id: str | None = None,
        status: str | None = None,
        hostname: str | None = None,
        limit: int = 20,
    ) -> dict[str, Any]:
        return await service.get_investigation_history(
            investigation_id=investigation_id,
            alert_id=alert_id,
            status=status,
            hostname=hostname,
            limit=limit,
        )

    @mcp.tool(
        name="soc_lookup_asset",
        description=(
            "Look up internal SOC asset inventory records (criticality, owner team, tags) "
            "in SQLite by asset_id, hostname, internal_ip, criticality, or free-text query. "
            "Strictly read-only."
        ),
        annotations=_READ_ONLY_LOCAL_ANNOTATIONS,
    )
    async def soc_lookup_asset(
        asset_id: str | None = None,
        hostname: str | None = None,
        internal_ip: str | None = None,
        query: str | None = None,
        criticality: str | None = None,
        limit: int = 10,
    ) -> dict[str, Any]:
        return await service.lookup_asset(
            asset_id=asset_id,
            hostname=hostname,
            internal_ip=internal_ip,
            query=query,
            criticality=criticality,
            limit=limit,
        )

    @mcp.tool(
        name="soc_get_incident_context",
        description=(
            "Retrieve consolidated internal incident context combining matched asset inventory, "
            "related persisted alerts, investigation history, and deterministic allowlist matches. "
            "Requires at least one of alert_id, hostname, internal_ip, username, or ioc_value. "
            "Strictly read-only."
        ),
        annotations=_READ_ONLY_LOCAL_ANNOTATIONS,
    )
    async def soc_get_incident_context(
        alert_id: str | None = None,
        hostname: str | None = None,
        internal_ip: str | None = None,
        username: str | None = None,
        ioc_value: str | None = None,
        window_hours: int = 168,
        limit: int = 10,
    ) -> dict[str, Any]:
        return await service.get_incident_context(
            alert_id=alert_id,
            hostname=hostname,
            internal_ip=internal_ip,
            username=username,
            ioc_value=ioc_value,
            window_hours=window_hours,
            limit=limit,
        )

    return mcp


async def _bootstrap_soc_db(settings: Settings) -> None:
    db_manager = create_database_manager(settings.sentinel_database_url)
    try:
        await initialize_soc_database(db_manager)
    finally:
        await db_manager.dispose()


def run_soc_context_stdio(settings: Settings | None = None) -> None:
    """Configure stderr-only logging, run shared DB bootstrap, and serve over STDIO."""
    resolved_settings = settings if settings is not None else load_settings()
    configure_logging(
        log_level=resolved_settings.sentinel_log_level,
        log_format=resolved_settings.sentinel_log_format,
        known_secrets=resolved_settings.iter_secret_values(),
        stream=sys.stderr,
    )
    asyncio.run(_bootstrap_soc_db(resolved_settings))

    server = create_soc_context_server(resolved_settings)
    server.run(transport="stdio", show_banner=False)
