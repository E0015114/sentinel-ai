"""SOC Context FastMCP server package (Phase 2 — strictly read-only)."""

from sentinel_ai.mcp_servers.soc_context.server import (
    create_soc_context_server,
    run_soc_context_stdio,
)
from sentinel_ai.mcp_servers.soc_context.service import SERVER_NAME, SocContextService

__all__ = [
    "SERVER_NAME",
    "SocContextService",
    "create_soc_context_server",
    "run_soc_context_stdio",
]
