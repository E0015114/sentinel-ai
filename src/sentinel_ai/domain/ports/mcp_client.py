"""Read-only MCP gateway protocols decoupling LangGraph from FastMCP transport."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from sentinel_ai.domain.schemas.alert import AssetContext, IOCType
from sentinel_ai.domain.schemas.mcp import (
    AllowlistMatch,
    CVEEnrichmentResult,
    IOCEnrichmentResult,
    SocContextResult,
)


@runtime_checkable
class ThreatIntelGateway(Protocol):
    """Port for external threat-intelligence lookups via threat-intel-mcp."""

    async def lookup_ioc(
        self,
        *,
        ioc_id: str,
        ioc_type: IOCType,
        value: str,
    ) -> IOCEnrichmentResult:
        """Enrich a validated public IOC (IP, domain, URL, or file hash)."""
        ...

    async def lookup_cve(self, cve_id: str) -> CVEEnrichmentResult:
        """Lookup exact vulnerability intelligence for a validated CVE ID."""
        ...


@runtime_checkable
class SocContextGateway(Protocol):
    """Port for internal SOC context queries via soc-context-mcp."""

    async def get_asset_context(
        self,
        *,
        hostname: str | None = None,
        internal_ip: str | None = None,
    ) -> AssetContext | None:
        """Look up internal asset criticality and ownership metadata."""
        ...

    async def get_soc_context(
        self,
        *,
        hostname: str | None = None,
        internal_ip: str | None = None,
        username: str | None = None,
        window_hours: int = 24,
    ) -> SocContextResult:
        """Fetch consolidated asset context and recent related alert counts."""
        ...

    async def check_allowlist(
        self,
        *,
        iocs: list[str],
        alert_title: str,
    ) -> AllowlistMatch:
        """Evaluate deterministic suppression/allowlist rules."""
        ...
