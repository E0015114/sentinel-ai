"""FastMCP server definition for Threat Intelligence enrichment (STDIO transport)."""

from __future__ import annotations

import sys
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastmcp import FastMCP

from sentinel_ai.config.logging import configure_logging
from sentinel_ai.config.settings import Settings, load_settings
from sentinel_ai.mcp_servers.threat_intel.service import (
    SERVER_NAME,
    HashTypeInput,
    IndicatorTypeInput,
    ThreatIntelService,
    URLhausLookupType,
)

_READ_ONLY_EXTERNAL_ANNOTATIONS: dict[str, Any] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": True,
}


def create_threat_intel_server(
    settings: Settings | None = None,
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
) -> FastMCP:
    """Create the independent Threat Intelligence FastMCP server with 6 domain-scoped tools."""
    resolved_settings = settings if settings is not None else load_settings()
    service = ThreatIntelService(resolved_settings, http_transport=http_transport)

    @asynccontextmanager
    async def lifespan(_server: FastMCP) -> AsyncIterator[dict[str, Any]]:
        try:
            yield {}
        finally:
            await service.close()

    mcp = FastMCP(
        name=SERVER_NAME,
        instructions=(
            "Read-only external Threat Intelligence MCP server for SentinelAI. "
            "Validates all IOCs before external lookups, blocks private/internal IPs and "
            "internal corporate domains, enforces provider capability mapping, and returns "
            "structured envelopes with source, UTC timestamp, and provenance."
        ),
        lifespan=lifespan,
    )

    @mcp.tool(
        name="ti_lookup_ip",
        description=(
            "Enrich a public IPv4 or IPv6 address using IP-capable threat-intelligence "
            "providers (AbuseIPDB, VirusTotal, Abuse.ch ThreatFox). Rejects private, "
            "loopback, link-local, CGNAT, and metadata IP addresses with ERR_PRIVATE_IOC."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_ip(ip: str) -> dict[str, Any]:
        return await service.lookup_ip(ip)

    @mcp.tool(
        name="ti_lookup_domain",
        description=(
            "Enrich a public domain name using domain-capable threat-intelligence providers "
            "(VirusTotal, Abuse.ch ThreatFox, Abuse.ch URLhaus). Rejects internal corporate "
            "domains and localhost with ERR_PRIVATE_IOC."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_domain(domain: str) -> dict[str, Any]:
        return await service.lookup_domain(domain)

    @mcp.tool(
        name="ti_lookup_url",
        description=(
            "Check reputation for a public HTTP/HTTPS URL via allowlisted threat-intelligence "
            "APIs (Abuse.ch URLhaus, VirusTotal, Abuse.ch ThreatFox). Never contacts the target "
            "URL directly and blocks URLs targeting private/internal hosts."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_url(url: str) -> dict[str, Any]:
        return await service.lookup_url(url)

    @mcp.tool(
        name="ti_lookup_hash",
        description=(
            "Check reputation for an MD5, SHA-1, or SHA-256 file hash across hash-capable "
            "providers (VirusTotal for MD5/SHA-1/SHA-256; Abuse.ch ThreatFox and URLhaus for "
            "MD5/SHA-256 only)."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_hash(
        file_hash: str,
        hash_type: HashTypeInput = "auto",
    ) -> dict[str, Any]:
        return await service.lookup_hash(file_hash=file_hash, hash_type=hash_type)

    @mcp.tool(
        name="ti_lookup_threatfox",
        description=(
            "Query Abuse.ch ThreatFox directly for a validated public IOC (IPv4, IPv6, domain, "
            "URL, MD5, or SHA-256). Rejects unsupported SHA-1 hashes and private/internal IOCs."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_threatfox(
        indicator: str,
        indicator_type: IndicatorTypeInput = "auto",
    ) -> dict[str, Any]:
        return await service.lookup_threatfox(
            indicator=indicator,
            indicator_type=indicator_type,
        )

    @mcp.tool(
        name="ti_lookup_urlhaus",
        description=(
            "Query Abuse.ch URLhaus directly for a validated public URL, public host "
            "(domain/IP), or MD5/SHA-256 payload hash. Never contacts the target URL directly "
            "and rejects unsupported SHA-1 hashes and private/internal targets."
        ),
        annotations=_READ_ONLY_EXTERNAL_ANNOTATIONS,
    )
    async def ti_lookup_urlhaus(
        indicator: str,
        lookup_type: URLhausLookupType = "url",
    ) -> dict[str, Any]:
        return await service.lookup_urlhaus(indicator=indicator, lookup_type=lookup_type)

    return mcp


def run_threat_intel_stdio(settings: Settings | None = None) -> None:
    """Configure stderr-only logging and run sentinel-threat-intel over STDIO transport."""
    resolved_settings = settings if settings is not None else load_settings()
    configure_logging(
        log_level=resolved_settings.sentinel_log_level,
        log_format=resolved_settings.sentinel_log_format,
        known_secrets=resolved_settings.iter_secret_values(),
        stream=sys.stderr,
    )
    server = create_threat_intel_server(resolved_settings)
    server.run(transport="stdio", show_banner=False)
