"""Typed MCP client adapters for existing Phase 2 Threat Intel and SOC Context servers.

Supports both:
- `stdio` transport (default): spawns the independent Phase 2 FastMCP STDIO servers
  (`sentinel mcp threat-intel` and `sentinel mcp soc-context`).
- `in_process` transport: connects via `fastmcp.Client` directly against the Phase 2
  FastMCP server instances (fast offline testing without subprocess overhead).

Every tool call preserves structured `EvidenceProvenance` from `MCPToolEnvelope` and
never interprets missing, unconfigured, mocked, or failed lookups as benign.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from contextlib import AsyncExitStack
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal, Protocol, runtime_checkable

import httpx
from fastmcp import Client as FastMCPClient
from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.schemas.alert import IOCType
from sentinel_ai.domain.schemas.investigation import EvidenceProvenance
from sentinel_ai.domain.schemas.mcp import (
    IOCEnrichmentResult,
    MCPToolEnvelope,
    SocContextResult,
)
from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
)
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.security.ioc_validator import defang_ioc

logger = get_logger(__name__)

MCPTransportMode = Literal["stdio", "in_process"]


@runtime_checkable
class _ToolInvoker(Protocol):
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class ThreatIntelLookupOutcome:
    """Result of one public IOC lookup through sentinel-threat-intel MCP."""

    enrichment: IOCEnrichmentResult
    provenance: EvidenceProvenance
    degraded: bool
    warning: str | None = None


@dataclass(frozen=True)
class SocContextLookupOutcome:
    """Result of internal SOC context enrichment through sentinel-soc-context MCP."""

    soc_context: SocContextResult | None
    soc_details: dict[str, Any]
    provenance: list[EvidenceProvenance]
    degraded: bool
    warnings: tuple[str, ...] = ()


def _resolve_sentinel_command(subcommand_args: list[str]) -> tuple[str, list[str]]:
    """Resolve the active environment's `sentinel` CLI executable (or python -c fallback)."""
    exe_name = "sentinel.exe" if os.name == "nt" else "sentinel"
    candidate = Path(sys.executable).parent / exe_name
    if candidate.exists():
        return str(candidate), subcommand_args
    return sys.executable, [
        "-c",
        (
            "import sys; from sentinel_ai.cli import main; "
            f"sys.exit(main({subcommand_args!r}))"
        ),
    ]


def _extract_mcp_json(result: Any) -> dict[str, Any]:
    """Extract JSON dict payload from either mcp.ClientSession or fastmcp.Client CallToolResult."""
    for attr in ("structured_content", "data"):
        structured = getattr(result, attr, None)
        if isinstance(structured, dict):
            if "result" in structured and isinstance(structured["result"], dict):
                return structured["result"]
            if "ok" in structured:
                return structured

    content = getattr(result, "content", None)
    if isinstance(content, list):
        for block in content:
            text = getattr(block, "text", None)
            if isinstance(text, str) and text.strip():
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    return parsed

    if isinstance(result, dict):
        return result

    return {
        "ok": False,
        "error_code": "ERR_EMPTY_MCP_RESPONSE",
        "error_message": "MCP server returned an empty or unparseable tool payload.",
        "source": "sentinel-mcp",
    }


def _envelope_to_provenance(
    envelope: MCPToolEnvelope,
    *,
    fallback_server: str,
    fallback_tool: str,
    target_ref: str | None,
) -> EvidenceProvenance:
    prov = envelope.provenance
    return EvidenceProvenance(
        server=prov.server if prov else fallback_server,
        tool=prov.tool if prov else fallback_tool,
        source=prov.source if prov else envelope.source,
        mode=prov.mode if prov else ("mock" if envelope.is_mock else "live"),
        target_ref=target_ref,
        ok=envelope.ok,
        error_code=envelope.error_code,
        error_message=envelope.error_message,
        is_mock=envelope.is_mock,
        cached=envelope.cached,
        latency_ms=envelope.latency_ms,
        providers_queried=list(prov.providers_queried) if prov else [],
        providers_unconfigured=list(prov.providers_unconfigured) if prov else [],
        providers_unsupported=list(prov.providers_unsupported) if prov else [],
        providers_mocked=list(prov.providers_mocked) if prov else [],
        provider_errors=list(prov.provider_errors) if prov else [],
        note=prov.note if prov else None,
        timestamp=envelope.timestamp,
    )


def _ti_tool_and_args(ioc_type: IOCType, value: str) -> tuple[str, dict[str, Any]]:
    if ioc_type in {"ipv4", "ipv6"}:
        return "ti_lookup_ip", {"ip": value}
    if ioc_type == "domain":
        return "ti_lookup_domain", {"domain": value}
    if ioc_type == "url":
        return "ti_lookup_url", {"url": value}
    return "ti_lookup_hash", {"file_hash": value, "hash_type": ioc_type}


def _build_stdio_env(settings: Settings) -> dict[str, str]:
    """Build subprocess environment forwarding explicit Settings to STDIO MCP servers."""
    env = dict(os.environ)
    env["SENTINEL_ENV"] = settings.sentinel_env
    env["SENTINEL_LOG_LEVEL"] = settings.sentinel_log_level
    env["SENTINEL_LOG_FORMAT"] = settings.sentinel_log_format
    env["SENTINEL_DATABASE_URL"] = settings.sentinel_database_url
    env["SENTINEL_INTERNAL_DOMAINS"] = settings.sentinel_internal_domains
    env["SENTINEL_MCP_HTTP_TIMEOUT_SEC"] = str(settings.sentinel_mcp_http_timeout_sec)
    env["SENTINEL_TI_MOCK_FALLBACK"] = "true" if settings.sentinel_ti_mock_fallback else "false"

    secret_env_pairs = (
        ("ABUSECH_AUTH_KEY", settings.abusech_auth_key),
        ("VIRUSTOTAL_API_KEY", settings.virustotal_api_key),
        ("ABUSEIPDB_API_KEY", settings.abuseipdb_api_key),
        ("OTX_API_KEY", settings.otx_api_key),
        ("NVD_API_KEY", settings.nvd_api_key),
    )
    for var_name, secret_val in secret_env_pairs:
        if secret_val is not None:
            env[var_name] = secret_val.get_secret_value()
    return env


class MCPThreatIntelClient:
    """Client adapter for Phase 2 `sentinel-threat-intel` MCP tools with bounded retries."""

    def __init__(
        self,
        invoker: _ToolInvoker,
        *,
        timeout_sec: float = 12.0,
        max_retries: int = 1,
    ) -> None:
        self._invoker = invoker
        self._timeout_sec = max(2.0, timeout_sec)
        self._max_retries = max(0, min(max_retries, 2))

    async def lookup_ioc_with_provenance(
        self,
        *,
        ioc_id: str,
        ioc_type: IOCType,
        value: str,
    ) -> ThreatIntelLookupOutcome:
        """Query the appropriate `ti_lookup_*` tool and preserve full envelope provenance."""
        tool_name, args = _ti_tool_and_args(ioc_type, value)
        defanged = defang_ioc(ioc_type, value)

        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                raw_res = await asyncio.wait_for(
                    self._invoker.call_tool(tool_name, args),
                    timeout=self._timeout_sec,
                )
                payload = _extract_mcp_json(raw_res)
                envelope = MCPToolEnvelope.model_validate(payload)
                provenance = _envelope_to_provenance(
                    envelope,
                    fallback_server="sentinel-threat-intel",
                    fallback_tool=tool_name,
                    target_ref=ioc_id,
                )

                if envelope.ok and isinstance(envelope.data, dict):
                    enrichment = IOCEnrichmentResult.model_validate(envelope.data)
                    # Always preserve the canonical alert ioc_id for exact reference matching
                    if enrichment.ioc_id != ioc_id:
                        enrichment = enrichment.model_copy(update={"ioc_id": ioc_id})

                    degraded = enrichment.is_mock or bool(provenance.provider_errors)
                    warning: str | None = None
                    if enrichment.is_mock:
                        warning = (
                            f"Threat intelligence for {ioc_id} ({defanged}) used opt-in mock "
                            "mode (verdict='unknown'; not live threat intelligence)."
                        )
                    elif provenance.provider_errors:
                        warning = (
                            f"Partial threat intelligence for {ioc_id} ({defanged}): "
                            + "; ".join(provenance.provider_errors)
                        )
                    return ThreatIntelLookupOutcome(
                        enrichment=enrichment,
                        provenance=provenance,
                        degraded=degraded,
                        warning=warning,
                    )

                # Non-ok envelope: NEVER treat as benign; record unknown enrichment + warning
                err_code = envelope.error_code or "ERR_MCP_TOOL"
                err_msg = envelope.error_message or "Threat intelligence lookup failed."
                fallback_enrichment = IOCEnrichmentResult(
                    ioc_id=ioc_id,
                    ioc_type=ioc_type,
                    defanged_value=defanged,
                    verdict="unknown",
                    risk_score=0,
                    provider_hits=[],
                    is_mock=False,
                    cached=False,
                    fetched_at=datetime.now(UTC),
                )
                warning = (
                    f"Threat intelligence unavailable for {ioc_id} ({defanged}) "
                    f"[{err_code}]: {err_msg}"
                )
                return ThreatIntelLookupOutcome(
                    enrichment=fallback_enrichment,
                    provenance=provenance,
                    degraded=True,
                    warning=warning,
                )
            except Exception as exc:
                last_exc = exc
                logger.warning(
                    "mcp_threat_intel_call_failed",
                    tool=tool_name,
                    ioc_id=ioc_id,
                    attempt=attempt + 1,
                    error_type=type(exc).__name__,
                )
                if attempt < self._max_retries:
                    await asyncio.sleep(0.25 * (attempt + 1))

        err_name = type(last_exc).__name__ if last_exc is not None else "UnknownError"
        provenance = EvidenceProvenance(
            server="sentinel-threat-intel",
            tool=tool_name,
            source="sentinel-threat-intel",
            mode="error",
            target_ref=ioc_id,
            ok=False,
            error_code="ERR_MCP_TRANSPORT",
            error_message=f"MCP call failed after retries ({err_name}).",
            is_mock=False,
            cached=False,
            latency_ms=0,
            note="Transport or timeout failure; never interpreted as benign.",
        )
        enrichment = IOCEnrichmentResult(
            ioc_id=ioc_id,
            ioc_type=ioc_type,
            defanged_value=defanged,
            verdict="unknown",
            risk_score=0,
            provider_hits=[],
            is_mock=False,
            cached=False,
            fetched_at=datetime.now(UTC),
        )
        return ThreatIntelLookupOutcome(
            enrichment=enrichment,
            provenance=provenance,
            degraded=True,
            warning=(
                f"Threat intelligence MCP transport failure for {ioc_id} ({defanged}): "
                f"{err_name}."
            ),
        )


class MCPSocContextClient:
    """Client adapter for Phase 2 `sentinel-soc-context` MCP tools with bounded retries."""

    def __init__(
        self,
        invoker: _ToolInvoker,
        *,
        timeout_sec: float = 10.0,
        max_retries: int = 1,
    ) -> None:
        self._invoker = invoker
        self._timeout_sec = max(2.0, timeout_sec)
        self._max_retries = max(0, min(max_retries, 2))

    async def _call_envelope(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        *,
        target_ref: str,
    ) -> tuple[MCPToolEnvelope | None, EvidenceProvenance, str | None]:
        last_exc: Exception | None = None
        for attempt in range(self._max_retries + 1):
            try:
                raw_res = await asyncio.wait_for(
                    self._invoker.call_tool(tool_name, arguments),
                    timeout=self._timeout_sec,
                )
                payload = _extract_mcp_json(raw_res)
                envelope = MCPToolEnvelope.model_validate(payload)
                provenance = _envelope_to_provenance(
                    envelope,
                    fallback_server="sentinel-soc-context",
                    fallback_tool=tool_name,
                    target_ref=target_ref,
                )
                if envelope.ok:
                    return envelope, provenance, None
                warning = (
                    f"SOC context tool '{tool_name}' returned {envelope.error_code}: "
                    f"{envelope.error_message}"
                )
                return envelope, provenance, warning
            except Exception as exc:
                last_exc = exc
                logger.warning(
                    "mcp_soc_context_call_failed",
                    tool=tool_name,
                    attempt=attempt + 1,
                    error_type=type(exc).__name__,
                )
                if attempt < self._max_retries:
                    await asyncio.sleep(0.25 * (attempt + 1))

        err_name = type(last_exc).__name__ if last_exc is not None else "UnknownError"
        provenance = EvidenceProvenance(
            server="sentinel-soc-context",
            tool=tool_name,
            source="sentinel-soc-context",
            mode="error",
            target_ref=target_ref,
            ok=False,
            error_code="ERR_MCP_TRANSPORT",
            error_message=f"SOC Context MCP call failed ({err_name}).",
            note="Unavailable SOC context is never assumed benign.",
        )
        return None, provenance, f"SOC context MCP transport failure ({tool_name}): {err_name}."

    async def get_incident_context_with_provenance(
        self,
        *,
        alert_id: str | None = None,
        hostname: str | None = None,
        internal_ip: str | None = None,
        username: str | None = None,
        primary_ioc: str | None = None,
        window_hours: int = 168,
        limit: int = 10,
    ) -> SocContextLookupOutcome:
        """Query consolidated SOC context and optional IOC-correlated historical alerts."""
        ctx_args: dict[str, Any] = {
            "window_hours": window_hours,
            "limit": limit,
        }
        if alert_id:
            ctx_args["alert_id"] = alert_id
        if hostname:
            ctx_args["hostname"] = hostname
        if internal_ip:
            ctx_args["internal_ip"] = internal_ip
        if username:
            ctx_args["username"] = username
        if primary_ioc:
            ctx_args["ioc_value"] = primary_ioc

        if not any(
            k in ctx_args for k in ("alert_id", "hostname", "internal_ip", "username", "ioc_value")
        ):
            return SocContextLookupOutcome(
                soc_context=None,
                soc_details={},
                provenance=[],
                degraded=True,
                warnings=(
                    "No host, user, alert_id, or IOC anchor available for SOC context lookup.",
                ),
            )

        calls = [
            self._call_envelope(
                "soc_get_incident_context",
                ctx_args,
                target_ref=hostname or alert_id or primary_ioc or "incident",
            )
        ]
        # Independent concurrent lookup for historical alerts matching the primary external IOC
        if primary_ioc:
            calls.append(
                self._call_envelope(
                    "soc_search_alerts",
                    {"ioc_value": primary_ioc, "window_hours": window_hours, "limit": limit},
                    target_ref=f"ioc_history:{primary_ioc}",
                )
            )

        results = await asyncio.gather(*calls)
        ctx_env, ctx_prov, ctx_warn = results[0]

        provenance_list: list[EvidenceProvenance] = [ctx_prov]
        warnings: list[str] = []
        if ctx_warn:
            warnings.append(ctx_warn)

        soc_context: SocContextResult | None = None
        soc_details: dict[str, Any] = {}
        degraded = False

        if ctx_env is not None and ctx_env.ok and isinstance(ctx_env.data, dict):
            raw_ctx = ctx_env.data.get("soc_context")
            if isinstance(raw_ctx, dict):
                soc_context = SocContextResult.model_validate(raw_ctx)
            soc_details = {
                "asset": ctx_env.data.get("asset"),
                "related_alerts": ctx_env.data.get("related_alerts", []),
                "investigations": ctx_env.data.get("investigations", []),
                "allowlist_matches": ctx_env.data.get("allowlist_matches", []),
            }
        else:
            degraded = True

        if len(results) > 1:
            ioc_env, ioc_prov, ioc_warn = results[1]
            provenance_list.append(ioc_prov)
            if ioc_warn:
                warnings.append(ioc_warn)
                degraded = True
            elif ioc_env is not None and ioc_env.ok and isinstance(ioc_env.data, dict):
                soc_details["ioc_related_alerts"] = ioc_env.data.get("alerts", [])

        return SocContextLookupOutcome(
            soc_context=soc_context,
            soc_details=soc_details,
            provenance=provenance_list,
            degraded=degraded,
            warnings=tuple(warnings),
        )


class InvestigationMCPContext:
    """Async context manager holding live MCP client connections for an investigation run."""

    def __init__(
        self,
        settings: Settings,
        *,
        transport: MCPTransportMode = "stdio",
        db_manager: DatabaseManager | None = None,
        http_transport: httpx.AsyncBaseTransport | None = None,
        assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
        allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH,
    ) -> None:
        self._settings = settings
        self._transport = transport
        self._db_manager = db_manager
        self._http_transport = http_transport
        self._assets_seed_path = assets_seed_path
        self._allowlists_path = allowlists_path
        self._exit_stack: AsyncExitStack | None = None
        self.ti_client: MCPThreatIntelClient | None = None
        self.soc_client: MCPSocContextClient | None = None

    async def __aenter__(self) -> InvestigationMCPContext:
        stack = AsyncExitStack()
        self._exit_stack = stack
        ti_timeout = float(self._settings.sentinel_mcp_http_timeout_sec) + 4.0

        try:
            if self._transport == "in_process":
                from sentinel_ai.mcp_servers.soc_context.server import create_soc_context_server
                from sentinel_ai.mcp_servers.threat_intel.server import create_threat_intel_server

                ti_server = create_threat_intel_server(
                    self._settings,
                    http_transport=self._http_transport,
                )
                soc_server = create_soc_context_server(
                    self._settings,
                    db_manager=self._db_manager,
                    assets_seed_path=self._assets_seed_path,
                    allowlists_path=self._allowlists_path,
                )
                ti_session = await stack.enter_async_context(FastMCPClient(ti_server))
                soc_session = await stack.enter_async_context(FastMCPClient(soc_server))
                self.ti_client = MCPThreatIntelClient(ti_session, timeout_sec=ti_timeout)
                self.soc_client = MCPSocContextClient(soc_session, timeout_sec=10.0)
            else:
                env = _build_stdio_env(self._settings)
                ti_cmd, ti_args = _resolve_sentinel_command(["mcp", "threat-intel"])
                soc_cmd, soc_args = _resolve_sentinel_command(["mcp", "soc-context"])

                ti_params = StdioServerParameters(command=ti_cmd, args=ti_args, env=env)
                soc_params = StdioServerParameters(command=soc_cmd, args=soc_args, env=env)

                ti_read, ti_write = await stack.enter_async_context(stdio_client(ti_params))
                ti_session = await stack.enter_async_context(ClientSession(ti_read, ti_write))
                await ti_session.initialize()

                soc_read, soc_write = await stack.enter_async_context(stdio_client(soc_params))
                soc_session = await stack.enter_async_context(ClientSession(soc_read, soc_write))
                await soc_session.initialize()

                self.ti_client = MCPThreatIntelClient(ti_session, timeout_sec=ti_timeout)
                self.soc_client = MCPSocContextClient(soc_session, timeout_sec=10.0)
        except Exception:
            await stack.aclose()
            self._exit_stack = None
            raise

        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._exit_stack is not None:
            await self._exit_stack.aclose()
            self._exit_stack = None
        self.ti_client = None
        self.soc_client = None
