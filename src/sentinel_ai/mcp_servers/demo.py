"""End-to-end STDIO demonstration runner for SentinelAI Phase 2 MCP servers."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

from sentinel_ai.config.settings import Settings, load_settings
from sentinel_ai.domain.schemas.alert import RawAlertEnvelope
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.persistence.bootstrap import initialize_soc_database
from sentinel_ai.persistence.database import create_database_manager
from sentinel_ai.persistence.repositories import SQLAlertRepository, SQLInvestigationRepository
from sentinel_ai.services.alert_ingestion import AlertIngestionService

SAMPLE_ALERTS_DIR = Path("knowledge/sample_alerts")


def _resolve_sentinel_command(subcommand_args: list[str]) -> tuple[str, list[str]]:
    """Resolve the canonical `sentinel` CLI executable inside the active Python environment."""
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


def _extract_tool_json(result: Any) -> dict[str, Any]:
    """Extract structured JSON dict from an MCP CallToolResult."""
    structured = getattr(result, "structured_content", None)
    if isinstance(structured, dict):
        if "result" in structured and isinstance(structured["result"], dict):
            return structured["result"]
        return structured

    for block in getattr(result, "content", []) or []:
        text = getattr(block, "text", None)
        if isinstance(text, str) and text.strip():
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                return parsed
    return {"ok": False, "error_code": "ERR_EMPTY_MCP_RESPONSE"}


async def _seed_demo_data(settings: Settings, *, seed_sample_alerts: bool) -> int:
    """Initialize SQLite DB, seed assets idempotently, and optionally ingest sample alerts."""
    db_manager = create_database_manager(settings.sentinel_database_url)
    ingested_count = 0
    try:
        await initialize_soc_database(db_manager)
        if seed_sample_alerts and SAMPLE_ALERTS_DIR.exists():
            registry = default_normalizer_registry()
            for sample_file in sorted(SAMPLE_ALERTS_DIR.glob("*.json")):
                payload = json.loads(sample_file.read_text(encoding="utf-8"))
                envelope = RawAlertEnvelope.model_validate(payload)
                async with db_manager.session() as session:
                    svc = AlertIngestionService(
                        alert_repo=SQLAlertRepository(session),
                        investigation_repo=SQLInvestigationRepository(session),
                        normalizer_registry=registry,
                        settings=settings,
                        transaction=session,
                    )
                    await svc.submit_alert(envelope, actor_id="mcp-demo")
                    ingested_count += 1
    finally:
        await db_manager.dispose()
    return ingested_count


def _print_section(title: str, payload: dict[str, Any]) -> None:
    print(f"\n=== {title} ===")
    print(json.dumps(payload, indent=2))


async def run_mcp_demo(
    *,
    settings: Settings | None = None,
    enable_mock: bool = False,
    seed_sample_alerts: bool = False,
) -> int:
    """Spawn both MCP servers over STDIO and execute all 5 Phase 2 demonstration checks."""
    resolved_settings = settings if settings is not None else load_settings()

    ingested = await _seed_demo_data(
        resolved_settings,
        seed_sample_alerts=seed_sample_alerts,
    )
    print(
        f"Prepared SOC SQLite database ({resolved_settings.sentinel_database_url}); "
        f"assets seeded from knowledge/assets_seed.yml"
        + (f"; sample alerts synced: {ingested}" if seed_sample_alerts else "")
    )

    base_env = dict(os.environ)
    base_env["SENTINEL_DATABASE_URL"] = resolved_settings.sentinel_database_url
    ti_env = dict(base_env)
    if enable_mock:
        ti_env["SENTINEL_TI_MOCK_FALLBACK"] = "true"

    # --- 1 & 2: Threat Intelligence MCP Server over STDIO ---
    ti_cmd, ti_args = _resolve_sentinel_command(["mcp", "threat-intel"])
    ti_params = StdioServerParameters(command=ti_cmd, args=ti_args, env=ti_env)
    async with (
        stdio_client(ti_params) as (ti_read, ti_write),
        ClientSession(ti_read, ti_write) as ti_session,
    ):
        await ti_session.initialize()
        ti_tools = await ti_session.list_tools()
        print(
            "\nConnected to sentinel-threat-intel (STDIO). Registered tools: "
            + ", ".join(tool.name for tool in ti_tools.tools)
        )

        ip_res = await ti_session.call_tool("ti_lookup_ip", {"ip": "185.220.101.45"})
        _print_section(
            "1a. Public IP Reputation Lookup (185.220.101.45)",
            _extract_tool_json(ip_res),
        )

        priv_res = await ti_session.call_tool("ti_lookup_ip", {"ip": "10.10.1.10"})
        _print_section(
            "1b. Private IP Guardrail Check (10.10.1.10 -> ERR_PRIVATE_IOC)",
            _extract_tool_json(priv_res),
        )

        dom_res = await ti_session.call_tool(
            "ti_lookup_domain",
            {"domain": "evil-c2-stage.example.com"},
        )
        _print_section(
            "2. Suspicious Domain Lookup (evil-c2-stage.example.com)",
            _extract_tool_json(dom_res),
        )

    # --- 3, 4 & 5: SOC Context MCP Server over STDIO ---
    soc_cmd, soc_args = _resolve_sentinel_command(["mcp", "soc-context"])
    soc_params = StdioServerParameters(command=soc_cmd, args=soc_args, env=base_env)
    async with (
        stdio_client(soc_params) as (soc_read, soc_write),
        ClientSession(soc_read, soc_write) as soc_session,
    ):
        await soc_session.initialize()
        soc_tools = await soc_session.list_tools()
        print(
            "\nConnected to sentinel-soc-context (STDIO). Registered tools: "
            + ", ".join(tool.name for tool in soc_tools.tools)
        )

        asset_res = await soc_session.call_tool(
            "soc_lookup_asset",
            {"hostname": "dc01.corp.local"},
        )
        _print_section(
            "3. Asset Inventory Lookup (dc01.corp.local)",
            _extract_tool_json(asset_res),
        )

        alerts_res = await soc_session.call_tool(
            "soc_search_alerts",
            {"hostname": "wks-jdoe-104.corp.local"},
        )
        _print_section(
            "4. Search Existing SOC Alerts (wks-jdoe-104.corp.local)",
            _extract_tool_json(alerts_res),
        )

        ctx_res = await soc_session.call_tool(
            "soc_get_incident_context",
            {"hostname": "wks-jdoe-104.corp.local"},
        )
        _print_section(
            "5. Consolidated SOC Incident Context (wks-jdoe-104.corp.local)",
            _extract_tool_json(ctx_res),
        )

    return 0
