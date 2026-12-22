"""SentinelAI CLI entrypoint (Phase 0 init-env, Phase 2 MCP STDIO, Phase 3 LangGraph)."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path
from uuid import UUID

from sentinel_ai.config.env_init import init_local_env
from sentinel_ai.config.logging import configure_logging
from sentinel_ai.config.settings import load_settings


def main(argv: list[str] | None = None) -> int:
    """Run SentinelAI CLI commands."""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="SentinelAI Agentic Cybersecurity Intelligence Platform CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser(
        "init-env",
        help="Generate local .env with secure random development X-API-Key and MCP token.",
    )
    init_parser.add_argument("--env-file", type=Path, default=Path(".env"))
    init_parser.add_argument("--example-file", type=Path, default=Path(".env.example"))
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing .env")

    mcp_parser = subparsers.add_parser(
        "mcp",
        help="Launch an independent SentinelAI FastMCP server over STDIO transport.",
    )
    mcp_parser.add_argument(
        "server",
        choices=("threat-intel", "soc-context"),
        help="Which independent MCP server to start over STDIO.",
    )

    demo_parser = subparsers.add_parser(
        "mcp-demo",
        help="Run end-to-end STDIO MCP demonstration across Threat Intel and SOC Context servers.",
    )
    demo_parser.add_argument(
        "--enable-mock",
        action="store_true",
        help="Opt into mock Threat Intelligence responses when no live API keys are configured.",
    )
    demo_parser.add_argument(
        "--seed-sample-alerts",
        action="store_true",
        help="Idempotently ingest knowledge/sample_alerts/*.json into SQLite before running.",
    )

    investigate_parser = subparsers.add_parser(
        "investigate",
        help="Run the Phase 3 LangGraph multi-agent investigation workflow on an alert.",
    )
    target_group = investigate_parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "--alert-file",
        type=Path,
        help="Path to a raw SIEM alert JSON file (e.g. knowledge/sample_alerts/canonical_c2.json).",
    )
    target_group.add_argument(
        "--investigation-id",
        type=str,
        help="Existing persisted investigation UUID to execute.",
    )
    investigate_parser.add_argument(
        "--enable-mock-ti",
        action="store_true",
        help=(
            "Opt into deterministic mock Threat Intelligence mode when no live TI keys "
            "are configured."
        ),
    )
    investigate_parser.add_argument(
        "--mcp-transport",
        choices=("stdio", "in_process"),
        default="stdio",
        help="MCP transport mode for Phase 2 servers (default: stdio).",
    )
    investigate_parser.add_argument(
        "--internal-report",
        action="store_true",
        help=(
            "Generate a protected internal SOC report restoring reversible internal hostnames/IPs "
            "(secrets remain permanently redacted)."
        ),
    )
    investigate_parser.add_argument(
        "--output-format",
        choices=("markdown", "json", "both"),
        default="markdown",
        help="Report output format printed to stdout (default: markdown).",
    )
    investigate_parser.add_argument(
        "--save-report",
        type=Path,
        default=None,
        help="Optional file path to save the rendered investigation report.",
    )

    args = parser.parse_args(argv)

    if args.command == "init-env":
        result = init_local_env(
            env_path=args.env_file,
            example_path=args.example_file,
            force=args.force,
        )
        if result.created:
            print(
                f"Created {result.env_path} with fresh random development credentials. "
                "Do not commit .env to version control."
            )
        else:
            print(f"{result.env_path} already exists; use --force to regenerate.")
        return 0

    if args.command == "mcp":
        if args.server == "threat-intel":
            from sentinel_ai.mcp_servers.threat_intel.server import run_threat_intel_stdio

            run_threat_intel_stdio()
            return 0
        if args.server == "soc-context":
            from sentinel_ai.mcp_servers.soc_context.server import run_soc_context_stdio

            run_soc_context_stdio()
            return 0

    if args.command == "mcp-demo":
        from sentinel_ai.mcp_servers.demo import run_mcp_demo

        return asyncio.run(
            run_mcp_demo(
                enable_mock=bool(args.enable_mock),
                seed_sample_alerts=bool(args.seed_sample_alerts),
            )
        )

    if args.command == "investigate":
        return asyncio.run(_run_investigate_command(args))

    return 1


async def _run_investigate_command(args: argparse.Namespace) -> int:
    from sentinel_ai.services.investigation_runner import InvestigationRunnerService

    settings = load_settings()
    if args.enable_mock_ti:
        settings = settings.model_copy(update={"sentinel_ti_mock_fallback": True})

    # Route structured logs to stderr so stdout contains clean Markdown/JSON report output
    configure_logging(
        log_level=settings.sentinel_log_level,
        log_format=settings.sentinel_log_format,
        known_secrets=settings.iter_secret_values(),
        stream=sys.stderr,
    )

    runner = InvestigationRunnerService(
        settings,
        mcp_transport=args.mcp_transport,
    )
    try:
        if args.alert_file is not None:
            outcome = await runner.run_for_alert_file(
                args.alert_file,
                actor_id="cli",
                restore_internal_entities=bool(args.internal_report),
            )
        else:
            outcome = await runner.run_for_investigation_id(
                UUID(args.investigation_id),
                restore_internal_entities=bool(args.internal_report),
            )
    finally:
        await runner.close()

    if outcome.report is None:
        print("Investigation completed without a final report.", file=sys.stderr)
        return 1

    rendered_parts: list[str] = []
    if args.output_format in {"markdown", "both"}:
        rendered_parts.append(outcome.report.markdown_report.rstrip())
    if args.output_format in {"json", "both"}:
        report_json = json.dumps(outcome.report.model_dump(mode="json"), indent=2)
        rendered_parts.append(report_json)

    output_text = "\n\n".join(rendered_parts) + "\n"
    if args.save_report is not None:
        args.save_report.parent.mkdir(parents=True, exist_ok=True)
        args.save_report.write_text(output_text, encoding="utf-8")
        print(f"Saved investigation report to {args.save_report}", file=sys.stderr)

    print(output_text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
