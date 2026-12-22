"""SentinelAI CLI entrypoint (Phase 0 init-env & Phase 2 MCP STDIO servers/demo)."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from sentinel_ai.config.env_init import init_local_env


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

    return 1


if __name__ == "__main__":
    sys.exit(main())
