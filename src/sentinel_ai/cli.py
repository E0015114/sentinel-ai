"""SentinelAI CLI entrypoint (Phase 0: init-env bootstrap)."""

from __future__ import annotations

import argparse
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

    return 1


if __name__ == "__main__":
    sys.exit(main())
