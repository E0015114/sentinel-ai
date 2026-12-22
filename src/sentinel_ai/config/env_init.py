"""Local development .env bootstrap generating cryptographically secure random keys."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from pathlib import Path

DEV_API_KEY_PLACEHOLDER = "REPLACE_WITH_RANDOM_DEV_API_KEY"
MCP_TOKEN_PLACEHOLDER = "REPLACE_WITH_RANDOM_MCP_TOKEN"  # noqa: S105


@dataclass(frozen=True)
class EnvInitResult:
    """Outcome of bootstrapping a local .env file."""

    env_path: Path
    created: bool
    api_key_generated: bool
    mcp_token_generated: bool


def generate_secure_token(prefix: str = "sai", nbytes: int = 32) -> str:
    """Generate a cryptographically secure URL-safe random token."""
    return f"{prefix}_{secrets.token_urlsafe(nbytes)}"


def init_local_env(
    env_path: Path = Path(".env"),
    example_path: Path = Path(".env.example"),
    *,
    force: bool = False,
) -> EnvInitResult:
    """Create a local .env from .env.example with fresh random dev API and MCP keys.

    Never overwrites an existing .env unless force=True.
    """
    if env_path.exists() and not force:
        return EnvInitResult(
            env_path=env_path,
            created=False,
            api_key_generated=False,
            mcp_token_generated=False,
        )

    if not example_path.exists():
        raise FileNotFoundError(f"Template file not found: {example_path}")

    template = example_path.read_text(encoding="utf-8")
    api_key_generated = DEV_API_KEY_PLACEHOLDER in template
    mcp_token_generated = MCP_TOKEN_PLACEHOLDER in template

    rendered = template
    if api_key_generated:
        rendered = rendered.replace(DEV_API_KEY_PLACEHOLDER, generate_secure_token("sai_dev"))
    if mcp_token_generated:
        rendered = rendered.replace(MCP_TOKEN_PLACEHOLDER, generate_secure_token("sai_mcp"))

    env_path.write_text(rendered, encoding="utf-8")
    return EnvInitResult(
        env_path=env_path,
        created=True,
        api_key_generated=api_key_generated,
        mcp_token_generated=mcp_token_generated,
    )
