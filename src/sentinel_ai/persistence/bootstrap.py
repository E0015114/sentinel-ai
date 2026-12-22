"""Shared database bootstrap, idempotent asset seeding, and allowlist evaluation.

Used identically by the Phase 1 FastAPI control plane and the Phase 2 SOC Context
MCP server so schema initialization and YAML asset seeding never diverge.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.schemas.alert import AssetContext
from sentinel_ai.domain.schemas.mcp import AllowlistMatch
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.persistence.repositories import SQLAssetRepository
from sentinel_ai.security.ioc_validator import refang_text

logger = get_logger(__name__)

DEFAULT_ASSETS_SEED_PATH = Path("knowledge/assets_seed.yml")
DEFAULT_ALLOWLISTS_SEED_PATH = Path("knowledge/allowlists_seed.yml")


@dataclass(frozen=True)
class AllowlistRules:
    """Read-only benign suppression rules loaded from knowledge/allowlists_seed.yml."""

    benign_domains: frozenset[str] = frozenset()
    benign_ips: frozenset[str] = frozenset()
    benign_alert_titles: frozenset[str] = frozenset()


def load_assets_seed(seed_path: Path = DEFAULT_ASSETS_SEED_PATH) -> list[AssetContext]:
    """Load and validate AssetContext records from a YAML seed file."""
    if not seed_path.exists():
        return []
    raw: Any = yaml.safe_load(seed_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return []
    entries = raw.get("assets", [])
    if not isinstance(entries, list):
        return []
    return [AssetContext.model_validate(item) for item in entries]


async def initialize_soc_database(
    db_manager: DatabaseManager,
    *,
    assets_seed_path: Path | None = DEFAULT_ASSETS_SEED_PATH,
) -> int:
    """Create Domain DB tables and idempotently seed local asset inventory.

    Returns the number of assets upserted from YAML (0 if no seed file is present).
    """
    await db_manager.init_db()
    if assets_seed_path is None or not assets_seed_path.exists():
        return 0

    assets = load_assets_seed(assets_seed_path)
    if not assets:
        return 0

    async with db_manager.session() as session:
        repo = SQLAssetRepository(session)
        upserted = await repo.upsert_many(assets)
        await session.commit()

    logger.info(
        "soc_assets_seeded",
        asset_count=upserted,
        seed_path=str(assets_seed_path),
    )
    return upserted


def load_allowlist_rules(path: Path = DEFAULT_ALLOWLISTS_SEED_PATH) -> AllowlistRules:
    """Load deterministic read-only allowlist rules from YAML."""
    if not path.exists():
        return AllowlistRules()
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        return AllowlistRules()
    section = raw.get("allowlists", {})
    if not isinstance(section, dict):
        return AllowlistRules()

    domains = frozenset(
        str(d).strip().lower().rstrip(".")
        for d in section.get("benign_domains", [])
        if str(d).strip()
    )
    ips = frozenset(
        str(ip).strip().lower() for ip in section.get("benign_ips", []) if str(ip).strip()
    )
    titles = frozenset(
        str(t).strip().lower()
        for t in section.get("benign_alert_titles", [])
        if str(t).strip()
    )
    return AllowlistRules(
        benign_domains=domains,
        benign_ips=ips,
        benign_alert_titles=titles,
    )


def evaluate_allowlist(
    rules: AllowlistRules,
    *,
    iocs: list[str] | None = None,
    alert_titles: list[str] | None = None,
) -> list[AllowlistMatch]:
    """Deterministically check IOCs and alert titles against configured allowlist rules."""
    matches: list[AllowlistMatch] = []
    seen_keys: set[tuple[str, str]] = set()

    for raw_ioc in iocs or []:
        cleaned = refang_text(raw_ioc.strip()).lower().rstrip(".")
        if not cleaned:
            continue
        if cleaned in rules.benign_ips:
            key = ("benign_ips", cleaned)
            if key not in seen_keys:
                seen_keys.add(key)
                matches.append(
                    AllowlistMatch(
                        matched=True,
                        rule_name="benign_ips",
                        reason=f"IP '{cleaned}' is listed in knowledge/allowlists_seed.yml",
                    )
                )
        for domain in rules.benign_domains:
            if cleaned == domain or cleaned.endswith(f".{domain}"):
                key = ("benign_domains", domain)
                if key not in seen_keys:
                    seen_keys.add(key)
                    matches.append(
                        AllowlistMatch(
                            matched=True,
                            rule_name="benign_domains",
                            reason=(
                                f"Domain '{cleaned}' matches allowlisted domain '{domain}'"
                            ),
                        )
                    )

    for raw_title in alert_titles or []:
        normalized = raw_title.strip().lower()
        if normalized and normalized in rules.benign_alert_titles:
            key = ("benign_alert_titles", normalized)
            if key not in seen_keys:
                seen_keys.add(key)
                matches.append(
                    AllowlistMatch(
                        matched=True,
                        rule_name="benign_alert_titles",
                        reason=f"Alert title '{raw_title.strip()}' matches allowlist rule",
                    )
                )

    return matches
