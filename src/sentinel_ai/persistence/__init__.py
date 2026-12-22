"""SQLite persistence layer implementing Phase 0 repository protocols."""

from sentinel_ai.persistence.bootstrap import (
    DEFAULT_ALLOWLISTS_SEED_PATH,
    DEFAULT_ASSETS_SEED_PATH,
    AllowlistRules,
    evaluate_allowlist,
    initialize_soc_database,
    load_allowlist_rules,
    load_assets_seed,
)
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager
from sentinel_ai.persistence.models import AlertORM, AssetORM, Base, InvestigationORM
from sentinel_ai.persistence.repositories import (
    SQLAlertRepository,
    SQLAssetRepository,
    SQLInvestigationRepository,
)

__all__ = [
    "DEFAULT_ALLOWLISTS_SEED_PATH",
    "DEFAULT_ASSETS_SEED_PATH",
    "AlertORM",
    "AllowlistRules",
    "AssetORM",
    "Base",
    "DatabaseManager",
    "InvestigationORM",
    "SQLAlertRepository",
    "SQLAssetRepository",
    "SQLInvestigationRepository",
    "create_database_manager",
    "evaluate_allowlist",
    "initialize_soc_database",
    "load_allowlist_rules",
    "load_assets_seed",
]
