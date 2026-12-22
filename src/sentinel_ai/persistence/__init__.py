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
from sentinel_ai.persistence.checkpointer import (
    ALLOWED_CHECKPOINT_MODULES,
    CheckpointerManager,
    create_checkpointer_manager,
    normalize_checkpointer_path,
)
from sentinel_ai.persistence.database import DatabaseManager, create_database_manager
from sentinel_ai.persistence.models import (
    AlertORM,
    ApprovalORM,
    AssetORM,
    AuditEventORM,
    Base,
    InvestigationORM,
)
from sentinel_ai.persistence.repositories import (
    SQLAlertRepository,
    SQLApprovalRepository,
    SQLAssetRepository,
    SQLAuditRepository,
    SQLInvestigationRepository,
)

__all__ = [
    "ALLOWED_CHECKPOINT_MODULES",
    "DEFAULT_ALLOWLISTS_SEED_PATH",
    "DEFAULT_ASSETS_SEED_PATH",
    "AlertORM",
    "AllowlistRules",
    "ApprovalORM",
    "AssetORM",
    "AuditEventORM",
    "Base",
    "CheckpointerManager",
    "DatabaseManager",
    "InvestigationORM",
    "SQLAlertRepository",
    "SQLApprovalRepository",
    "SQLAssetRepository",
    "SQLAuditRepository",
    "SQLInvestigationRepository",
    "create_checkpointer_manager",
    "create_database_manager",
    "evaluate_allowlist",
    "initialize_soc_database",
    "load_allowlist_rules",
    "load_assets_seed",
    "normalize_checkpointer_path",
]
