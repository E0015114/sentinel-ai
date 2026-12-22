"""Isolated SQLite LangGraph Checkpointer lifecycle manager (AsyncSqliteSaver)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import aiosqlite
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver

from sentinel_ai.config.logging import get_logger

logger = get_logger(__name__)

# Explicit msgpack deserialization allowlist for every SentinelAI Pydantic model stored
# inside LangGraph InvestigationState. Prevents JsonPlusSerializer unregistered-type
# warnings and blocks arbitrary class instantiation from checkpoint blobs.
ALLOWED_CHECKPOINT_MODULES: tuple[tuple[str, str], ...] = (
    # domain.schemas.alert
    ("sentinel_ai.domain.schemas.alert", "AssetContext"),
    ("sentinel_ai.domain.schemas.alert", "CanonicalAlert"),
    ("sentinel_ai.domain.schemas.alert", "ExtractedIOC"),
    ("sentinel_ai.domain.schemas.alert", "HostEntity"),
    ("sentinel_ai.domain.schemas.alert", "NetworkEntity"),
    ("sentinel_ai.domain.schemas.alert", "ProcessEntity"),
    ("sentinel_ai.domain.schemas.alert", "RawAlertEnvelope"),
    ("sentinel_ai.domain.schemas.alert", "UserEntity"),
    # domain.schemas.approval
    ("sentinel_ai.domain.schemas.approval", "AnalystDecision"),
    ("sentinel_ai.domain.schemas.approval", "ApprovalRecord"),
    ("sentinel_ai.domain.schemas.approval", "InterruptPayload"),
    ("sentinel_ai.domain.schemas.approval", "RemediationDecision"),
    # domain.schemas.remediation
    ("sentinel_ai.domain.schemas.remediation", "ActionStep"),
    ("sentinel_ai.domain.schemas.remediation", "DetectionRuleDraft"),
    ("sentinel_ai.domain.schemas.remediation", "RemediationPlanOutput"),
    # domain.schemas.investigation
    ("sentinel_ai.domain.schemas.investigation", "AllowlistConflict"),
    ("sentinel_ai.domain.schemas.investigation", "BudgetUsage"),
    ("sentinel_ai.domain.schemas.investigation", "CVECorrelation"),
    ("sentinel_ai.domain.schemas.investigation", "EvidenceClaim"),
    ("sentinel_ai.domain.schemas.investigation", "EvidenceItem"),
    ("sentinel_ai.domain.schemas.investigation", "EvidenceProvenance"),
    ("sentinel_ai.domain.schemas.investigation", "FinalInvestigationReport"),
    ("sentinel_ai.domain.schemas.investigation", "InferredConclusion"),
    ("sentinel_ai.domain.schemas.investigation", "InvestigationPlan"),
    ("sentinel_ai.domain.schemas.investigation", "InvestigationRecord"),
    ("sentinel_ai.domain.schemas.investigation", "MitreMapping"),
    ("sentinel_ai.domain.schemas.investigation", "RetrievedChunk"),
    ("sentinel_ai.domain.schemas.investigation", "ThreatAnalysisOutput"),
    ("sentinel_ai.domain.schemas.investigation", "TimelineEvent"),
    ("sentinel_ai.domain.schemas.investigation", "TriageOutput"),
    ("sentinel_ai.domain.schemas.investigation", "VerificationDiff"),
    ("sentinel_ai.domain.schemas.investigation", "VerificationOutput"),
    # domain.schemas.mcp
    ("sentinel_ai.domain.schemas.mcp", "AllowlistMatch"),
    ("sentinel_ai.domain.schemas.mcp", "CVEEnrichmentResult"),
    ("sentinel_ai.domain.schemas.mcp", "IOCEnrichmentResult"),
    ("sentinel_ai.domain.schemas.mcp", "ProviderHit"),
    ("sentinel_ai.domain.schemas.mcp", "SocContextResult"),
    ("sentinel_ai.domain.schemas.mcp", "ToolProvenance"),
)


def normalize_checkpointer_path(checkpointer_url: str) -> str:
    """Normalize a checkpointer path or SQLite URL to a Windows-safe aiosqlite target."""
    raw = checkpointer_url.strip()
    if not raw or raw == ":memory:":
        return ":memory:"
    for prefix in ("sqlite+aiosqlite:///", "sqlite:///"):
        if raw.startswith(prefix):
            raw = raw[len(prefix) :]
            break
    if raw == ":memory:":
        return ":memory:"
    path = Path(raw).expanduser()
    path.parent.mkdir(parents=True, exist_ok=True)
    return str(path)


class CheckpointerManager:
    """Owns the isolated SQLite AsyncSqliteSaver connection and hardened serializer."""

    def __init__(self, checkpointer_url: str) -> None:
        self._checkpointer_url = checkpointer_url
        self._conn: aiosqlite.Connection | None = None
        self._saver: AsyncSqliteSaver | None = None
        self._serde = JsonPlusSerializer(allowed_msgpack_modules=ALLOWED_CHECKPOINT_MODULES)

    @property
    def saver(self) -> AsyncSqliteSaver:
        """Return the initialized AsyncSqliteSaver instance."""
        if self._saver is None:
            raise RuntimeError(
                "CheckpointerManager has not been initialized. Call await initialize() first."
            )
        return self._saver

    @property
    def is_initialized(self) -> bool:
        """Return True if the SQLite checkpointer connection is open and ready."""
        return self._saver is not None and self._conn is not None

    async def initialize(self) -> AsyncSqliteSaver:
        """Open isolated SQLite checkpointer DB (WAL mode) and initialize schema idempotently."""
        if self._saver is not None:
            return self._saver

        db_target = normalize_checkpointer_path(self._checkpointer_url)
        conn = await aiosqlite.connect(db_target, timeout=5.0)
        try:
            if db_target != ":memory:":
                await conn.execute("PRAGMA journal_mode=WAL")
            await conn.execute("PRAGMA synchronous=NORMAL")
            await conn.execute("PRAGMA busy_timeout=5000")
            await conn.commit()

            saver = AsyncSqliteSaver(conn, serde=self._serde)
            await saver.setup()
        except Exception:
            await conn.close()
            raise

        self._conn = conn
        self._saver = saver
        logger.info(
            "langgraph_checkpointer_initialized",
            checkpointer_path=db_target,
        )
        return saver

    async def check_health(self) -> bool:
        """Verify the checkpointer SQLite connection is reachable."""
        if self._conn is None:
            return False
        try:
            async with self._conn.execute("SELECT 1") as cursor:
                row: Any = await cursor.fetchone()
            return row is not None and row[0] == 1
        except Exception:
            return False

    async def close(self) -> None:
        """Close the underlying aiosqlite connection cleanly (releases Windows file handles)."""
        conn = self._conn
        self._conn = None
        self._saver = None
        if conn is not None:
            await conn.close()
            logger.info("langgraph_checkpointer_closed")


def create_checkpointer_manager(checkpointer_url: str) -> CheckpointerManager:
    """Factory creating a configured CheckpointerManager."""
    return CheckpointerManager(checkpointer_url=checkpointer_url)
