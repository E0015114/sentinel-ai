"""Tamper-evident hash-chained audit event schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

AuditEventType = Literal[
    "investigation_queued",
    "stage_started",
    "stage_completed",
    "mcp_tool_called",
    "rag_queried",
    "llm_invoked",
    "llm_fallback_used",
    "injection_attempt_detected",
    "private_ioc_blocked",
    "approval_required",
    "analyst_decision_recorded",
    "verification_failed",
    "verification_passed",
    "degradation_warning",
    "investigation_completed",
    "investigation_failed",
    "investigation_cancelled",
]


class AuditEventRecord(BaseModel):
    """Append-only hash-chained audit event persisted per investigation."""

    model_config = ConfigDict(extra="forbid")

    event_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    seq_id: int = Field(ge=1)
    event_type: AuditEventType
    stage_name: str = Field(min_length=1, max_length=64)
    actor_id: str = Field(default="system", min_length=1, max_length=128)
    payload: dict[str, Any] = Field(default_factory=dict)
    prev_hash: str = Field(min_length=7, max_length=64)
    event_hash: str = Field(min_length=64, max_length=64)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AuditChainVerificationResult(BaseModel):
    """Result of recomputing SHA-256 hash links across an investigation's audit log."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    valid: bool
    event_count: int = Field(ge=0)
    broken_at_seq: int | None = None
    reason: str | None = None
