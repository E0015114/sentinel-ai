"""Human-in-the-Loop (HITL) interrupt, decision, and approval schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

ApprovalDecisionType = Literal["approve", "override_verdict", "reject_as_fp"]
OverrideVerdictType = Literal[
    "true_positive",
    "benign_positive",
    "false_positive",
    "suspicious_needs_escalation",
]
OverrideSeverityType = Literal["low", "medium", "high", "critical"]


class InterruptPayload(BaseModel):
    """Structured review payload surfaced when LangGraph pauses at the HITL gate."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    proposed_verdict: OverrideVerdictType
    proposed_severity: OverrideSeverityType
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_ids: list[str] = Field(default_factory=list)
    key_evidence_summary: str = Field(min_length=1, max_length=2000)
    reason_for_pause: str = Field(min_length=1, max_length=500)


class AnalystDecision(BaseModel):
    """Analyst decision submitted to resume a paused investigation."""

    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecisionType
    analyst_id: str = Field(min_length=1, max_length=128)
    override_verdict: OverrideVerdictType | None = None
    override_severity: OverrideSeverityType | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ApprovalRecord(BaseModel):
    """Immutable persisted record of an analyst HITL approval or override."""

    model_config = ConfigDict(extra="forbid")

    approval_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    analyst_id: str = Field(min_length=1, max_length=128)
    analyst_role: str = Field(min_length=1, max_length=64)
    decision: ApprovalDecisionType
    previous_verdict: OverrideVerdictType
    override_verdict: OverrideVerdictType | None = None
    previous_severity: OverrideSeverityType
    override_severity: OverrideSeverityType | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
