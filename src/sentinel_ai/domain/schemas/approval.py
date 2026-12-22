"""Human-in-the-Loop (HITL) two-gate interrupt, decision, and approval schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_ai.domain.schemas.remediation import RemediationPlanOutput

ApprovalGateType = Literal["verdict", "remediation"]
ApprovalStatus = Literal["pending", "resolving", "resolved", "cancelled"]
ApprovalDecisionType = Literal["approve", "override_verdict", "reject_as_fp"]
RemediationDecisionType = Literal["approve", "reject", "edit"]
AnyApprovalDecisionType = Literal["approve", "override_verdict", "reject_as_fp", "reject", "edit"]
RemediationApprovalStatus = Literal[
    "not_required",
    "pending",
    "approved_draft",
    "edited_draft",
    "rejected",
]
OverrideVerdictType = Literal[
    "true_positive",
    "benign_positive",
    "false_positive",
    "suspicious_needs_escalation",
]
OverrideSeverityType = Literal["low", "medium", "high", "critical"]


class InterruptPayload(BaseModel):
    """Structured review payload surfaced when LangGraph pauses at a HITL gate."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    gate_type: ApprovalGateType = "verdict"
    approval_id: UUID | None = None
    proposed_verdict: OverrideVerdictType
    proposed_severity: OverrideSeverityType
    confidence: float = Field(ge=0.0, le=1.0)
    mitre_ids: list[str] = Field(default_factory=list)
    key_evidence_summary: str = Field(min_length=1, max_length=2000)
    supporting_evidence: list[dict[str, Any]] = Field(default_factory=list)
    proposed_remediation: RemediationPlanOutput | None = None
    proposed_remediation_digest: str | None = Field(default=None, max_length=64)
    verification_status: Literal["verified", "degraded"] | None = None
    warnings: list[str] = Field(default_factory=list)
    reason_for_pause: str = Field(min_length=1, max_length=500)


class AnalystDecision(BaseModel):
    """Server-constructed Gate 1 verdict decision used to resume a paused investigation."""

    model_config = ConfigDict(extra="forbid")

    decision: ApprovalDecisionType
    analyst_id: str = Field(min_length=1, max_length=128)
    analyst_role: str | None = Field(default=None, min_length=1, max_length=64)
    override_verdict: OverrideVerdictType | None = None
    override_severity: OverrideSeverityType | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _validate_verdict_decision(self) -> AnalystDecision:
        notes = (self.analyst_notes or "").strip()
        if self.decision == "approve":
            if self.override_verdict is not None or self.override_severity is not None:
                raise ValueError(
                    "override_verdict and override_severity must be null when decision is 'approve'"
                )
        elif self.decision == "override_verdict":
            if self.override_verdict is None and self.override_severity is None:
                raise ValueError(
                    "At least one of override_verdict or override_severity is required "
                    "for 'override_verdict'"
                )
            if not notes:
                raise ValueError("analyst_notes is required when overriding a verdict")
        elif self.decision == "reject_as_fp":
            if not notes:
                raise ValueError("analyst_notes is required when rejecting as false positive")
            if self.override_verdict is None:
                self.override_verdict = "false_positive"
            elif self.override_verdict != "false_positive":
                raise ValueError(
                    "override_verdict must be 'false_positive' or null for 'reject_as_fp'"
                )
        return self


class RemediationDecision(BaseModel):
    """Server-constructed Gate 2 draft remediation decision (never auto-executed)."""

    model_config = ConfigDict(extra="forbid")

    decision: RemediationDecisionType
    analyst_id: str = Field(min_length=1, max_length=128)
    analyst_role: str | None = Field(default=None, min_length=1, max_length=64)
    edited_remediation: RemediationPlanOutput | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    decided_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    @model_validator(mode="after")
    def _validate_remediation_decision(self) -> RemediationDecision:
        notes = (self.analyst_notes or "").strip()
        if self.decision == "edit":
            if self.edited_remediation is None:
                raise ValueError("edited_remediation is required when decision is 'edit'")
            if not notes:
                raise ValueError("analyst_notes is required when editing remediation steps")
        else:
            if self.edited_remediation is not None:
                raise ValueError(
                    "edited_remediation must be null unless decision is 'edit'"
                )
            if self.decision == "reject" and not notes:
                raise ValueError("analyst_notes (rejection rationale) is required for 'reject'")
        return self


class ApprovalRecord(BaseModel):
    """Persisted record of a HITL approval gate (pending, resolving, resolved, or cancelled)."""

    model_config = ConfigDict(extra="forbid")

    approval_id: UUID = Field(default_factory=uuid4)
    investigation_id: UUID
    gate_type: ApprovalGateType = "verdict"
    checkpoint_interrupt_id: str = Field(min_length=1, max_length=128)
    status: ApprovalStatus = "pending"
    idempotency_key: str | None = Field(default=None, max_length=128)
    proposed_payload: InterruptPayload
    previous_state: dict[str, Any] = Field(default_factory=dict)
    updated_state: dict[str, Any] | None = None
    decision: AnyApprovalDecisionType | None = None
    analyst_id: str | None = Field(default=None, max_length=128)
    analyst_role: str | None = Field(default=None, max_length=64)
    previous_verdict: OverrideVerdictType | None = None
    override_verdict: OverrideVerdictType | None = None
    previous_severity: OverrideSeverityType | None = None
    override_severity: OverrideSeverityType | None = None
    edited_remediation: RemediationPlanOutput | None = None
    analyst_notes: str | None = Field(default=None, max_length=2000)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    decided_at: datetime | None = None
    resolved_at: datetime | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
