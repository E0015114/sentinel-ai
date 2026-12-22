"""HTTP response DTOs for SentinelAI /api/v1 endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from sentinel_ai.domain.schemas.alert import (
    CanonicalAlert,
    RawAlertEnvelope,
    SeverityLevel,
    SourceSystem,
)
from sentinel_ai.domain.schemas.approval import (
    ApprovalDecisionType,
    ApprovalRecord,
    OverrideSeverityType,
    OverrideVerdictType,
    RemediationDecisionType,
)
from sentinel_ai.domain.schemas.audit import AuditEventRecord, AuditEventType
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus
from sentinel_ai.domain.schemas.remediation import RemediationPlanOutput


class HealthStatusResponse(BaseModel):
    """Liveness probe response."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"


class ReadinessResponse(BaseModel):
    """Readiness probe response verifying local persistence connectivity."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ready", "degraded"]
    database: Literal["ok", "error"]


class VersionResponse(BaseModel):
    """Service and API version metadata."""

    model_config = ConfigDict(extra="forbid")

    service: str = "sentinel-ai"
    app_version: str
    api_version: str = "v1"
    environment: str
    deployment_mode: str


class AlertSubmissionResponse(BaseModel):
    """Response returned when an alert is ingested and queued for investigation."""

    model_config = ConfigDict(extra="forbid")

    alert_id: UUID
    investigation_id: UUID
    status: InvestigationStatus
    source_system: SourceSystem
    external_alert_id: str
    title: str
    source_severity: SeverityLevel
    extracted_ioc_count: int = Field(ge=0)
    updated_at: datetime
    replayed: bool = False


class AlertListResponse(BaseModel):
    """List response for persisted canonical alerts."""

    model_config = ConfigDict(extra="forbid")

    items: list[CanonicalAlert]
    count: int = Field(ge=0)


class InvestigationListResponse(BaseModel):
    """List response for persisted investigations."""

    model_config = ConfigDict(extra="forbid")

    items: list[InvestigationRecord]
    count: int = Field(ge=0)


class AdminStatusResponse(BaseModel):
    """Admin-only operational summary for verifying RBAC and persistence state."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["ok", "degraded"]
    database_ready: bool
    app_version: str
    deployment_mode: str
    total_alerts: int = Field(ge=0)
    investigations_by_status: dict[str, int]
    principal_id: str
    role: str


class ProblemDetails(BaseModel):
    """Lightweight RFC 7807 Problem Details error payload."""

    model_config = ConfigDict(extra="forbid")

    type: str = "about:blank"
    title: str
    status: int
    detail: str
    error_code: str
    request_id: str | None = None
    errors: list[dict[str, Any]] | None = None


class VerdictApprovalRequest(BaseModel):
    """HTTP request body for Gate 1 verdict approval (identity comes strictly from AuthContext)."""

    model_config = ConfigDict(extra="forbid")

    approval_id: UUID | None = None
    decision: ApprovalDecisionType
    override_verdict: OverrideVerdictType | None = None
    override_severity: OverrideSeverityType | None = None
    comments: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _validate_request(self) -> VerdictApprovalRequest:
        notes = (self.comments or "").strip()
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
                raise ValueError("comments are required when overriding a verdict")
        elif self.decision == "reject_as_fp":
            if not notes:
                raise ValueError("comments are required when rejecting as false positive")
            if self.override_verdict is not None and self.override_verdict != "false_positive":
                raise ValueError(
                    "override_verdict must be 'false_positive' or null for 'reject_as_fp'"
                )
        return self


class RemediationApprovalRequest(BaseModel):
    """HTTP request body for Gate 2 draft remediation approval (never auto-executed)."""

    model_config = ConfigDict(extra="forbid")

    approval_id: UUID | None = None
    decision: RemediationDecisionType
    edited_remediation: RemediationPlanOutput | None = None
    comments: str | None = Field(default=None, max_length=2000)

    @model_validator(mode="after")
    def _validate_request(self) -> RemediationApprovalRequest:
        notes = (self.comments or "").strip()
        if self.decision == "edit":
            if self.edited_remediation is None:
                raise ValueError("edited_remediation is required when decision is 'edit'")
            if not notes:
                raise ValueError("comments are required when editing remediation steps")
        else:
            if self.edited_remediation is not None:
                raise ValueError("edited_remediation must be null unless decision is 'edit'")
            if self.decision == "reject" and not notes:
                raise ValueError("comments (rejection rationale) are required for 'reject'")
        return self


class ApprovalListResponse(BaseModel):
    """List response for pending or historical HITL approval records."""

    model_config = ConfigDict(extra="forbid")

    items: list[ApprovalRecord]
    count: int = Field(ge=0)


class ApprovalDecisionResponse(BaseModel):
    """Response returned after submitting a Gate 1 or Gate 2 approval decision."""

    model_config = ConfigDict(extra="forbid")

    approval: ApprovalRecord
    investigation_id: UUID
    investigation_status: InvestigationStatus
    next_pending_approval: ApprovalRecord | None = None
    replayed: bool = False


class InvestigationRunResponse(BaseModel):
    """Response returned when running a queued investigation via /api/v1/investigations/{id}/run."""

    model_config = ConfigDict(extra="forbid")

    investigation: InvestigationRecord
    pending_approval: ApprovalRecord | None = None
    correlation_id: str


class AuditEventListResponse(BaseModel):
    """List response for ordered hash-chained investigation audit events."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    items: list[AuditEventRecord]
    count: int = Field(ge=0)


class AuthCapabilities(BaseModel):
    """Server-derived UI capability flags for the authenticated principal role."""

    model_config = ConfigDict(extra="forbid")

    can_submit_alerts: bool
    can_view_investigations: bool
    can_approve_standard: bool
    can_approve_critical: bool
    can_verify_audit: bool
    can_view_admin_status: bool


class AuthMeResponse(BaseModel):
    """Authenticated principal identity and effective RBAC capabilities."""

    model_config = ConfigDict(extra="forbid")

    principal_id: str
    role: str
    capabilities: AuthCapabilities


class InvestigationStartResponse(BaseModel):
    """Response returned when an investigation is asynchronously started (202 Accepted)."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    status: InvestigationStatus
    correlation_id: str
    retry_mode: Literal["initial", "fresh_reset", "checkpoint_resume"] = "initial"
    stream_url: str


class SampleAlertItem(BaseModel):
    """Bundled sample alert catalog entry ready for submission."""

    model_config = ConfigDict(extra="forbid")

    sample_id: str
    filename: str
    title: str
    source_system: SourceSystem
    external_alert_id: str
    source_severity: SeverityLevel
    envelope: RawAlertEnvelope


class SampleAlertListResponse(BaseModel):
    """List response for bundled sample alerts."""

    model_config = ConfigDict(extra="forbid")

    items: list[SampleAlertItem]
    count: int = Field(ge=0)


ProgressSummaryValue = str | int | float | bool


class InvestigationProgressEvent(BaseModel):
    """Allowlisted, secret-scrubbed progress event emitted over SSE and /events JSON fallback.

    Excludes analyst comments, full previous/updated state, approval identifiers/metadata,
    and hash-chain fields (which remain exclusively on the authenticated /audit endpoint).
    """

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    seq_id: int = Field(ge=1)
    event_type: AuditEventType
    stage_name: str = Field(min_length=1, max_length=64)
    created_at: datetime
    summary: dict[str, ProgressSummaryValue] = Field(default_factory=dict)


class InvestigationEventsBatchResponse(BaseModel):
    """JSON fallback response for GET /api/v1/investigations/{id}/events."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    status: InvestigationStatus
    last_seq: int = Field(ge=0)
    items: list[InvestigationProgressEvent]
    count: int = Field(ge=0)
