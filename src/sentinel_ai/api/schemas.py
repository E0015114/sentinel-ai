"""HTTP response DTOs for SentinelAI /api/v1 endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.schemas.alert import CanonicalAlert, SeverityLevel, SourceSystem
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus

Phase1InvestigationStatus = Literal[
    "queued",
    "running",
    "awaiting_approval",
    "completed",
    "failed",
]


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
