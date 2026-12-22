"""MCP tool response contracts and threat-intelligence enrichment schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.schemas.alert import AssetCriticality, IOCType

IOCVerdict = Literal["malicious", "suspicious", "benign", "unknown"]


class ProviderHit(BaseModel):
    """Single upstream threat-intelligence vendor finding."""

    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, max_length=64)
    verdict: IOCVerdict = "unknown"
    confidence: float = Field(default=0.0, ge=0.0, le=1.0)
    summary: str = Field(default="", max_length=1000)
    tags: list[str] = Field(default_factory=list)
    is_mock: bool = False


class IOCEnrichmentResult(BaseModel):
    """Composite enrichment output for a single public IOC."""

    model_config = ConfigDict(extra="forbid")

    ioc_id: str = Field(min_length=4, max_length=64)
    ioc_type: IOCType
    defanged_value: str = Field(min_length=1, max_length=2048)
    verdict: IOCVerdict = "unknown"
    risk_score: int = Field(default=0, ge=0, le=100)
    provider_hits: list[ProviderHit] = Field(default_factory=list)
    is_mock: bool = False
    cached: bool = False
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CVEEnrichmentResult(BaseModel):
    """Exact-match vulnerability intelligence record from CISA KEV / NVD / fixtures."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,7}$")
    is_kev: bool = False
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = Field(default=None, max_length=32)
    description: str = Field(default="", max_length=4000)
    source: str = Field(default="fixture", max_length=64)
    is_mock: bool = False
    cached: bool = False
    fetched_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class AllowlistMatch(BaseModel):
    """Result of deterministic allowlist/suppression rule evaluation."""

    model_config = ConfigDict(extra="forbid")

    matched: bool = False
    rule_name: str | None = None
    reason: str | None = None


class SocContextResult(BaseModel):
    """Internal SOC asset and historical alert context from soc-context-mcp."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str | None = None
    hostname: str | None = None
    asset_criticality: AssetCriticality = "medium"
    owner_team: str | None = None
    recent_alert_count_24h: int = Field(default=0, ge=0)
    related_alert_ids: list[str] = Field(default_factory=list)
    allowlist_hits: list[str] = Field(default_factory=list)


class MCPToolEnvelope(BaseModel):
    """Standard response envelope returned by all SentinelAI FastMCP tools."""

    model_config = ConfigDict(extra="forbid")

    ok: bool
    data: dict[str, Any] | None = None
    error_code: str | None = None
    error_message: str | None = None
    is_mock: bool = False
    cached: bool = False
    latency_ms: int = Field(default=0, ge=0)
