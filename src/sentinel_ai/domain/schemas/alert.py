"""Canonical alert, entity, IOC, and asset schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

SourceSystem = Literal["canonical", "elastic_ecs", "ms_sentinel"]
SeverityLevel = Literal["informational", "low", "medium", "high", "critical", "unknown"]
IOCType = Literal["ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
IOCScope = Literal["public", "internal", "invalid"]
AssetCriticality = Literal["low", "medium", "high", "crown_jewel"]


class HostEntity(BaseModel):
    """Normalized host/endpoint attributes extracted from an alert."""

    model_config = ConfigDict(extra="forbid")

    hostname: str | None = Field(default=None, max_length=255)
    internal_ips: list[str] = Field(default_factory=list)
    os_family: str | None = Field(default=None, max_length=64)
    asset_id: str | None = Field(default=None, max_length=128)


class UserEntity(BaseModel):
    """Normalized user/account attributes extracted from an alert."""

    model_config = ConfigDict(extra="forbid")

    username: str | None = Field(default=None, max_length=128)
    email: str | None = Field(default=None, max_length=255)
    domain: str | None = Field(default=None, max_length=128)
    is_privileged: bool | None = None


class ProcessEntity(BaseModel):
    """Normalized process execution telemetry extracted from an alert."""

    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, max_length=255)
    command_line: str | None = Field(default=None, max_length=4000)
    parent_name: str | None = Field(default=None, max_length=255)
    pid: int | None = Field(default=None, ge=0)
    sha256: str | None = Field(default=None, max_length=64)


class NetworkEntity(BaseModel):
    """Normalized network communication fields extracted from an alert."""

    model_config = ConfigDict(extra="forbid")

    src_ip: str | None = Field(default=None, max_length=64)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    protocol: str | None = Field(default=None, max_length=32)
    url: str | None = Field(default=None, max_length=2048)
    domain: str | None = Field(default=None, max_length=255)
    user_agent: str | None = Field(default=None, max_length=1024)


class ExtractedIOC(BaseModel):
    """Deterministically extracted, classified, and defanged indicator."""

    model_config = ConfigDict(extra="forbid")

    ioc_id: str = Field(min_length=4, max_length=64)
    ioc_type: IOCType
    value: str = Field(min_length=1, max_length=2048)
    defanged_value: str = Field(min_length=1, max_length=2048)
    scope: IOCScope
    field_source: str = Field(min_length=1, max_length=255)


class RawAlertEnvelope(BaseModel):
    """Inbound SIEM/analyst alert submission envelope."""

    model_config = ConfigDict(extra="forbid")

    source_system: SourceSystem
    external_alert_id: str = Field(min_length=1, max_length=128)
    payload: dict[str, Any]
    received_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class CanonicalAlert(BaseModel):
    """Uniform normalized alert contract produced by all v1 SIEM adapters."""

    model_config = ConfigDict(extra="forbid")

    alert_id: UUID = Field(default_factory=uuid4)
    source_system: SourceSystem
    external_alert_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    description: str = Field(default="", max_length=8000)
    description_truncated: bool = False
    source_severity: SeverityLevel = "unknown"
    alert_timestamp: datetime
    host: HostEntity | None = None
    user: UserEntity | None = None
    process: ProcessEntity | None = None
    network: NetworkEntity | None = None
    extracted_iocs: list[ExtractedIOC] = Field(default_factory=list)
    extracted_cves: list[str] = Field(default_factory=list)
    ioc_overflow_count: int = Field(default=0, ge=0)
    raw_payload_hash: str = Field(min_length=64, max_length=64)


class AssetContext(BaseModel):
    """Internal asset criticality record seeded from knowledge/assets_seed.yml."""

    model_config = ConfigDict(extra="forbid")

    asset_id: str = Field(min_length=1, max_length=128)
    hostname: str = Field(min_length=1, max_length=255)
    internal_ip: str | None = Field(default=None, max_length=64)
    criticality: AssetCriticality = "medium"
    owner_team: str = Field(min_length=1, max_length=128)
    tags: list[str] = Field(default_factory=list)
