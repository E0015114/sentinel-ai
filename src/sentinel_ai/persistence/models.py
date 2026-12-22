"""SQLAlchemy 2.0 ORM models for Phase 1 alert and investigation persistence."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


def _utc_now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    """Declarative base for SentinelAI Domain DB ORM models."""


class AlertORM(Base):
    """Persisted raw and normalized canonical alert record."""

    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "source_system",
            "external_alert_id",
            name="uq_alerts_source_external_id",
        ),
        Index("ix_alerts_created_at", "created_at"),
    )

    alert_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    source_system: Mapped[str] = mapped_column(String(32), nullable=False)
    external_alert_id: Mapped[str] = mapped_column(String(128), nullable=False)
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128),
        unique=True,
        nullable=True,
    )
    raw_payload_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    raw_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    canonical_alert_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    source_severity: Mapped[str] = mapped_column(String(32), nullable=False, default="unknown")
    alert_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )


class InvestigationORM(Base):
    """Persisted investigation record ready for upcoming LangGraph orchestration."""

    __tablename__ = "investigations"
    __table_args__ = (Index("ix_investigations_status_updated_at", "status", "updated_at"),)

    investigation_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    alert_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("alerts.alert_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="queued")
    verdict: Mapped[str | None] = mapped_column(String(64), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    hitl_required: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    state_snapshot_json: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    error_code: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class AssetORM(Base):
    """Persisted internal SOC asset inventory seeded from knowledge/assets_seed.yml."""

    __tablename__ = "assets"
    __table_args__ = (
        Index("ix_assets_hostname", "hostname"),
        Index("ix_assets_internal_ip", "internal_ip"),
    )

    asset_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    internal_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    criticality: Mapped[str] = mapped_column(String(32), nullable=False, default="medium")
    owner_team: Mapped[str] = mapped_column(String(128), nullable=False)
    tags_json: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )
