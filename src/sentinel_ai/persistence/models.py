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
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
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


class ApprovalORM(Base):
    """Persisted HITL approval gate record (pending -> resolving -> resolved/cancelled)."""

    __tablename__ = "analyst_approvals"
    __table_args__ = (
        UniqueConstraint(
            "checkpoint_interrupt_id",
            name="uq_approvals_checkpoint_interrupt_id",
        ),
        Index("ix_approvals_status_created_at", "status", "created_at"),
        Index("ix_approvals_investigation_created", "investigation_id", "created_at"),
        Index(
            "uq_approvals_one_active_per_investigation",
            "investigation_id",
            unique=True,
            sqlite_where=text("status IN ('pending', 'resolving')"),
            postgresql_where=text("status IN ('pending', 'resolving')"),
        ),
    )

    approval_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigations.investigation_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    gate_type: Mapped[str] = mapped_column(String(32), nullable=False)
    checkpoint_interrupt_id: Mapped[str] = mapped_column(String(128), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="pending")
    idempotency_key: Mapped[str | None] = mapped_column(
        String(128),
        unique=True,
        nullable=True,
    )
    request_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    proposed_payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    previous_state_json: Mapped[dict[str, Any]] = mapped_column(
        JSON,
        nullable=False,
        default=dict,
    )
    updated_state_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    decision: Mapped[str | None] = mapped_column(String(32), nullable=True)
    analyst_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    analyst_role: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_verdict: Mapped[str | None] = mapped_column(String(64), nullable=True)
    override_verdict: Mapped[str | None] = mapped_column(String(64), nullable=True)
    previous_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    override_severity: Mapped[str | None] = mapped_column(String(32), nullable=True)
    edited_remediation_json: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analyst_notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
        onupdate=_utc_now,
    )


class AuditEventORM(Base):
    """Append-only SHA-256 hash-chained audit event per investigation."""

    __tablename__ = "audit_events"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "seq_id",
            name="uq_audit_events_inv_seq",
        ),
        Index("ix_audit_events_inv_seq", "investigation_id", "seq_id"),
    )

    event_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    investigation_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("investigations.investigation_id", ondelete="CASCADE"),
        nullable=False,
    )
    seq_id: Mapped[int] = mapped_column(Integer, nullable=False)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    stage_name: Mapped[str] = mapped_column(String(64), nullable=False)
    actor_id: Mapped[str] = mapped_column(String(128), nullable=False, default="system")
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    prev_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utc_now,
    )
