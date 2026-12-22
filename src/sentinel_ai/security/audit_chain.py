"""Tamper-evident SHA-256 hash-chained audit event generator and verifier."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sentinel_ai.domain.exceptions import AuditIntegrityError
from sentinel_ai.domain.schemas.audit import (
    AuditChainVerificationResult,
    AuditEventRecord,
    AuditEventType,
)

GENESIS_HASH = "GENESIS"


def compute_event_hash(
    *,
    prev_hash: str,
    investigation_id: UUID,
    seq_id: int,
    event_type: str,
    stage_name: str,
    actor_id: str,
    payload: dict[str, Any],
) -> str:
    """Compute deterministic SHA-256 hex digest linking an audit event to prev_hash."""
    canonical_payload = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    )
    material = (
        f"{prev_hash}|{investigation_id}|{seq_id}|{event_type}|"
        f"{stage_name}|{actor_id}|{canonical_payload}"
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_chained_event(
    *,
    investigation_id: UUID,
    seq_id: int,
    event_type: AuditEventType,
    stage_name: str,
    prev_hash: str = GENESIS_HASH,
    actor_id: str = "system",
    payload: dict[str, Any] | None = None,
    created_at: datetime | None = None,
) -> AuditEventRecord:
    """Create a newly hash-chained AuditEventRecord."""
    effective_payload = payload if payload is not None else {}
    digest = compute_event_hash(
        prev_hash=prev_hash,
        investigation_id=investigation_id,
        seq_id=seq_id,
        event_type=event_type,
        stage_name=stage_name,
        actor_id=actor_id,
        payload=effective_payload,
    )
    return AuditEventRecord(
        investigation_id=investigation_id,
        seq_id=seq_id,
        event_type=event_type,
        stage_name=stage_name,
        actor_id=actor_id,
        payload=effective_payload,
        prev_hash=prev_hash,
        event_hash=digest,
        created_at=created_at if created_at is not None else datetime.now(UTC),
    )


def verify_audit_chain(
    investigation_id: UUID,
    events: Sequence[AuditEventRecord],
) -> AuditChainVerificationResult:
    """Recompute SHA-256 hash links and verify monotonic sequencing for an investigation."""
    if not events:
        return AuditChainVerificationResult(
            investigation_id=investigation_id,
            valid=True,
            event_count=0,
            broken_at_seq=None,
            reason=None,
        )

    expected_prev_hash = GENESIS_HASH
    for idx, event in enumerate(events, start=1):
        if event.investigation_id != investigation_id:
            return AuditChainVerificationResult(
                investigation_id=investigation_id,
                valid=False,
                event_count=len(events),
                broken_at_seq=event.seq_id,
                reason=f"Event seq {event.seq_id} belongs to mismatched investigation_id",
            )

        if event.seq_id != idx:
            return AuditChainVerificationResult(
                investigation_id=investigation_id,
                valid=False,
                event_count=len(events),
                broken_at_seq=event.seq_id,
                reason=(
                    f"Non-monotonic sequence detected: expected seq_id={idx}, got {event.seq_id}"
                ),
            )

        if event.prev_hash != expected_prev_hash:
            return AuditChainVerificationResult(
                investigation_id=investigation_id,
                valid=False,
                event_count=len(events),
                broken_at_seq=event.seq_id,
                reason=f"Broken prev_hash link at seq_id={event.seq_id}",
            )

        expected_hash = compute_event_hash(
            prev_hash=event.prev_hash,
            investigation_id=event.investigation_id,
            seq_id=event.seq_id,
            event_type=event.event_type,
            stage_name=event.stage_name,
            actor_id=event.actor_id,
            payload=event.payload,
        )
        if event.event_hash != expected_hash:
            return AuditChainVerificationResult(
                investigation_id=investigation_id,
                valid=False,
                event_count=len(events),
                broken_at_seq=event.seq_id,
                reason=f"Hash mismatch (tampering detected) at seq_id={event.seq_id}",
            )

        expected_prev_hash = event.event_hash

    return AuditChainVerificationResult(
        investigation_id=investigation_id,
        valid=True,
        event_count=len(events),
        broken_at_seq=None,
        reason=None,
    )


def verify_audit_chain_or_raise(
    investigation_id: UUID,
    events: Sequence[AuditEventRecord],
) -> AuditChainVerificationResult:
    """Verify an audit chain and raise AuditIntegrityError if tampering is detected."""
    result = verify_audit_chain(investigation_id, events)
    if not result.valid:
        raise AuditIntegrityError(
            result.reason or "Audit chain integrity verification failed",
            details={
                "investigation_id": str(investigation_id),
                "broken_at_seq": result.broken_at_seq,
            },
        )
    return result
