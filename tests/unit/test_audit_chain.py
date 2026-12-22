"""Positive and negative integrity tests for SHA-256 hash-chained audit logs."""

from __future__ import annotations

from uuid import uuid4

import pytest

from sentinel_ai.domain.exceptions import AuditIntegrityError
from sentinel_ai.security.audit_chain import (
    GENESIS_HASH,
    build_chained_event,
    verify_audit_chain,
    verify_audit_chain_or_raise,
)


def _make_valid_chain(count: int = 3):
    inv_id = uuid4()
    events = []
    prev = GENESIS_HASH
    for seq in range(1, count + 1):
        ev = build_chained_event(
            investigation_id=inv_id,
            seq_id=seq,
            event_type="stage_started" if seq == 1 else "stage_completed",
            stage_name=f"stage_{seq}",
            prev_hash=prev,
            actor_id="system",
            payload={"step": seq, "ok": True},
        )
        events.append(ev)
        prev = ev.event_hash
    return inv_id, events


@pytest.mark.security
def test_audit_chain_verifies_empty_and_valid_sequences() -> None:
    inv_id = uuid4()
    empty_res = verify_audit_chain(inv_id, [])
    assert empty_res.valid is True
    assert empty_res.event_count == 0

    inv_id, events = _make_valid_chain(4)
    res = verify_audit_chain_or_raise(inv_id, events)
    assert res.valid is True
    assert res.event_count == 4
    assert res.broken_at_seq is None


@pytest.mark.security
def test_audit_chain_detects_payload_tampering() -> None:
    inv_id, events = _make_valid_chain(3)
    # Tamper with middle event payload without recomputing chain
    tampered = list(events)
    tampered[1] = tampered[1].model_copy(update={"payload": {"step": 2, "ok": False}})

    res = verify_audit_chain(inv_id, tampered)
    assert res.valid is False
    assert res.broken_at_seq == 2
    with pytest.raises(AuditIntegrityError):
        verify_audit_chain_or_raise(inv_id, tampered)


@pytest.mark.security
def test_audit_chain_detects_deleted_reordered_and_cross_investigation_events() -> None:
    inv_id, events = _make_valid_chain(3)

    # Deleted middle event (seq gap 1 -> 3)
    gap_res = verify_audit_chain(inv_id, [events[0], events[2]])
    assert gap_res.valid is False
    assert gap_res.broken_at_seq == 3

    # Reordered events
    reordered_res = verify_audit_chain(inv_id, [events[1], events[0], events[2]])
    assert reordered_res.valid is False

    # Wrong genesis hash
    bad_genesis = [events[0].model_copy(update={"prev_hash": "0" * 64})]
    assert verify_audit_chain(inv_id, bad_genesis).valid is False

    # Cross-investigation event injection
    wrong_inv_res = verify_audit_chain(uuid4(), events)
    assert wrong_inv_res.valid is False
    assert wrong_inv_res.broken_at_seq == 1
