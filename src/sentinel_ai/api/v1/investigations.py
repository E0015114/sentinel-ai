"""Investigation read, execution, SSE streaming, HITL approval, and audit endpoints."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse

from sentinel_ai.api.dependencies import (
    get_approval_service,
    get_db_manager,
    get_event_bus,
    get_investigation_repository,
    get_investigation_runner,
    require_roles,
)
from sentinel_ai.api.schemas import (
    ApprovalDecisionResponse,
    ApprovalListResponse,
    AuditEventListResponse,
    InvestigationEventsBatchResponse,
    InvestigationListResponse,
    InvestigationProgressEvent,
    InvestigationRunResponse,
    InvestigationStartResponse,
    ProgressSummaryValue,
    RemediationApprovalRequest,
    VerdictApprovalRequest,
)
from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.alert import SeverityLevel
from sentinel_ai.domain.schemas.audit import AuditEventRecord
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.persistence.repositories import (
    SQLAuditRepository,
    SQLInvestigationRepository,
)
from sentinel_ai.security.redactor import Redactor
from sentinel_ai.services.approval_service import ApprovalService
from sentinel_ai.services.event_bus import InvestigationEventBus
from sentinel_ai.services.investigation_runner import InvestigationRunnerService

router = APIRouter(prefix="/investigations", tags=["investigations"])

DEFAULT_SSE_HEARTBEAT_SEC = 15.0
_ACTIVE_STATUSES: frozenset[str] = frozenset({"queued", "running"})
_STREAM_STOP_EVENTS: frozenset[str] = frozenset(
    {
        "approval_required",
        "investigation_completed",
        "investigation_failed",
        "investigation_cancelled",
    }
)

_ANALYST_ROLES = require_roles(
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)


_MAX_SSE_SUMMARY_STR_LEN = 300

# Strict per-event-type scalar allowlist for SSE and /events JSON fallback.
# Explicitly excludes analyst comments, previous_state, updated_state, edited_remediation,
# checkpoint_interrupt_id, idempotency_key, approval_id, actor_role, and hash links.
_SSE_SUMMARY_ALLOWLIST: dict[str, frozenset[str]] = {
    "investigation_queued": frozenset(
        {"source_system", "external_alert_id", "source_severity", "status"}
    ),
    "stage_started": frozenset({"retry_mode", "hitl_enabled"}),
    "stage_completed": frozenset(
        {
            "stage",
            "alert_category",
            "initial_severity",
            "investigation_scope",
            "fast_path_close",
            "allowlist_matched",
            "prompt_injection_detected",
            "ioc_enriched_count",
            "ti_degraded",
            "warning_count",
            "asset_criticality",
            "recent_alert_count_24h",
            "soc_degraded",
            "verdict",
            "severity",
            "confidence",
            "mitre_count",
            "cve_count",
            "rag_chunk_count",
            "rag_degraded",
            "effective_verdict",
            "effective_severity",
            "hitl_required",
            "decision",
            "containment_count",
            "eradication_count",
            "sigma_count",
            "verification_status",
            "verification_passed",
            "stripped_count",
            "has_final_report",
            "remediation_approval_status",
        }
    ),
    "approval_required": frozenset({"gate_type", "reason_for_pause"}),
    "analyst_decision_recorded": frozenset({"gate_type", "decision"}),
    "investigation_completed": frozenset(
        {
            "verdict",
            "severity",
            "confidence",
            "verification_status",
            "remediation_approval_status",
            "verdict_overridden_by_analyst",
            "llm_calls",
            "total_tokens",
        }
    ),
    "investigation_failed": frozenset({"status", "error_code", "error_type"}),
    "investigation_cancelled": frozenset({"status"}),
}


def _parse_last_event_id(raw: str | None) -> int:
    if not raw:
        return 0
    cleaned = raw.strip()
    if cleaned.isdigit():
        return int(cleaned)
    return 0


def build_progress_event(event: AuditEventRecord) -> InvestigationProgressEvent:
    """Project an AuditEventRecord onto the strict allowlisted SSE progress schema."""
    allowed_keys = _SSE_SUMMARY_ALLOWLIST.get(event.event_type, frozenset())
    sanitized_summary: dict[str, ProgressSummaryValue] = {}
    for key in sorted(allowed_keys):
        if key not in event.payload:
            continue
        raw_val = event.payload[key]
        if isinstance(raw_val, (bool, int, float)):
            sanitized_summary[key] = raw_val
        elif isinstance(raw_val, str):
            scrubbed, _ = Redactor.scrub_secrets_only(raw_val)
            sanitized_summary[key] = scrubbed[:_MAX_SSE_SUMMARY_STR_LEN]

    return InvestigationProgressEvent(
        investigation_id=event.investigation_id,
        seq_id=event.seq_id,
        event_type=event.event_type,
        stage_name=event.stage_name,
        created_at=event.created_at,
        summary=sanitized_summary,
    )


def _format_sse_event(event: AuditEventRecord) -> str:
    progress_event = build_progress_event(event)
    payload_json = progress_event.model_dump_json()
    return (
        f"id: {progress_event.seq_id}\n"
        f"event: {progress_event.event_type}\n"
        f"data: {payload_json}\n\n"
    )


def _wants_json_events(request: Request, explicit_format: Literal["sse", "json"] | None) -> bool:
    if explicit_format == "json":
        return True
    if explicit_format == "sse":
        return False
    accept = request.headers.get("accept", "").lower()
    return "application/json" in accept and "text/event-stream" not in accept


@router.get("", response_model=InvestigationListResponse)
async def list_investigations(
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
    status: Annotated[InvestigationStatus | None, Query()] = None,
    severity: Annotated[SeverityLevel | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> InvestigationListResponse:
    """List persisted investigations, optionally filtered by status and severity."""
    items = await investigation_repo.list_recent(
        status=status,
        severity=severity,
        limit=limit,
    )
    return InvestigationListResponse(items=items, count=len(items))


@router.get("/{investigation_id}", response_model=InvestigationRecord)
async def get_investigation(
    investigation_id: UUID,
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
) -> InvestigationRecord:
    """Fetch a persisted investigation record by UUID."""
    record = await investigation_repo.get_by_id(investigation_id)
    if record is None:
        raise ResourceNotFoundError(
            f"Investigation '{investigation_id}' not found",
            details={"investigation_id": str(investigation_id)},
        )
    return record


@router.post(
    "/{investigation_id}/start",
    response_model=InvestigationStartResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
async def start_investigation(
    investigation_id: UUID,
    auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    runner: Annotated[InvestigationRunnerService, Depends(get_investigation_runner)],
) -> InvestigationStartResponse:
    """Start or retry a queued/failed_retryable investigation asynchronously (202 Accepted)."""
    outcome = await runner.start_for_investigation_id(
        investigation_id,
        actor_id=auth.principal_id,
    )
    return InvestigationStartResponse(
        investigation_id=outcome.record.investigation_id,
        status=outcome.record.status,
        correlation_id=outcome.correlation_id,
        retry_mode=outcome.retry_mode,
        stream_url=f"/api/v1/investigations/{outcome.record.investigation_id}/events",
    )


@router.post("/{investigation_id}/run", response_model=InvestigationRunResponse)
async def run_investigation(
    investigation_id: UUID,
    auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    runner: Annotated[InvestigationRunnerService, Depends(get_investigation_runner)],
) -> InvestigationRunResponse:
    """Run a queued/retryable investigation until Gate 1 pause or completion (local-demo sync)."""
    outcome = await runner.run_for_investigation_id(
        investigation_id,
        actor_id=auth.principal_id,
    )
    return InvestigationRunResponse(
        investigation=outcome.record,
        pending_approval=outcome.pending_approval,
        correlation_id=outcome.correlation_id,
    )


@router.get("/{investigation_id}/events", response_model=None)
async def stream_investigation_events(
    investigation_id: UUID,
    request: Request,
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    event_bus: Annotated[InvestigationEventBus, Depends(get_event_bus)],
    after_seq: Annotated[int, Query(ge=0)] = 0,
    format: Annotated[Literal["sse", "json"] | None, Query()] = None,
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> Response:
    """Dual-mode SSE (with Last-Event-ID replay) or JSON batch event stream.

    Subscribe-before-catchup guarantees zero gaps and zero duplicates when transitioning
    from persisted DB audit replay to live single-worker event bus delivery.
    """
    resume_seq = max(after_seq, _parse_last_event_id(last_event_id))

    async with db_manager.session() as session:
        inv = await SQLInvestigationRepository(session).get_by_id(investigation_id)
        if inv is None:
            raise ResourceNotFoundError(
                f"Investigation '{investigation_id}' not found",
                details={"investigation_id": str(investigation_id)},
            )
        if _wants_json_events(request, format):
            items = await SQLAuditRepository(session).list_events(
                investigation_id,
                after_seq=resume_seq,
            )
            progress_items = [build_progress_event(ev) for ev in items]
            last_seq = progress_items[-1].seq_id if progress_items else resume_seq
            batch = InvestigationEventsBatchResponse(
                investigation_id=investigation_id,
                status=inv.status,
                last_seq=last_seq,
                items=progress_items,
                count=len(progress_items),
            )
            return JSONResponse(content=batch.model_dump(mode="json"))

    heartbeat_sec = float(
        getattr(request.app.state, "sse_heartbeat_sec", DEFAULT_SSE_HEARTBEAT_SEC)
    )

    async def _event_generator() -> AsyncIterator[str]:
        last_sent_seq = resume_seq
        async with event_bus.subscribe(investigation_id) as queue:
            # 1. Authoritative DB catch-up AFTER subscribing to prevent any transition gap
            async with db_manager.session() as session:
                current_inv = await SQLInvestigationRepository(session).get_by_id(
                    investigation_id
                )
                replayed = await SQLAuditRepository(session).list_events(
                    investigation_id,
                    after_seq=last_sent_seq,
                )

            for ev in replayed:
                if ev.seq_id <= last_sent_seq:
                    continue
                last_sent_seq = ev.seq_id
                yield _format_sse_event(ev)

            if current_inv is None or current_inv.status not in _ACTIVE_STATUSES:
                return

            # 2. Live delivery with seq_id deduplication and DB gap backfill
            while True:
                if await request.is_disconnected():
                    return
                try:
                    live_item = await asyncio.wait_for(queue.get(), timeout=heartbeat_sec)
                except TimeoutError:
                    async with db_manager.session() as session:
                        refreshed = await SQLInvestigationRepository(session).get_by_id(
                            investigation_id
                        )
                        missed = await SQLAuditRepository(session).list_events(
                            investigation_id,
                            after_seq=last_sent_seq,
                        )
                    for ev in missed:
                        if ev.seq_id <= last_sent_seq:
                            continue
                        last_sent_seq = ev.seq_id
                        yield _format_sse_event(ev)
                    if refreshed is None or refreshed.status not in _ACTIVE_STATUSES:
                        return
                    yield ": heartbeat\n\n"
                    continue

                if live_item is None:
                    return
                if live_item.seq_id <= last_sent_seq:
                    continue

                if live_item.seq_id > last_sent_seq + 1:
                    async with db_manager.session() as session:
                        backfill = await SQLAuditRepository(session).list_events(
                            investigation_id,
                            after_seq=last_sent_seq,
                        )
                    for ev in backfill:
                        if ev.seq_id <= last_sent_seq:
                            continue
                        last_sent_seq = ev.seq_id
                        yield _format_sse_event(ev)
                        if ev.event_type in _STREAM_STOP_EVENTS:
                            return
                    if live_item.seq_id <= last_sent_seq:
                        continue

                last_sent_seq = live_item.seq_id
                yield _format_sse_event(live_item)
                if live_item.event_type in _STREAM_STOP_EVENTS:
                    return

    return StreamingResponse(
        _event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{investigation_id}/approvals", response_model=ApprovalListResponse)
async def list_investigation_approvals(
    investigation_id: UUID,
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
) -> ApprovalListResponse:
    """List all HITL approval records (pending and resolved) for an investigation."""
    items = await service.list_investigation_approvals(investigation_id)
    return ApprovalListResponse(items=items, count=len(items))


@router.post("/{investigation_id}/approvals/verdict", response_model=ApprovalDecisionResponse)
async def submit_verdict_approval(
    investigation_id: UUID,
    body: VerdictApprovalRequest,
    response: Response,
    auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ApprovalDecisionResponse:
    """Submit a Gate 1 verdict decision (approve / override_verdict / reject_as_fp)."""
    outcome = await service.submit_verdict_decision(
        auth=auth,
        investigation_id=investigation_id,
        approval_id=body.approval_id,
        decision=body.decision,
        override_verdict=body.override_verdict,
        override_severity=body.override_severity,
        comments=body.comments,
        idempotency_key=idempotency_key,
    )
    if outcome.replayed:
        response.headers["X-Idempotent-Replay"] = "true"
    return ApprovalDecisionResponse(
        approval=outcome.approval,
        investigation_id=outcome.investigation_id,
        investigation_status=outcome.investigation_status,
        next_pending_approval=outcome.next_pending_approval,
        replayed=outcome.replayed,
    )


@router.post(
    "/{investigation_id}/approvals/remediation",
    response_model=ApprovalDecisionResponse,
)
async def submit_remediation_approval(
    investigation_id: UUID,
    body: RemediationApprovalRequest,
    response: Response,
    auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> ApprovalDecisionResponse:
    """Submit a Gate 2 draft remediation decision (approve / reject / edit; draft-only)."""
    outcome = await service.submit_remediation_decision(
        auth=auth,
        investigation_id=investigation_id,
        approval_id=body.approval_id,
        decision=body.decision,
        edited_remediation=body.edited_remediation,
        comments=body.comments,
        idempotency_key=idempotency_key,
    )
    if outcome.replayed:
        response.headers["X-Idempotent-Replay"] = "true"
    return ApprovalDecisionResponse(
        approval=outcome.approval,
        investigation_id=outcome.investigation_id,
        investigation_status=outcome.investigation_status,
        next_pending_approval=outcome.next_pending_approval,
        replayed=outcome.replayed,
    )


@router.get("/{investigation_id}/audit", response_model=AuditEventListResponse)
async def list_investigation_audit_events(
    investigation_id: UUID,
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    service: Annotated[ApprovalService, Depends(get_approval_service)],
    after_seq: Annotated[int, Query(ge=0)] = 0,
) -> AuditEventListResponse:
    """Return ordered hash-chained audit events for an investigation."""
    items = await service.list_audit_events(investigation_id, after_seq=after_seq)
    return AuditEventListResponse(
        investigation_id=investigation_id,
        items=items,
        count=len(items),
    )
