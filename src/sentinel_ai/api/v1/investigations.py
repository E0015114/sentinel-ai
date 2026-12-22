"""Investigation read, execution, HITL approval, and audit endpoints (/api/v1/investigations)."""

from __future__ import annotations

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Response

from sentinel_ai.api.dependencies import (
    get_approval_service,
    get_investigation_repository,
    get_investigation_runner,
    require_roles,
)
from sentinel_ai.api.schemas import (
    ApprovalDecisionResponse,
    ApprovalListResponse,
    AuditEventListResponse,
    InvestigationListResponse,
    InvestigationRunResponse,
    RemediationApprovalRequest,
    VerdictApprovalRequest,
)
from sentinel_ai.domain.exceptions import ResourceNotFoundError
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.investigation import InvestigationRecord, InvestigationStatus
from sentinel_ai.persistence.repositories import SQLInvestigationRepository
from sentinel_ai.services.approval_service import ApprovalService
from sentinel_ai.services.investigation_runner import InvestigationRunnerService

router = APIRouter(prefix="/investigations", tags=["investigations"])

_ANALYST_ROLES = require_roles(
    Role.SOC_ANALYST,
    Role.SOC_LEAD,
    Role.ADMIN,
)


@router.get("", response_model=InvestigationListResponse)
async def list_investigations(
    _auth: Annotated[AuthContext, Depends(_ANALYST_ROLES)],
    investigation_repo: Annotated[
        SQLInvestigationRepository, Depends(get_investigation_repository)
    ],
    status: Annotated[InvestigationStatus | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> InvestigationListResponse:
    """List persisted investigations, optionally filtered by status."""
    items = await investigation_repo.list_recent(status=status, limit=limit)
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
