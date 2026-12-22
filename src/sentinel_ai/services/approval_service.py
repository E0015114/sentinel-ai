"""Human-in-the-Loop (HITL) approval workflow, RBAC, idempotency, and crash recovery service."""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import (
    ApprovalAlreadyDecidedError,
    ApprovalGateMismatchError,
    ApprovalInProgressError,
    AuthorizationError,
    IdempotencyConflictError,
    InvalidStateTransitionError,
    InvestigationTimeoutError,
    ResourceNotFoundError,
    SentinelError,
    SigmaValidationError,
)
from sentinel_ai.domain.ports.auth import AuthContext, Role
from sentinel_ai.domain.schemas.approval import (
    AnalystDecision,
    ApprovalDecisionType,
    ApprovalGateType,
    ApprovalRecord,
    InterruptPayload,
    OverrideSeverityType,
    OverrideVerdictType,
    RemediationDecision,
    RemediationDecisionType,
)
from sentinel_ai.domain.schemas.audit import AuditChainVerificationResult, AuditEventRecord
from sentinel_ai.domain.schemas.investigation import FinalInvestigationReport, InvestigationStatus
from sentinel_ai.domain.schemas.remediation import (
    RemediationPlanOutput,
    compute_remediation_digest,
)
from sentinel_ai.orchestration.nodes.hitl_gates import resolve_effective_verdict_severity
from sentinel_ai.persistence.database import DatabaseManager
from sentinel_ai.persistence.repositories import (
    SQLApprovalRepository,
    SQLAuditRepository,
    SQLInvestigationRepository,
)
from sentinel_ai.security.audit_chain import verify_audit_chain
from sentinel_ai.security.redactor import Redactor
from sentinel_ai.security.sigma_validator import validate_sigma_rule
from sentinel_ai.services.event_bus import InvestigationEventBus
from sentinel_ai.services.investigation_runner import (
    InvestigationRunnerService,
    build_completed_investigation_record,
    build_pause_previous_state,
    build_paused_investigation_record,
    extract_interrupt_info,
)

logger = get_logger(__name__)

_CRITICAL_ESCALATION_ROLES: frozenset[Role] = frozenset({Role.SOC_LEAD, Role.ADMIN})


@dataclass(frozen=True)
class ApprovalSubmissionOutcome:
    """Result of submitting a Gate 1 (verdict) or Gate 2 (remediation) approval decision."""

    approval: ApprovalRecord
    investigation_id: UUID
    investigation_status: InvestigationStatus
    next_pending_approval: ApprovalRecord | None
    replayed: bool


def _clean_idempotency_key(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip()
    return cleaned or None


def _scrub_optional_text(text: str | None) -> str | None:
    if text is None:
        return None
    scrubbed, _ = Redactor.scrub_secrets_only(text.strip())
    return scrubbed or None


def _scrub_remediation_plan(plan: RemediationPlanOutput) -> RemediationPlanOutput:
    """Scrub secrets permanently from analyst-edited draft remediation steps and rules."""

    def _clean(val: str) -> str:
        scrubbed, _ = Redactor.scrub_secrets_only(val)
        return scrubbed

    return plan.model_copy(
        update={
            "containment_steps": [
                step.model_copy(
                    update={
                        "action": _clean(step.action),
                        "target": _clean(step.target),
                        "rollback_notes": _clean(step.rollback_notes),
                    }
                )
                for step in plan.containment_steps
            ],
            "eradication_recovery_steps": [
                step.model_copy(
                    update={
                        "action": _clean(step.action),
                        "target": _clean(step.target),
                        "rollback_notes": _clean(step.rollback_notes),
                    }
                )
                for step in plan.eradication_recovery_steps
            ],
            "sigma_rules": [
                draft.model_copy(
                    update={
                        "title": _clean(draft.title),
                        "rule_body": _clean(draft.rule_body),
                        "tuning_notes": _clean(draft.tuning_notes),
                    }
                )
                for draft in plan.sigma_rules
            ],
            "escalation_notes": _clean(plan.escalation_notes),
        }
    )


def _compute_request_hash(
    *,
    investigation_id: UUID,
    gate_type: ApprovalGateType,
    actor_id: str,
    decision: str,
    override_verdict: str | None = None,
    override_severity: str | None = None,
    edited_remediation: RemediationPlanOutput | None = None,
    comments: str | None = None,
) -> str:
    material = {
        "investigation_id": str(investigation_id),
        "gate_type": gate_type,
        "actor_id": actor_id,
        "decision": decision,
        "override_verdict": override_verdict,
        "override_severity": override_severity,
        "edited_remediation": (
            edited_remediation.model_dump(mode="json")
            if edited_remediation is not None
            else None
        ),
        "comments": comments,
    }
    canonical = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _build_verdict_updated_state(
    approval: ApprovalRecord,
    *,
    effective_verdict: str,
    effective_severity: str,
    next_status: InvestigationStatus,
) -> dict[str, Any]:
    orig_v = approval.previous_verdict or approval.proposed_payload.proposed_verdict
    orig_s = approval.previous_severity or approval.proposed_payload.proposed_severity
    overridden = bool(
        effective_verdict != orig_v
        or effective_severity != orig_s
        or approval.decision in {"override_verdict", "reject_as_fp"}
    )
    return {
        "status": next_status,
        "gate_type": "verdict",
        "model_verdict": orig_v,
        "model_severity": orig_s,
        "final_verdict": effective_verdict,
        "final_severity": effective_severity,
        "overridden": overridden,
    }


def _build_remediation_updated_state(
    approval: ApprovalRecord,
    *,
    decision: RemediationDecisionType,
    edited_remediation: RemediationPlanOutput | None,
    comments: str | None,
) -> dict[str, Any]:
    proposed = approval.proposed_payload.proposed_remediation
    proposed_digest = (
        approval.proposed_payload.proposed_remediation_digest
        or (compute_remediation_digest(proposed) if proposed is not None else None)
    )
    if decision == "reject":
        return {
            "status": "completed",
            "gate_type": "remediation",
            "remediation_approval_status": "rejected",
            "active_remediation_plan": None,
            "rejected_remediation_digest": proposed_digest,
            "rejected_remediation_plan": (
                proposed.model_dump(mode="json") if proposed is not None else None
            ),
            "rejection_rationale": comments,
        }
    active = edited_remediation if decision == "edit" else proposed
    active_digest = compute_remediation_digest(active) if active is not None else None
    return {
        "status": "completed",
        "gate_type": "remediation",
        "remediation_approval_status": "edited_draft" if decision == "edit" else "approved_draft",
        "edited": decision == "edit",
        "active_remediation_digest": active_digest,
        "containment_count": len(active.containment_steps) if active else 0,
        "eradication_count": len(active.eradication_recovery_steps) if active else 0,
        "sigma_count": len(active.sigma_rules) if active else 0,
    }


class ApprovalService:
    """Owns HITL approval queries, RBAC, idempotency, shielded resume, audit, and recovery."""

    def __init__(
        self,
        *,
        settings: Settings,
        db_manager: DatabaseManager,
        runner: InvestigationRunnerService,
        event_bus: InvestigationEventBus | None = None,
    ) -> None:
        self._settings = settings
        self._db_manager = db_manager
        self._runner = runner
        self._event_bus = event_bus
        self._inflight_tasks: set[asyncio.Task[Any]] = set()
        self._active_inv_tasks: dict[UUID, asyncio.Task[Any]] = {}

    def _publish_events(self, events: list[AuditEventRecord]) -> None:
        if self._event_bus is None:
            return
        for event in events:
            self._event_bus.publish(event)

    async def drain_inflight_tasks(self, timeout_sec: float = 10.0) -> None:
        """Await any shielded approval resume tasks before application shutdown."""
        if not self._inflight_tasks:
            return
        pending = list(self._inflight_tasks)
        _, still_pending = await asyncio.wait(pending, timeout=timeout_sec)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)

    # --- Read Queries ---

    async def list_pending_approvals(
        self,
        *,
        gate_type: ApprovalGateType | None = None,
        investigation_id: UUID | None = None,
        limit: int = 50,
    ) -> list[ApprovalRecord]:
        """Return FIFO pending approvals optionally filtered by gate or investigation."""
        async with self._db_manager.session() as session:
            return await SQLApprovalRepository(session).list_pending(
                gate_type=gate_type,
                investigation_id=investigation_id,
                limit=limit,
            )

    async def get_approval(self, approval_id: UUID) -> ApprovalRecord:
        """Fetch a single approval record by UUID or raise 404."""
        async with self._db_manager.session() as session:
            record = await SQLApprovalRepository(session).get_by_id(approval_id)
        if record is None:
            raise ResourceNotFoundError(
                f"Approval '{approval_id}' not found",
                details={"approval_id": str(approval_id)},
            )
        return record

    async def list_investigation_approvals(
        self,
        investigation_id: UUID,
    ) -> list[ApprovalRecord]:
        """Return chronological approval history for an investigation (404 if missing)."""
        async with self._db_manager.session() as session:
            inv = await SQLInvestigationRepository(session).get_by_id(investigation_id)
            if inv is None:
                raise ResourceNotFoundError(
                    f"Investigation '{investigation_id}' not found",
                    details={"investigation_id": str(investigation_id)},
                )
            return await SQLApprovalRepository(session).list_for_investigation(investigation_id)

    async def list_audit_events(
        self,
        investigation_id: UUID,
        *,
        after_seq: int = 0,
    ) -> list[AuditEventRecord]:
        """Return ordered hash-chained audit events for an investigation."""
        async with self._db_manager.session() as session:
            inv = await SQLInvestigationRepository(session).get_by_id(investigation_id)
            if inv is None:
                raise ResourceNotFoundError(
                    f"Investigation '{investigation_id}' not found",
                    details={"investigation_id": str(investigation_id)},
                )
            return await SQLAuditRepository(session).list_events(
                investigation_id,
                after_seq=after_seq,
            )

    async def verify_audit_integrity(
        self,
        investigation_id: UUID,
    ) -> AuditChainVerificationResult:
        """Recompute SHA-256 hash links over persisted audit_events for an investigation."""
        events = await self.list_audit_events(investigation_id, after_seq=0)
        return verify_audit_chain(investigation_id, events)

    # --- Gate 1: Verdict Decision ---

    async def submit_verdict_decision(
        self,
        *,
        auth: AuthContext,
        investigation_id: UUID,
        decision: ApprovalDecisionType,
        override_verdict: OverrideVerdictType | None = None,
        override_severity: OverrideSeverityType | None = None,
        comments: str | None = None,
        approval_id: UUID | None = None,
        idempotency_key: str | None = None,
    ) -> ApprovalSubmissionOutcome:
        """Validate, claim, and resume Gate 1 (verdict approval) using trusted AuthContext."""
        cleaned_key = _clean_idempotency_key(idempotency_key)
        scrubbed_comments = _scrub_optional_text(comments)
        decided_at = datetime.now(UTC)

        # Server-side construction of trusted AnalystDecision from verified AuthContext
        trusted_decision = AnalystDecision(
            decision=decision,
            analyst_id=auth.principal_id,
            analyst_role=auth.role.value,
            override_verdict=override_verdict,
            override_severity=override_severity,
            analyst_notes=scrubbed_comments,
            decided_at=decided_at,
        )
        request_hash = _compute_request_hash(
            investigation_id=investigation_id,
            gate_type="verdict",
            actor_id=auth.principal_id,
            decision=trusted_decision.decision,
            override_verdict=trusted_decision.override_verdict,
            override_severity=trusted_decision.override_severity,
            comments=trusted_decision.analyst_notes,
        )

        claimed_or_replay = await self._check_and_claim(
            auth=auth,
            investigation_id=investigation_id,
            expected_gate="verdict",
            expected_approval_id=approval_id,
            idempotency_key=cleaned_key,
            request_hash=request_hash,
            decision=trusted_decision.decision,
            override_verdict=trusted_decision.override_verdict,
            override_severity=trusted_decision.override_severity,
            edited_remediation=None,
            comments=trusted_decision.analyst_notes,
            decided_at=decided_at,
        )
        if isinstance(claimed_or_replay, ApprovalSubmissionOutcome):
            return claimed_or_replay

        return await self._run_shielded_resume(
            claimed_approval=claimed_or_replay,
            resume_payload=trusted_decision.model_dump(mode="json"),
        )

    # --- Gate 2: Remediation Decision ---

    async def submit_remediation_decision(
        self,
        *,
        auth: AuthContext,
        investigation_id: UUID,
        decision: RemediationDecisionType,
        edited_remediation: RemediationPlanOutput | None = None,
        comments: str | None = None,
        approval_id: UUID | None = None,
        idempotency_key: str | None = None,
    ) -> ApprovalSubmissionOutcome:
        """Validate, claim, and resume Gate 2 (draft remediation approval; never auto-executed)."""
        cleaned_key = _clean_idempotency_key(idempotency_key)
        scrubbed_comments = _scrub_optional_text(comments)
        scrubbed_rem = (
            _scrub_remediation_plan(edited_remediation)
            if edited_remediation is not None
            else None
        )
        decided_at = datetime.now(UTC)

        # Validate Sigma YAML rules BEFORE claiming approval so bad edits never lock the gate
        if scrubbed_rem is not None:
            for draft in scrubbed_rem.sigma_rules:
                if draft.format == "sigma":
                    sigma_res = validate_sigma_rule(draft.rule_body)
                    if not sigma_res.valid:
                        raise SigmaValidationError(
                            f"Edited Sigma rule '{draft.title}' failed validation: "
                            + "; ".join(sigma_res.errors),
                            details={"rule_title": draft.title, "errors": list(sigma_res.errors)},
                        )

        # Server-side construction of trusted RemediationDecision from verified AuthContext
        trusted_decision = RemediationDecision(
            decision=decision,
            analyst_id=auth.principal_id,
            analyst_role=auth.role.value,
            edited_remediation=scrubbed_rem,
            analyst_notes=scrubbed_comments,
            decided_at=decided_at,
        )
        request_hash = _compute_request_hash(
            investigation_id=investigation_id,
            gate_type="remediation",
            actor_id=auth.principal_id,
            decision=trusted_decision.decision,
            edited_remediation=trusted_decision.edited_remediation,
            comments=trusted_decision.analyst_notes,
        )

        claimed_or_replay = await self._check_and_claim(
            auth=auth,
            investigation_id=investigation_id,
            expected_gate="remediation",
            expected_approval_id=approval_id,
            idempotency_key=cleaned_key,
            request_hash=request_hash,
            decision=trusted_decision.decision,
            override_verdict=None,
            override_severity=None,
            edited_remediation=trusted_decision.edited_remediation,
            comments=trusted_decision.analyst_notes,
            decided_at=decided_at,
        )
        if isinstance(claimed_or_replay, ApprovalSubmissionOutcome):
            return claimed_or_replay

        return await self._run_shielded_resume(
            claimed_approval=claimed_or_replay,
            resume_payload=trusted_decision.model_dump(mode="json"),
        )

    # --- Internal Claim & RBAC Enforcement (Tx-Claim) ---

    def _enforce_severity_rbac(
        self,
        *,
        auth: AuthContext,
        approval: ApprovalRecord,
        decision: str,
    ) -> None:
        severity = approval.proposed_payload.proposed_severity
        if approval.gate_type == "verdict":
            if (
                severity == "critical"
                and decision in {"override_verdict", "reject_as_fp"}
                and auth.role not in _CRITICAL_ESCALATION_ROLES
            ):
                raise AuthorizationError(
                    "Overriding or rejecting a 'critical' verdict requires 'soc_lead' or 'admin'",
                    details={
                        "role": auth.role.value,
                        "required_roles": ["admin", "soc_lead"],
                        "proposed_severity": severity,
                    },
                )
        elif (
            approval.gate_type == "remediation"
            and severity == "critical"
            and decision in {"approve", "edit"}
            and auth.role not in _CRITICAL_ESCALATION_ROLES
        ):
            raise AuthorizationError(
                "Approving or editing 'critical' draft remediation requires 'soc_lead' or 'admin'",
                details={
                    "role": auth.role.value,
                    "required_roles": ["admin", "soc_lead"],
                    "proposed_severity": severity,
                },
            )

    async def _build_replay_outcome(
        self,
        approval: ApprovalRecord,
        *,
        inv_repo: SQLInvestigationRepository,
        approval_repo: SQLApprovalRepository,
    ) -> ApprovalSubmissionOutcome:
        inv = await inv_repo.get_by_id(approval.investigation_id)
        active = await approval_repo.get_active_for_investigation(approval.investigation_id)
        next_pending = (
            active
            if active is not None
            and active.status == "pending"
            and active.approval_id != approval.approval_id
            else None
        )
        return ApprovalSubmissionOutcome(
            approval=approval,
            investigation_id=approval.investigation_id,
            investigation_status=inv.status if inv is not None else "completed",
            next_pending_approval=next_pending,
            replayed=True,
        )

    async def _check_and_claim(
        self,
        *,
        auth: AuthContext,
        investigation_id: UUID,
        expected_gate: ApprovalGateType,
        expected_approval_id: UUID | None,
        idempotency_key: str | None,
        request_hash: str,
        decision: Any,
        override_verdict: OverrideVerdictType | None,
        override_severity: OverrideSeverityType | None,
        edited_remediation: RemediationPlanOutput | None,
        comments: str | None,
        decided_at: datetime,
    ) -> ApprovalRecord | ApprovalSubmissionOutcome:
        """Atomic Tx-Claim (BEGIN IMMEDIATE): idempotency, RBAC, and CAS pending->resolving."""
        async with self._db_manager.immediate_transaction() as session:
            inv_repo = SQLInvestigationRepository(session)
            approval_repo = SQLApprovalRepository(session)

            # 1. Check Idempotency-Key first (replays & key-reuse conflicts)
            if idempotency_key is not None:
                existing_by_key = await approval_repo.get_by_idempotency_key(idempotency_key)
                if existing_by_key is not None:
                    stored_hash = await approval_repo.get_request_hash(existing_by_key.approval_id)
                    same_target = (
                        existing_by_key.investigation_id == investigation_id
                        and existing_by_key.gate_type == expected_gate
                        and stored_hash == request_hash
                        and (
                            expected_approval_id is None
                            or existing_by_key.approval_id == expected_approval_id
                        )
                    )
                    if not same_target:
                        raise IdempotencyConflictError(
                            "Idempotency-Key was already used for a different approval or payload",
                            details={"idempotency_key": idempotency_key},
                        )
                    if existing_by_key.status == "resolved":
                        return await self._build_replay_outcome(
                            existing_by_key,
                            inv_repo=inv_repo,
                            approval_repo=approval_repo,
                        )
                    if existing_by_key.status == "resolving":
                        raise ApprovalInProgressError(
                            f"Approval '{existing_by_key.approval_id}' is currently resolving; "
                            "retry safely with the same Idempotency-Key.",
                            details={"approval_id": str(existing_by_key.approval_id)},
                        )

            # 2. Verify investigation exists
            inv = await inv_repo.get_by_id(investigation_id)
            if inv is None:
                raise ResourceNotFoundError(
                    f"Investigation '{investigation_id}' not found",
                    details={"investigation_id": str(investigation_id)},
                )

            # 3. Inspect active approval (pending or resolving)
            active = await approval_repo.get_active_for_investigation(investigation_id)
            if active is None:
                prior = await approval_repo.list_for_investigation(investigation_id)
                if any(a.gate_type == expected_gate and a.status == "resolved" for a in prior):
                    raise ApprovalAlreadyDecidedError(
                        f"Gate '{expected_gate}' for investigation '{investigation_id}' "
                        "has already been decided.",
                        details={"investigation_id": str(investigation_id), "gate": expected_gate},
                    )
                raise InvalidStateTransitionError(
                    f"Investigation '{investigation_id}' is not awaiting approval "
                    f"(current status: '{inv.status}')",
                    details={"investigation_id": str(investigation_id), "status": inv.status},
                )

            if active.gate_type != expected_gate:
                raise ApprovalGateMismatchError(
                    f"Active approval gate is '{active.gate_type}', not '{expected_gate}'",
                    details={
                        "investigation_id": str(investigation_id),
                        "active_gate": active.gate_type,
                        "requested_gate": expected_gate,
                    },
                )

            if expected_approval_id is not None and active.approval_id != expected_approval_id:
                raise ApprovalAlreadyDecidedError(
                    f"Specified approval_id '{expected_approval_id}' is no longer active "
                    f"(active approval_id is '{active.approval_id}')",
                    details={
                        "requested_approval_id": str(expected_approval_id),
                        "active_approval_id": str(active.approval_id),
                    },
                )

            if active.status == "resolving":
                raise ApprovalInProgressError(
                    f"Approval '{active.approval_id}' is already being resolved by another request",
                    details={"approval_id": str(active.approval_id)},
                )

            # 4. Enforce fine-grained severity RBAC before claiming
            self._enforce_severity_rbac(auth=auth, approval=active, decision=str(decision))

            # 5. Atomic CAS claim: pending -> resolving
            won = await approval_repo.claim_for_resolution(
                approval_id=active.approval_id,
                idempotency_key=idempotency_key,
                request_hash=request_hash,
                decision=decision,
                analyst_id=auth.principal_id,
                analyst_role=auth.role.value,
                override_verdict=override_verdict,
                override_severity=override_severity,
                edited_remediation=edited_remediation,
                analyst_notes=comments,
                decided_at=decided_at,
            )
            if not won:
                raise ApprovalAlreadyDecidedError(
                    f"Approval '{active.approval_id}' was already claimed by a concurrent request",
                    details={"approval_id": str(active.approval_id)},
                )

            claimed = await approval_repo.get_by_id(active.approval_id)
            assert claimed is not None
            return claimed

    # --- Shielded Graph Resume + Atomic Tx-Finalize-Step ---

    async def _run_shielded_resume(
        self,
        *,
        claimed_approval: ApprovalRecord,
        resume_payload: dict[str, Any],
    ) -> ApprovalSubmissionOutcome:
        inv_id = claimed_approval.investigation_id

        async def _execute_resume() -> ApprovalSubmissionOutcome:
            try:
                graph_result = await self._runner.resume_graph(
                    investigation_id=inv_id,
                    resume_value=resume_payload,
                )
                return await self._commit_post_resume(
                    claimed_approval=claimed_approval,
                    graph_result=graph_result,
                )
            except Exception:
                # Reconcile ONLY after the shielded task itself has definitively failed
                await self._safe_reconcile_after_failure(inv_id)
                raise

        task: asyncio.Task[ApprovalSubmissionOutcome] = asyncio.create_task(_execute_resume())
        self._inflight_tasks.add(task)
        self._active_inv_tasks[inv_id] = task

        def _cleanup(done_task: asyncio.Task[ApprovalSubmissionOutcome]) -> None:
            self._inflight_tasks.discard(done_task)
            if self._active_inv_tasks.get(inv_id) is done_task:
                self._active_inv_tasks.pop(inv_id, None)

        task.add_done_callback(_cleanup)

        try:
            return await asyncio.wait_for(
                asyncio.shield(task),
                timeout=float(self._settings.sentinel_investigation_timeout_sec),
            )
        except TimeoutError as exc:
            # Clarification #1: NEVER run reconciliation concurrently while shielded task runs.
            # Active 'resolving' state is preserved until the task finishes or fails.
            raise InvestigationTimeoutError(
                f"Approval resume for investigation '{inv_id}' exceeded request timeout "
                f"({self._settings.sentinel_investigation_timeout_sec}s); execution continues "
                "safely in the background. Retry with the same Idempotency-Key.",
                details={
                    "investigation_id": str(inv_id),
                    "approval_id": str(claimed_approval.approval_id),
                },
            ) from exc

    async def _commit_post_resume(
        self,
        *,
        claimed_approval: ApprovalRecord,
        graph_result: dict[str, Any],
    ) -> ApprovalSubmissionOutcome:
        """Tx-Finalize-Step: atomically resolve approval, write audit(s), and update inv."""
        inv_id = claimed_approval.investigation_id
        resolved_at = datetime.now(UTC)
        next_interrupt = extract_interrupt_info(graph_result)
        committed_events: list[AuditEventRecord] = []

        async with self._db_manager.immediate_transaction() as session:
            inv_repo = SQLInvestigationRepository(session)
            approval_repo = SQLApprovalRepository(session)
            audit_repo = SQLAuditRepository(session)

            inv = await inv_repo.get_by_id(inv_id)
            if inv is None:
                raise ResourceNotFoundError(
                    f"Investigation '{inv_id}' not found during post-resume commit",
                    details={"investigation_id": str(inv_id)},
                )

            next_status: InvestigationStatus = (
                "awaiting_approval" if next_interrupt is not None else "completed"
            )
            updated_state = self._compute_resolved_updated_state(
                claimed_approval=claimed_approval,
                state=graph_result,
                next_status=next_status,
            )
            resolved_approval = await approval_repo.mark_resolved(
                approval_id=claimed_approval.approval_id,
                updated_state=updated_state,
                resolved_at=resolved_at,
            )

            stage_name = (
                "remediation_approval"
                if claimed_approval.gate_type == "remediation"
                else "verdict_approval"
            )
            committed_events.append(
                await audit_repo.append_event(
                    investigation_id=inv_id,
                    event_type="analyst_decision_recorded",
                    stage_name=stage_name,
                    actor_id=resolved_approval.analyst_id or "unknown",
                    payload={
                        "approval_id": str(resolved_approval.approval_id),
                        "gate_type": resolved_approval.gate_type,
                        "actor_role": resolved_approval.analyst_role,
                        "decision": resolved_approval.decision,
                        "decided_at": (
                            resolved_approval.decided_at.isoformat()
                            if resolved_approval.decided_at
                            else resolved_at.isoformat()
                        ),
                        "resolved_at": resolved_at.isoformat(),
                        "idempotency_key": resolved_approval.idempotency_key,
                        "comments": resolved_approval.analyst_notes,
                        "previous_state": resolved_approval.previous_state,
                        "updated_state": updated_state,
                    },
                )
            )

            next_pending_approval: ApprovalRecord | None = None
            if next_interrupt is not None:
                next_int_id, next_payload = next_interrupt
                next_prev_state = build_pause_previous_state(next_payload, graph_result)
                next_record = ApprovalRecord(
                    investigation_id=inv_id,
                    gate_type=next_payload.gate_type,
                    checkpoint_interrupt_id=next_int_id,
                    status="pending",
                    proposed_payload=next_payload,
                    previous_state=next_prev_state,
                    previous_verdict=next_payload.proposed_verdict,
                    previous_severity=next_payload.proposed_severity,
                )
                next_pending_approval = await approval_repo.create_pending(next_record)
                paused_inv = build_paused_investigation_record(
                    inv,
                    state=graph_result,
                    payload=next_payload,
                    approval=next_pending_approval,
                )
                persisted_inv = await inv_repo.update(paused_inv)
                next_stage = (
                    "remediation_approval"
                    if next_payload.gate_type == "remediation"
                    else "verdict_approval"
                )
                committed_events.append(
                    await audit_repo.append_event(
                        investigation_id=inv_id,
                        event_type="approval_required",
                        stage_name=next_stage,
                        actor_id="system",
                        payload={
                            "approval_id": str(next_pending_approval.approval_id),
                            "gate_type": next_payload.gate_type,
                            "checkpoint_interrupt_id": next_int_id,
                            "reason_for_pause": next_payload.reason_for_pause,
                            "previous_state": {"status": "running"},
                            "updated_state": next_prev_state,
                        },
                    )
                )
            else:
                report: FinalInvestigationReport | None = graph_result.get("final_report")
                if report is None:
                    raise InvalidStateTransitionError(
                        "Resumed workflow ended without FinalInvestigationReport or interrupt",
                        details={"investigation_id": str(inv_id)},
                    )
                completed_inv = build_completed_investigation_record(
                    inv,
                    state=graph_result,
                    report=report,
                )
                persisted_inv = await inv_repo.update(completed_inv)
                committed_events.append(
                    await audit_repo.append_event(
                        investigation_id=inv_id,
                        event_type="investigation_completed",
                        stage_name="finalize_report"
                        if resolved_approval.gate_type == "remediation"
                        else "verify_and_report",
                        actor_id="system",
                        payload={
                            "verdict": persisted_inv.verdict,
                            "severity": persisted_inv.severity,
                            "original_model_verdict": report.original_model_verdict,
                            "original_model_severity": report.original_model_severity,
                            "verdict_overridden_by_analyst": report.verdict_overridden_by_analyst,
                            "remediation_approval_status": report.remediation_approval_status,
                            "rejected_remediation_digest": report.rejected_remediation_digest,
                            "verification_status": report.verification_status,
                        },
                    )
                )

        self._publish_events(committed_events)

        return ApprovalSubmissionOutcome(
            approval=resolved_approval,
            investigation_id=inv_id,
            investigation_status=persisted_inv.status,
            next_pending_approval=next_pending_approval,
            replayed=False,
        )

    def _compute_resolved_updated_state(
        self,
        *,
        claimed_approval: ApprovalRecord,
        state: dict[str, Any],
        next_status: InvestigationStatus,
    ) -> dict[str, Any]:
        if claimed_approval.gate_type == "remediation":
            decision = claimed_approval.decision
            assert decision in {"approve", "reject", "edit"}
            return _build_remediation_updated_state(
                claimed_approval,
                decision=decision,
                edited_remediation=claimed_approval.edited_remediation,
                comments=claimed_approval.analyst_notes,
            )

        analysis = state.get("threat_analysis")
        eff_verdict = state.get("effective_verdict")
        eff_severity = state.get("effective_severity")
        if eff_verdict is None or eff_severity is None:
            if analysis is not None and claimed_approval.decision in {
                "approve",
                "override_verdict",
                "reject_as_fp",
            }:
                dec = AnalystDecision(
                    decision=claimed_approval.decision,
                    analyst_id=claimed_approval.analyst_id or "unknown",
                    analyst_role=claimed_approval.analyst_role,
                    override_verdict=claimed_approval.override_verdict,
                    override_severity=claimed_approval.override_severity,
                    analyst_notes=claimed_approval.analyst_notes
                    or ("override" if claimed_approval.decision != "approve" else None),
                )
                eff_verdict, eff_severity = resolve_effective_verdict_severity(analysis, dec)
            else:
                eff_verdict = (
                    claimed_approval.override_verdict
                    or claimed_approval.previous_verdict
                    or claimed_approval.proposed_payload.proposed_verdict
                )
                eff_severity = (
                    claimed_approval.override_severity
                    or claimed_approval.previous_severity
                    or claimed_approval.proposed_payload.proposed_severity
                )
        return _build_verdict_updated_state(
            claimed_approval,
            effective_verdict=str(eff_verdict),
            effective_severity=str(eff_severity),
            next_status=next_status,
        )

    # --- Startup & Post-Failure Crash Reconciliation (Windows A, B1, B2, B3, C, D) ---

    async def _safe_reconcile_after_failure(self, investigation_id: UUID) -> None:
        try:
            await self.reconcile_investigation(investigation_id)
        except Exception:
            logger.exception(
                "post_failure_reconciliation_error",
                investigation_id=str(investigation_id),
            )

    async def reconcile_inflight_approvals(self) -> int:
        """Reconcile any stuck resolving approvals or running investigations on startup.

        Never runs against an investigation that has an active shielded task in this process.
        """
        async with self._db_manager.session() as session:
            inv_repo = SQLInvestigationRepository(session)
            resolving = await SQLApprovalRepository(session).list_by_status("resolving", limit=200)
            running = await inv_repo.list_by_status("running", limit=200)
            failed_retryable = await inv_repo.list_by_status("failed_retryable", limit=200)

        target_ids: list[UUID] = []
        seen: set[UUID] = set()
        for ap in resolving:
            if ap.investigation_id not in seen:
                seen.add(ap.investigation_id)
                target_ids.append(ap.investigation_id)
        for inv in (*running, *failed_retryable):
            if inv.investigation_id not in seen:
                seen.add(inv.investigation_id)
                target_ids.append(inv.investigation_id)

        reconciled = 0
        for inv_id in target_ids:
            active_task = self._active_inv_tasks.get(inv_id)
            if (active_task is not None and not active_task.done()) or self._runner.has_active_task(
                inv_id
            ):
                continue
            if await self.reconcile_investigation(inv_id):
                reconciled += 1

        if reconciled:
            logger.info("hitl_startup_reconciliation_completed", reconciled_count=reconciled)
        return reconciled

    async def reconcile_investigation(self, investigation_id: UUID) -> bool:
        """Deterministically reconcile a single investigation against checkpoints.db."""
        snap = await self._runner.get_checkpoint_snapshot(investigation_id)
        snap_values: dict[str, Any] = dict(getattr(snap, "values", {}) or {}) if snap else {}
        snap_interrupts = tuple(getattr(snap, "interrupts", ()) or ()) if snap else ()
        snap_next = tuple(getattr(snap, "next", ()) or ()) if snap else ()

        active_int_id: str | None = None
        active_int_payload: InterruptPayload | None = None
        if snap_interrupts:
            first_int = snap_interrupts[0]
            raw_id = getattr(first_int, "id", None)
            active_int_id = str(raw_id).strip() if raw_id is not None else ""
            if not active_int_id:
                raise SentinelError(
                    "LangGraph checkpoint interrupt is missing a stable interrupt ID.",
                    error_code="ERR_MISSING_INTERRUPT_ID",
                    details={"investigation_id": str(investigation_id)},
                )
            active_int_payload = InterruptPayload.model_validate(first_int.value)

        async with self._db_manager.immediate_transaction() as session:
            inv_repo = SQLInvestigationRepository(session)
            approval_repo = SQLApprovalRepository(session)
            audit_repo = SQLAuditRepository(session)

            inv = await inv_repo.get_by_id(investigation_id)
            if inv is None:
                return False

            active_approval = await approval_repo.get_active_for_investigation(investigation_id)

            # --- Crash Windows A, B1, B2, B3: stuck approval in 'resolving' ---
            if active_approval is not None and active_approval.status == "resolving":
                # Window A: Interrupt still unconsumed in checkpoints.db -> reset to pending
                if active_int_id and active_int_id == active_approval.checkpoint_interrupt_id:
                    await approval_repo.reset_to_pending(active_approval.approval_id)
                    if inv.status != "awaiting_approval":
                        await inv_repo.update(
                            inv.model_copy(
                                update={
                                    "status": "awaiting_approval",
                                    "active_approval_id": active_approval.approval_id,
                                }
                            )
                        )
                    logger.info(
                        "reconciled_crash_window_a",
                        investigation_id=str(investigation_id),
                        approval_id=str(active_approval.approval_id),
                    )
                    return True

                # Windows B1 / B2 / B3: LangGraph already advanced past active_approval's interrupt
                resolved_at = datetime.now(UTC)
                final_report: FinalInvestigationReport | None = snap_values.get("final_report")
                if active_int_id and active_int_payload is not None:
                    b_next_status: InvestigationStatus = "awaiting_approval"
                elif not snap_next and final_report is not None:
                    b_next_status = "completed"
                else:
                    b_next_status = "failed_retryable"

                updated_state = self._compute_resolved_updated_state(
                    claimed_approval=active_approval,
                    state=snap_values,
                    next_status=b_next_status,
                )
                resolved_ap = await approval_repo.mark_resolved(
                    approval_id=active_approval.approval_id,
                    updated_state=updated_state,
                    resolved_at=resolved_at,
                )
                already_audited = await audit_repo.has_event_for_approval(
                    investigation_id=investigation_id,
                    approval_id=resolved_ap.approval_id,
                    event_type="analyst_decision_recorded",
                )
                if not already_audited:
                    stage = (
                        "remediation_approval"
                        if resolved_ap.gate_type == "remediation"
                        else "verdict_approval"
                    )
                    await audit_repo.append_event(
                        investigation_id=investigation_id,
                        event_type="analyst_decision_recorded",
                        stage_name=stage,
                        actor_id=resolved_ap.analyst_id or "unknown",
                        payload={
                            "approval_id": str(resolved_ap.approval_id),
                            "gate_type": resolved_ap.gate_type,
                            "actor_role": resolved_ap.analyst_role,
                            "decision": resolved_ap.decision,
                            "decided_at": (
                                resolved_ap.decided_at.isoformat()
                                if resolved_ap.decided_at
                                else resolved_at.isoformat()
                            ),
                            "resolved_at": resolved_at.isoformat(),
                            "idempotency_key": resolved_ap.idempotency_key,
                            "comments": resolved_ap.analyst_notes,
                            "previous_state": resolved_ap.previous_state,
                            "updated_state": updated_state,
                            "reconciled": True,
                        },
                    )

                if active_int_id and active_int_payload is not None:
                    # Window B1: Sync newly reached Gate 2 pending approval
                    next_prev = build_pause_previous_state(active_int_payload, snap_values)
                    next_ap = await approval_repo.create_pending(
                        ApprovalRecord(
                            investigation_id=investigation_id,
                            gate_type=active_int_payload.gate_type,
                            checkpoint_interrupt_id=active_int_id,
                            status="pending",
                            proposed_payload=active_int_payload,
                            previous_state=next_prev,
                            previous_verdict=active_int_payload.proposed_verdict,
                            previous_severity=active_int_payload.proposed_severity,
                        )
                    )
                    await inv_repo.update(
                        build_paused_investigation_record(
                            inv,
                            state=snap_values,
                            payload=active_int_payload,
                            approval=next_ap,
                        )
                    )
                    if not await audit_repo.has_event_for_approval(
                        investigation_id=investigation_id,
                        approval_id=next_ap.approval_id,
                        event_type="approval_required",
                    ):
                        await audit_repo.append_event(
                            investigation_id=investigation_id,
                            event_type="approval_required",
                            stage_name="remediation_approval"
                            if active_int_payload.gate_type == "remediation"
                            else "verdict_approval",
                            actor_id="system",
                            payload={
                                "approval_id": str(next_ap.approval_id),
                                "gate_type": active_int_payload.gate_type,
                                "checkpoint_interrupt_id": active_int_id,
                                "reason_for_pause": active_int_payload.reason_for_pause,
                                "previous_state": {"status": "running"},
                                "updated_state": next_prev,
                                "reconciled": True,
                            },
                        )
                    logger.info(
                        "reconciled_crash_window_b1",
                        investigation_id=str(investigation_id),
                        resolved_approval_id=str(resolved_ap.approval_id),
                        next_approval_id=str(next_ap.approval_id),
                    )
                    return True

                if not snap_next and final_report is not None:
                    # Window B2: Sync completed investigation
                    await inv_repo.update(
                        build_completed_investigation_record(
                            inv,
                            state=snap_values,
                            report=final_report,
                        )
                    )
                    if not await audit_repo.has_event_since_last_start(
                        investigation_id=investigation_id,
                        event_type="investigation_completed",
                    ):
                        await audit_repo.append_event(
                            investigation_id=investigation_id,
                            event_type="investigation_completed",
                            stage_name="finalize_report",
                            actor_id="system",
                            payload={
                                "verdict": final_report.verdict,
                                "severity": final_report.severity,
                                "remediation_approval_status": (
                                    final_report.remediation_approval_status
                                ),
                                "reconciled": True,
                            },
                        )
                    logger.info(
                        "reconciled_crash_window_b2",
                        investigation_id=str(investigation_id),
                    )
                    return True

                # Window B3: Downstream stage crashed after Gate 1 consumed
                await inv_repo.update(
                    inv.model_copy(
                        update={
                            "status": "failed_retryable",
                            "active_approval_id": None,
                            "error_code": "ERR_INTERRUPTED_EXECUTION",
                            "completed_at": resolved_at,
                        }
                    )
                )
                if not await audit_repo.has_event_since_last_start(
                    investigation_id=investigation_id,
                    event_type="investigation_failed",
                ):
                    await audit_repo.append_event(
                        investigation_id=investigation_id,
                        event_type="investigation_failed",
                        stage_name="orchestration",
                        actor_id="system",
                        payload={
                            "error_code": "ERR_INTERRUPTED_EXECUTION",
                            "reconciled": True,
                        },
                    )
                logger.info(
                    "reconciled_crash_window_b3",
                    investigation_id=str(investigation_id),
                )
                return True

            # --- Crash Windows C & D: stuck 'running' OR 'failed_retryable' with interrupt ---
            if inv.status in {"running", "failed_retryable"}:
                if active_int_id and active_int_payload is not None:
                    existing_for_int = await approval_repo.get_by_checkpoint_interrupt_id(
                        active_int_id
                    )
                    if existing_for_int is not None and existing_for_int.status == "resolved":
                        return False

                    # Window C: Checkpoint has unpersisted interrupt -> hydrate pending approval
                    prior_status = inv.status
                    prev_state = build_pause_previous_state(active_int_payload, snap_values)
                    created_ap = await approval_repo.create_pending(
                        ApprovalRecord(
                            investigation_id=investigation_id,
                            gate_type=active_int_payload.gate_type,
                            checkpoint_interrupt_id=active_int_id,
                            status="pending",
                            proposed_payload=active_int_payload,
                            previous_state=prev_state,
                            previous_verdict=active_int_payload.proposed_verdict,
                            previous_severity=active_int_payload.proposed_severity,
                        )
                    )
                    await inv_repo.update(
                        build_paused_investigation_record(
                            inv,
                            state=snap_values,
                            payload=active_int_payload,
                            approval=created_ap,
                        )
                    )
                    if not await audit_repo.has_event_for_approval(
                        investigation_id=investigation_id,
                        approval_id=created_ap.approval_id,
                        event_type="approval_required",
                    ):
                        await audit_repo.append_event(
                            investigation_id=investigation_id,
                            event_type="approval_required",
                            stage_name="remediation_approval"
                            if active_int_payload.gate_type == "remediation"
                            else "verdict_approval",
                            actor_id="system",
                            payload={
                                "approval_id": str(created_ap.approval_id),
                                "gate_type": active_int_payload.gate_type,
                                "checkpoint_interrupt_id": active_int_id,
                                "reason_for_pause": active_int_payload.reason_for_pause,
                                "previous_state": {"status": prior_status},
                                "updated_state": prev_state,
                                "reconciled": True,
                            },
                        )
                    logger.info(
                        "reconciled_crash_window_c",
                        investigation_id=str(investigation_id),
                        approval_id=str(created_ap.approval_id),
                        prior_status=prior_status,
                    )
                    return True

                if inv.status == "failed_retryable":
                    # No persisted interrupt checkpoint; keep normal failed_retryable intact
                    return False

                final_report = snap_values.get("final_report")
                if not snap_next and final_report is not None:
                    await inv_repo.update(
                        build_completed_investigation_record(
                            inv,
                            state=snap_values,
                            report=final_report,
                        )
                    )
                    if not await audit_repo.has_event_since_last_start(
                        investigation_id=investigation_id,
                        event_type="investigation_completed",
                    ):
                        await audit_repo.append_event(
                            investigation_id=investigation_id,
                            event_type="investigation_completed",
                            stage_name="verify_and_report",
                            actor_id="system",
                            payload={
                                "verdict": final_report.verdict,
                                "severity": final_report.severity,
                                "reconciled": True,
                            },
                        )
                    return True

                # Window D: Crashed mid-execution with no interrupt or final report
                await inv_repo.update(
                    inv.model_copy(
                        update={
                            "status": "failed_retryable",
                            "error_code": "ERR_INTERRUPTED_EXECUTION",
                            "completed_at": datetime.now(UTC),
                        }
                    )
                )
                if not await audit_repo.has_event_since_last_start(
                    investigation_id=investigation_id,
                    event_type="investigation_failed",
                ):
                    await audit_repo.append_event(
                        investigation_id=investigation_id,
                        event_type="investigation_failed",
                        stage_name="orchestration",
                        actor_id="system",
                        payload={
                            "error_code": "ERR_INTERRUPTED_EXECUTION",
                            "reconciled": True,
                        },
                    )
                logger.info(
                    "reconciled_crash_window_d",
                    investigation_id=str(investigation_id),
                )
                return True

        return False
