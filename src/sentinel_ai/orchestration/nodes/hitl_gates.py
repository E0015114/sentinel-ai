"""Phase 5 Human-in-the-Loop (HITL) LangGraph interrupt() gates and report finalization.

Design invariants:
- `verdict_approval` and `remediation_approval` are strictly pure and side-effect-free
  before `interrupt()` so LangGraph's node re-execution on `Command(resume=...)` never
  duplicates LLM calls, MCP calls, DB writes, or audit events.
- `state["threat_analysis"]` (original LLM assessment) is NEVER mutated on analyst
  override/rejection; authoritative outcomes live in `effective_verdict` /
  `effective_severity` / `verdict_decision`.
- Rejected remediation drafts are preserved verbatim in `rejected_remediation_draft`
  alongside their SHA-256 digest while active `remediation_plan` is cleared to None.
- All remediation actions remain inert drafts (`requires_human_approval=True`).
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any, Literal
from uuid import UUID

from langgraph.types import interrupt

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.schemas.approval import (
    AnalystDecision,
    InterruptPayload,
    RemediationApprovalStatus,
    RemediationDecision,
)
from sentinel_ai.domain.schemas.investigation import (
    InvestigationSeverity,
    ThreatAnalysisOutput,
    VerdictType,
)
from sentinel_ai.domain.schemas.remediation import (
    RemediationPlanOutput,
    compute_remediation_digest,
)
from sentinel_ai.orchestration.nodes.verify_report import (
    finalize_and_render_report,
    remediation_has_drafts,
)
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.security.redactor import Redactor

logger = get_logger(__name__)


def resolve_effective_verdict_severity(
    analysis: ThreatAnalysisOutput,
    decision: AnalystDecision | None,
) -> tuple[VerdictType, InvestigationSeverity]:
    """Derive authoritative verdict and severity without mutating original ThreatAnalysisOutput."""
    if decision is None or decision.decision == "approve":
        return analysis.verdict, analysis.severity
    if decision.decision == "reject_as_fp":
        return "false_positive", decision.override_severity or "low"
    return (
        decision.override_verdict or analysis.verdict,
        decision.override_severity or analysis.severity,
    )


def should_pause_for_verdict(
    state: InvestigationState,
    runtime: InvestigationRuntime,
) -> tuple[bool, str | None]:
    """Deterministically decide whether Gate 1 (verdict approval) must pause."""
    if not runtime.hitl_enabled:
        return False, None

    analysis = state.get("threat_analysis")
    if analysis is None:
        return False, None

    # Do not re-interrupt if Gate 1 was already decided before a Stage 5 citation repair retry
    if state.get("verdict_decision") is not None:
        return False, None

    if runtime.hitl_policy == "always":
        return True, "HITL policy is configured to require verdict approval for all investigations."

    reasons: list[str] = []
    if analysis.severity in {"high", "critical"}:
        reasons.append(f"proposed severity is '{analysis.severity}'")

    threshold = runtime.settings.sentinel_hitl_confidence_threshold
    if analysis.confidence < threshold:
        reasons.append(
            f"model confidence ({analysis.confidence:.2f}) is below threshold ({threshold:.2f})"
        )

    if analysis.verdict == "suspicious_needs_escalation":
        reasons.append("proposed verdict is 'suspicious_needs_escalation'")

    if analysis.conflicting_signals or state.get("allowlist_conflicts"):
        reasons.append("conflicting analytical or allowlist signals detected")

    soc_context = state.get("soc_context")
    if (
        soc_context is not None
        and soc_context.asset_criticality == "crown_jewel"
        and not (analysis.verdict == "false_positive" and analysis.confidence >= 0.85)
    ):
        reasons.append("affected asset is classified as 'crown_jewel'")

    if state.get("prompt_injection_detected", False):
        reasons.append("prompt-injection telemetry markers were observed in alert fields")

    if not reasons:
        return False, None

    return True, "Verdict approval required: " + "; ".join(reasons) + "."


def _scrub_str(text: str) -> str:
    scrubbed, _ = Redactor.scrub_secrets_only(text)
    return scrubbed


def _scrub_value(value: Any) -> Any:
    """Recursively scrub secret patterns from strings, lists, and dicts."""
    if isinstance(value, str):
        return _scrub_str(value)
    if isinstance(value, list):
        return [_scrub_value(item) for item in value]
    if isinstance(value, dict):
        return {str(k): _scrub_value(v) for k, v in value.items()}
    return value


def scrub_remediation_secrets(plan: RemediationPlanOutput) -> RemediationPlanOutput:
    """Permanently scrub secret patterns from every text field in a draft RemediationPlanOutput."""
    return plan.model_copy(
        update={
            "containment_steps": [
                step.model_copy(
                    update={
                        "action": _scrub_str(step.action),
                        "target": _scrub_str(step.target),
                        "rollback_notes": _scrub_str(step.rollback_notes),
                        "source_chunk_id": (
                            _scrub_str(step.source_chunk_id)
                            if step.source_chunk_id is not None
                            else None
                        ),
                    }
                )
                for step in plan.containment_steps
            ],
            "eradication_recovery_steps": [
                step.model_copy(
                    update={
                        "action": _scrub_str(step.action),
                        "target": _scrub_str(step.target),
                        "rollback_notes": _scrub_str(step.rollback_notes),
                        "source_chunk_id": (
                            _scrub_str(step.source_chunk_id)
                            if step.source_chunk_id is not None
                            else None
                        ),
                    }
                )
                for step in plan.eradication_recovery_steps
            ],
            "sigma_rules": [
                draft.model_copy(
                    update={
                        "title": _scrub_str(draft.title),
                        "rule_body": _scrub_str(draft.rule_body),
                        "mitre_technique_ids": [_scrub_str(t) for t in draft.mitre_technique_ids],
                        "tuning_notes": _scrub_str(draft.tuning_notes),
                    }
                )
                for draft in plan.sigma_rules
            ],
            "escalation_notes": _scrub_str(plan.escalation_notes),
        }
    )


def build_verdict_interrupt_payload(
    state: InvestigationState,
    *,
    reason_for_pause: str,
) -> InterruptPayload:
    """Build a pure, secret-scrubbed, JSON-serializable Gate 1 InterruptPayload."""
    analysis = state["threat_analysis"]
    assert analysis is not None
    inv_id = UUID(state["investigation_id"])

    supporting: list[dict[str, Any]] = []
    for claim in analysis.observed_evidence[:6]:
        supporting.append(
            _scrub_value(
                {
                    "type": "observed_evidence",
                    "statement": claim.statement[:400],
                    "evidence_refs": list(claim.evidence_refs),
                }
            )
        )
    for ioc in state.get("ioc_enrichments", [])[:8]:
        supporting.append(
            _scrub_value(
                {
                    "type": "ioc_enrichment",
                    "ioc_id": ioc.ioc_id,
                    "ioc_type": ioc.ioc_type,
                    "defanged_value": ioc.defanged_value,
                    "verdict": ioc.verdict,
                    "risk_score": ioc.risk_score,
                    "is_mock": ioc.is_mock,
                }
            )
        )
    soc = state.get("soc_context")
    if soc is not None:
        supporting.append(
            _scrub_value(
                {
                    "type": "soc_context",
                    "asset_criticality": soc.asset_criticality,
                    "recent_alert_count_24h": soc.recent_alert_count_24h,
                }
            )
        )

    summary_clean = _scrub_str(analysis.executive_summary)
    warnings_clean = [_scrub_str(w) for w in list(state.get("warnings", []))[:10]]
    reason_clean = _scrub_str(reason_for_pause)
    return InterruptPayload(
        investigation_id=inv_id,
        gate_type="verdict",
        proposed_verdict=analysis.verdict,
        proposed_severity=analysis.severity,
        confidence=analysis.confidence,
        mitre_ids=[_scrub_str(m.technique_id) for m in analysis.mitre_mappings],
        key_evidence_summary=summary_clean[:2000],
        supporting_evidence=supporting,
        warnings=warnings_clean,
        reason_for_pause=reason_clean[:500],
    )


def build_remediation_interrupt_payload(state: InvestigationState) -> InterruptPayload:
    """Build a pure, verified, secret-scrubbed Gate 2 InterruptPayload for draft review."""
    analysis = state["threat_analysis"]
    remediation = state.get("remediation_plan")
    assert analysis is not None
    assert remediation is not None

    inv_id = UUID(state["investigation_id"])
    eff_verdict = state.get("effective_verdict") or analysis.verdict
    eff_severity = state.get("effective_severity") or analysis.severity
    verification = state.get("verification_result")
    ver_status: Literal["verified", "degraded"] = (
        "verified"
        if verification is None or verification.status == "verified"
        else "degraded"
    )
    summary_clean = _scrub_str(analysis.executive_summary)
    remediation_clean = scrub_remediation_secrets(remediation)
    warnings_clean = [_scrub_str(w) for w in list(state.get("warnings", []))[:10]]
    reason_clean = _scrub_str(
        "Verified draft remediation steps and detection rules require authorized analyst "
        "approval before finalization (draft-only; never auto-executed)."
    )

    return InterruptPayload(
        investigation_id=inv_id,
        gate_type="remediation",
        proposed_verdict=eff_verdict,
        proposed_severity=eff_severity,
        confidence=analysis.confidence,
        mitre_ids=[_scrub_str(m.technique_id) for m in analysis.mitre_mappings],
        key_evidence_summary=summary_clean[:2000],
        proposed_remediation=remediation_clean,
        proposed_remediation_digest=compute_remediation_digest(remediation_clean),
        verification_status=ver_status,
        warnings=warnings_clean,
        reason_for_pause=reason_clean[:500],
    )


def make_verdict_approval_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Gate 1 LangGraph node: pure before interrupt(), immutable model assessment."""

    async def verdict_approval_node(state: InvestigationState) -> InvestigationState:
        analysis = state.get("threat_analysis")
        if analysis is None:
            return {}

        existing_decision = state.get("verdict_decision")
        if existing_decision is not None:
            eff_verdict, eff_severity = resolve_effective_verdict_severity(
                analysis,
                existing_decision,
            )
            return {
                "hitl_required": True,
                "effective_verdict": eff_verdict,
                "effective_severity": eff_severity,
            }

        should_pause, reason = should_pause_for_verdict(state, runtime)
        if not should_pause or reason is None:
            return {
                "hitl_required": bool(state.get("hitl_required", False)),
                "effective_verdict": analysis.verdict,
                "effective_severity": analysis.severity,
            }

        payload = build_verdict_interrupt_payload(state, reason_for_pause=reason)
        # Pure interrupt call: suspends execution until ApprovalService resumes via Command(resume=)
        raw_decision = interrupt(payload.model_dump(mode="json"))
        decision = AnalystDecision.model_validate(raw_decision)
        eff_verdict, eff_severity = resolve_effective_verdict_severity(analysis, decision)

        logger.info(
            "hitl_verdict_resumed",
            stage="verdict_approval",
            decision=decision.decision,
            analyst_id=decision.analyst_id,
            analyst_role=decision.analyst_role,
            original_verdict=analysis.verdict,
            effective_verdict=eff_verdict,
            original_severity=analysis.severity,
            effective_severity=eff_severity,
        )

        # Preserve state["threat_analysis"] immutably; store authoritative outcome separately
        return {
            "hitl_required": True,
            "verdict_decision": decision,
            "effective_verdict": eff_verdict,
            "effective_severity": eff_severity,
            "status": "running",
        }

    return verdict_approval_node


def make_remediation_approval_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Gate 2 LangGraph node: draft remediation approval (approve / reject / edit)."""

    async def remediation_approval_node(state: InvestigationState) -> InvestigationState:
        remediation = state.get("remediation_plan")
        if not runtime.hitl_enabled or not remediation_has_drafts(remediation):
            return {}

        assert remediation is not None
        payload = build_remediation_interrupt_payload(state)
        clean_remediation = payload.proposed_remediation or scrub_remediation_secrets(remediation)
        proposed_digest = payload.proposed_remediation_digest or compute_remediation_digest(
            clean_remediation
        )

        # Pure interrupt call: suspends execution until ApprovalService resumes via Command(resume=)
        raw_decision = interrupt(payload.model_dump(mode="json"))
        decision = RemediationDecision.model_validate(raw_decision)

        warnings: list[str] = []
        approval_status: RemediationApprovalStatus
        if decision.decision == "approve":
            final_plan = clean_remediation
            approval_status = "approved_draft"
            rejected_draft = None
            rejected_digest = None
        elif decision.decision == "edit":
            assert decision.edited_remediation is not None
            final_plan = scrub_remediation_secrets(decision.edited_remediation)
            approval_status = "edited_draft"
            rejected_draft = None
            rejected_digest = None
        else:
            # Rejected: clear active remediation_plan while preserving complete scrubbed draft
            final_plan = None
            approval_status = "rejected"
            rejected_draft = clean_remediation
            rejected_digest = proposed_digest
            warnings.append(
                f"Draft remediation plan (sha256={proposed_digest[:12]}...) was rejected by "
                f"analyst '{decision.analyst_id}' and cleared from active recommendations."
            )

        logger.info(
            "hitl_remediation_resumed",
            stage="remediation_approval",
            decision=decision.decision,
            analyst_id=decision.analyst_id,
            analyst_role=decision.analyst_role,
            remediation_approval_status=approval_status,
            draft_digest=proposed_digest,
        )

        return {
            "hitl_required": True,
            "remediation_plan": final_plan,
            "remediation_decision": decision,
            "remediation_approval_status": approval_status,
            "rejected_remediation_draft": rejected_draft,
            "rejected_remediation_digest": rejected_digest,
            "warnings": warnings,
            "status": "running",
        }

    return remediation_approval_node


def make_finalize_report_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build deterministic post-Gate-2 final report compiler (0 LLM calls)."""

    async def finalize_report_node(state: InvestigationState) -> InvestigationState:
        report = state.get("final_report")
        if report is None:
            return {"status": "completed"}

        alert = state["canonical_alert"]
        analysis = state.get("threat_analysis")
        verdict_decision = state.get("verdict_decision")
        remediation_decision = state.get("remediation_decision")
        eff_verdict = state.get("effective_verdict") or report.verdict
        eff_severity = state.get("effective_severity") or report.severity
        rem_status = state.get("remediation_approval_status", "not_required")
        rejected_digest = state.get("rejected_remediation_digest")
        warnings = list(state.get("warnings", []))

        overridden = bool(
            analysis is not None
            and verdict_decision is not None
            and (
                eff_verdict != analysis.verdict
                or eff_severity != analysis.severity
                or verdict_decision.decision in {"override_verdict", "reject_as_fp"}
            )
        )

        updated_report = report.model_copy(
            update={
                "verdict": eff_verdict,
                "severity": eff_severity,
                "original_model_verdict": (
                    analysis.verdict if analysis is not None else report.original_model_verdict
                ),
                "original_model_severity": (
                    analysis.severity if analysis is not None else report.original_model_severity
                ),
                "original_model_confidence": (
                    analysis.confidence
                    if analysis is not None
                    else report.original_model_confidence
                ),
                "verdict_overridden_by_analyst": overridden,
                "remediation_plan": state.get("remediation_plan"),
                "analyst_decision": verdict_decision,
                "remediation_decision": remediation_decision,
                "remediation_approval_status": rem_status,
                "rejected_remediation_digest": rejected_digest,
                "warnings": warnings,
            }
        )
        finalized = finalize_and_render_report(
            updated_report,
            alert_title=alert.title,
            runtime=runtime,
        )
        logger.info(
            "stage_completed",
            stage="finalize_report",
            verdict=finalized.verdict,
            severity=finalized.severity,
            remediation_approval_status=finalized.remediation_approval_status,
        )
        return {
            "final_report": finalized,
            "remediation_plan": finalized.remediation_plan,
            "status": "completed",
        }

    return finalize_report_node
