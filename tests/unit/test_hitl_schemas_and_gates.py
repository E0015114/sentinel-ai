"""Phase 5 unit tests for HITL approval schemas, digest determinism, and risk-gate rules."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from sentinel_ai.api.schemas import RemediationApprovalRequest, VerdictApprovalRequest
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.schemas.approval import AnalystDecision, RemediationDecision
from sentinel_ai.domain.schemas.investigation import (
    ActionStep,
    AllowlistConflict,
    RemediationPlanOutput,
    ThreatAnalysisOutput,
)
from sentinel_ai.domain.schemas.mcp import SocContextResult
from sentinel_ai.domain.schemas.remediation import compute_remediation_digest
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.orchestration.nodes.hitl_gates import (
    resolve_effective_verdict_severity,
    should_pause_for_verdict,
)
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.security.redactor import Redactor


def _make_runtime(*, hitl_enabled: bool = True, policy: str = "risk_gated") -> InvestigationRuntime:
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_hitl_enabled=hitl_enabled,
        sentinel_hitl_policy=policy,  # type: ignore[arg-type]
    )
    return InvestigationRuntime(
        settings=settings,
        llm_runner=None,  # type: ignore[arg-type]
        ti_client=None,  # type: ignore[arg-type]
        soc_client=None,  # type: ignore[arg-type]
        redactor=Redactor(),
        budget_tracker=BudgetTracker(),
        hitl_enabled=hitl_enabled,
        hitl_policy=settings.sentinel_hitl_policy,
    )


def _make_analysis(
    *,
    verdict: str = "true_positive",
    severity: str = "medium",
    confidence: float = 0.85,
    conflicting: list[str] | None = None,
) -> ThreatAnalysisOutput:
    return ThreatAnalysisOutput(
        verdict=verdict,  # type: ignore[arg-type]
        severity=severity,  # type: ignore[arg-type]
        confidence=confidence,
        executive_summary="Synthetic threat analysis for unit testing.",
        conflicting_signals=conflicting or [],
    )


@pytest.mark.unit
def test_api_request_dtos_forbid_spoofed_identity_and_enforce_rules() -> None:
    # Spoofed analyst_id / analyst_role must be rejected by extra="forbid"
    with pytest.raises(ValidationError):
        VerdictApprovalRequest.model_validate(
            {
                "decision": "approve",
                "analyst_id": "spoofed-lead",
                "analyst_role": "soc_lead",
            }
        )

    with pytest.raises(ValidationError):
        RemediationApprovalRequest.model_validate(
            {
                "decision": "approve",
                "analyst_id": "spoofed-admin",
            }
        )

    # Override requires comments and at least one override field
    with pytest.raises(ValidationError):
        VerdictApprovalRequest(decision="override_verdict", comments="no fields")
    with pytest.raises(ValidationError):
        VerdictApprovalRequest(decision="override_verdict", override_severity="low")

    # Reject remediation requires rationale comments; edit requires edited_remediation + comments
    with pytest.raises(ValidationError):
        RemediationApprovalRequest(decision="reject")
    with pytest.raises(ValidationError):
        RemediationApprovalRequest(decision="edit", comments="missing plan")

    # Server-constructed decision models enforce the same invariants
    dec = AnalystDecision(
        decision="reject_as_fp",
        analyst_id="analyst-1",
        analyst_role="soc_analyst",
        analyst_notes="Confirmed authorized pentest.",
    )
    assert dec.override_verdict == "false_positive"

    plan = RemediationPlanOutput(
        containment_steps=[
            ActionStep(priority=1, action="Isolate host", target="[INTERNAL_HOST_1]")
        ]
    )
    rem_dec = RemediationDecision(
        decision="edit",
        analyst_id="lead-1",
        analyst_role="soc_lead",
        edited_remediation=plan,
        analyst_notes="Scoped isolation target.",
    )
    assert rem_dec.edited_remediation is not None
    assert rem_dec.edited_remediation.containment_steps[0].requires_human_approval is True
    assert len(compute_remediation_digest(plan)) == 64
    assert compute_remediation_digest(plan) == compute_remediation_digest(plan)


@pytest.mark.unit
def test_should_pause_for_verdict_risk_gate_matrix() -> None:
    rt = _make_runtime(hitl_enabled=True, policy="risk_gated")

    # Medium, confident, no conflicts, non-crown-jewel -> no pause
    state_ok: InvestigationState = {
        "threat_analysis": _make_analysis(severity="medium", confidence=0.85)
    }
    assert should_pause_for_verdict(state_ok, rt) == (False, None)

    # High / Critical -> pause
    paused, reason = should_pause_for_verdict(
        {"threat_analysis": _make_analysis(severity="high")}, rt
    )
    assert paused is True and reason is not None and "high" in reason

    # Low confidence -> pause
    paused, _ = should_pause_for_verdict(
        {"threat_analysis": _make_analysis(confidence=0.55)}, rt
    )
    assert paused is True

    # Suspicious escalation -> pause
    paused, _ = should_pause_for_verdict(
        {"threat_analysis": _make_analysis(verdict="suspicious_needs_escalation")}, rt
    )
    assert paused is True

    # Allowlist conflict -> pause
    paused, _ = should_pause_for_verdict(
        {
            "threat_analysis": _make_analysis(),
            "allowlist_conflicts": [
                AllowlistConflict(rule_id="r1", reason="conflict", field_source="cmdline")
            ],
        },
        rt,
    )
    assert paused is True

    # Crown jewel asset -> pause
    paused, _ = should_pause_for_verdict(
        {
            "threat_analysis": _make_analysis(),
            "soc_context": SocContextResult(asset_criticality="crown_jewel"),
        },
        rt,
    )
    assert paused is True

    # Prompt injection detected -> pause
    paused, _ = should_pause_for_verdict(
        {"threat_analysis": _make_analysis(), "prompt_injection_detected": True}, rt
    )
    assert paused is True

    # Already decided (repair retry pass) -> do NOT re-interrupt
    existing_dec = AnalystDecision(
        decision="override_verdict",
        analyst_id="lead-1",
        analyst_role="soc_lead",
        override_severity="critical",
        analyst_notes="Escalated after triage review.",
    )
    assert should_pause_for_verdict(
        {
            "threat_analysis": _make_analysis(severity="high"),
            "verdict_decision": existing_dec,
        },
        rt,
    ) == (False, None)

    # Original ThreatAnalysisOutput remains immutable when resolving effective verdict/severity
    orig = _make_analysis(verdict="true_positive", severity="high")
    eff_v, eff_s = resolve_effective_verdict_severity(orig, existing_dec)
    assert (eff_v, eff_s) == ("true_positive", "critical")
    assert orig.severity == "high"
