"""Phase 0 unit tests for pure domain schemas, exceptions, and ports."""

from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from sentinel_ai.domain.exceptions import (
    AuditIntegrityError,
    AuthenticationError,
    AuthorizationError,
    InvalidStateTransitionError,
    PayloadTooLargeError,
    PrivateIOCBlockedError,
    SSRFViolationError,
)
from sentinel_ai.domain.ports import AuthContext, Role
from sentinel_ai.domain.schemas import (
    ActionStep,
    BudgetUsage,
    CVECorrelation,
    MitreMapping,
    RawAlertEnvelope,
    ThreatAnalysisOutput,
    TriageOutput,
)


@pytest.mark.unit
def test_raw_alert_envelope_accepts_v1_sources_and_rejects_deferred_splunk() -> None:
    for src in ("canonical", "elastic_ecs", "ms_sentinel"):
        env = RawAlertEnvelope(
            source_system=src,  # type: ignore[arg-type]
            external_alert_id="ALT-1",
            payload={"title": "Test"},
        )
        assert env.source_system == src

    # Splunk CIM is explicitly deferred to v2
    with pytest.raises(ValidationError):
        RawAlertEnvelope(
            source_system="splunk_cim",  # type: ignore[arg-type]
            external_alert_id="ALT-2",
            payload={"title": "Test"},
        )


@pytest.mark.unit
def test_agent_output_schemas_enforce_strict_patterns_and_bounds() -> None:
    triage = TriageOutput(
        alert_category="c2_beaconing",
        initial_severity="high",
        false_positive_likelihood=0.1,
        fast_path_close=False,
        investigation_hypotheses=["Outbound C2 beacon from workstation"],
        rationale="Suspicious periodic HTTPS calls to known malicious host.",
    )
    assert triage.alert_category == "c2_beaconing"

    with pytest.raises(ValidationError):
        MitreMapping(
            technique_id="INVALID-ID",
            technique_name="Bad",
            tactic="execution",
            confidence=0.8,
            rag_chunk_id="chunk-1",
        )

    valid_mitre = MitreMapping(
        technique_id="T1059.001",
        technique_name="PowerShell",
        tactic="execution",
        confidence=0.92,
        evidence_refs=["ioc_ipv4_abc123"],
        rag_chunk_id="mitre:T1059.001:0",
    )
    valid_cve = CVECorrelation(
        cve_id="CVE-2024-3094",
        is_kev=False,
        cvss_score=10.0,
        relevance="Referenced in alert telemetry",
        rag_chunk_id="vuln:CVE-2024-3094:0",
    )
    analysis = ThreatAnalysisOutput(
        verdict="true_positive",
        severity="high",
        confidence=0.88,
        executive_summary="Confirmed malicious PowerShell beacon.",
        mitre_mappings=[valid_mitre],
        cve_correlations=[valid_cve],
        cited_ioc_ids=["ioc_ipv4_abc123"],
    )
    assert analysis.mitre_mappings[0].technique_id == "T1059.001"

    with pytest.raises(ValidationError):
        CVECorrelation(cve_id="CVE-BAD", relevance="Invalid ID")


@pytest.mark.unit
def test_action_step_enforces_human_approval_in_v1() -> None:
    step = ActionStep(priority=1, action="Isolate host via EDR", target="wks-104")
    assert step.requires_human_approval is True

    with pytest.raises(ValidationError):
        ActionStep(
            priority=1,
            action="Auto block",
            target="wks-104",
            requires_human_approval=False,  # type: ignore[arg-type]
        )


@pytest.mark.unit
def test_budget_usage_and_exception_http_mappings() -> None:
    usage = BudgetUsage(prompt_tokens=1200, completion_tokens=350, elapsed_ms=1400, llm_calls=2)
    assert usage.total_tokens == 1550

    assert AuthenticationError("no key").http_status == 401
    assert AuthorizationError("forbidden").http_status == 403
    assert InvalidStateTransitionError("not paused").http_status == 409
    assert PayloadTooLargeError("too big").http_status == 413
    assert PrivateIOCBlockedError("private").error_code == "ERR_PRIVATE_IOC"
    assert SSRFViolationError("ssrf").error_code == "ERR_SSRF_VIOLATION"
    assert AuditIntegrityError("tampered").error_code == "ERR_AUDIT_INTEGRITY"

    ctx = AuthContext(principal_id=str(uuid4()), role=Role.SOC_ANALYST)
    assert ctx.role == Role.SOC_ANALYST
