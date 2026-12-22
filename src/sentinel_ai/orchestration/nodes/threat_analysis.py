"""Stage 3 Reasoning-LLM Threat Analysis & MITRE ATT&CK attribution node."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import LLMBudgetExceededError, LLMProviderUnavailableError
from sentinel_ai.domain.schemas.investigation import (
    EvidenceClaim,
    InferredConclusion,
    InvestigationSeverity,
    ThreatAnalysisOutput,
    VerificationDiff,
)
from sentinel_ai.orchestration.prompts import build_threat_analysis_prompts
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.rag.query_builder import (
    build_threat_analysis_retrieval_tasks,
    retrieve_collections_safely,
)

logger = get_logger(__name__)


def _fallback_severity(state: InvestigationState) -> InvestigationSeverity:
    alert = state["canonical_alert"]
    soc = state.get("soc_context")
    if soc and soc.asset_criticality == "crown_jewel":
        return "high"
    if alert.source_severity in {"low", "medium", "high", "critical"}:
        return alert.source_severity
    return "medium"


def _build_degraded_analysis(
    state: InvestigationState,
    reason: str,
) -> ThreatAnalysisOutput:
    evidence_items = state.get("evidence_items", [])
    ioc_enrichments = state.get("ioc_enrichments", [])

    observed = [
        EvidenceClaim(statement=ev.summary[:600], evidence_refs=[ev.evidence_id])
        for ev in evidence_items[:6]
    ]
    inferred = [
        InferredConclusion(
            conclusion=(
                "Automated LLM threat correlation could not complete; alert requires manual "
                "Tier 2 analyst review based on collected deterministic telemetry."
            ),
            supporting_evidence_refs=[ev.evidence_id for ev in evidence_items[:3]],
            confidence=0.35,
            reasoning=reason[:600],
        )
    ]
    return ThreatAnalysisOutput(
        verdict="suspicious_needs_escalation",
        severity=_fallback_severity(state),
        confidence=0.35,
        executive_summary=(
            f"Degraded automated analysis for alert '{state['canonical_alert'].title}': "
            f"{reason} Deterministic alert telemetry, IOC lookups, and SOC context have been "
            "preserved for analyst escalation."
        )[:2500],
        observed_evidence=observed,
        inferred_conclusions=inferred,
        attack_timeline=[],
        mitre_mappings=[],
        cve_correlations=[],
        cited_ioc_ids=[item.ioc_id for item in ioc_enrichments],
        conflicting_signals=[
            f"{c.rule_id}: {c.reason}" for c in state.get("allowlist_conflicts", [])
        ],
        limitations=[reason],
        unresolved_questions=[
            "Manual Tier 2 review is required to confirm malicious behavior and MITRE mapping."
        ],
    )


def make_threat_analysis_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Stage 3 Reasoning-LLM Threat Analysis node bound to InvestigationRuntime."""

    async def threat_analysis_node(state: InvestigationState) -> InvestigationState:
        verification = state.get("verification_result")
        repair_diff: VerificationDiff | None = (
            verification.diff
            if verification is not None and verification.status == "retrying"
            else None
        )
        is_repair = repair_diff is not None

        logger.info(
            "stage_started",
            stage="threat_analysis",
            is_repair_pass=is_repair,
            ioc_enrichment_count=len(state.get("ioc_enrichments", [])),
            evidence_count=len(state.get("evidence_items", [])),
        )

        warnings: list[str] = []
        rag_chunks = list(state.get("rag_evidence", []))
        rag_degraded = bool(state.get("rag_degraded", False))
        rag_failed_collections = list(state.get("rag_failed_collections", []))
        rag_provenance = []

        if runtime.knowledge_retriever is not None and not is_repair:
            tasks = build_threat_analysis_retrieval_tasks(
                state["canonical_alert"],
                state.get("triage_result"),
                top_k=runtime.settings.sentinel_rag_top_k,
            )
            batch = await retrieve_collections_safely(
                runtime.knowledge_retriever,
                tasks,
                stage="threat_analysis",
            )
            rag_chunks = list(batch.chunks)
            rag_provenance = list(batch.provenance_records)
            if batch.degraded:
                rag_degraded = True
            for col in batch.failed_collections:
                if col not in rag_failed_collections:
                    rag_failed_collections.append(col)
            warnings.extend(batch.warnings)

        sys_prompt, usr_prompt = build_threat_analysis_prompts(
            alert=state["canonical_alert"],
            triage_result=state.get("triage_result"),
            ioc_enrichments=state.get("ioc_enrichments", []),
            soc_context=state.get("soc_context"),
            soc_details=state.get("soc_details", {}),
            evidence_items=state.get("evidence_items", []),
            allowlist_match=state.get("allowlist_match"),
            allowlist_conflicts=state.get("allowlist_conflicts", []),
            ti_degraded=bool(state.get("ti_degraded", False)),
            soc_degraded=bool(state.get("soc_degraded", False)),
            mitre_catalog=runtime.mitre_catalog,
            redactor=runtime.redactor,
            redaction_map=runtime.redaction_map,
            rag_chunks=rag_chunks,
            rag_degraded=rag_degraded,
            rag_failed_collections=rag_failed_collections,
            repair_diff=repair_diff,
        )

        budget_delta = None
        try:
            call_res = await runtime.llm_runner.invoke_structured(
                tier="reasoning",
                schema=ThreatAnalysisOutput,
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                stage="threat_analysis",
                budget_tracker=runtime.budget_tracker,
            )
            analysis = call_res.parsed
            budget_delta = call_res.usage_delta
            if call_res.used_fallback:
                warnings.append(
                    f"Threat analysis used fallback LLM ({call_res.provider}/{call_res.model})."
                )
        except (LLMProviderUnavailableError, LLMBudgetExceededError) as exc:
            reason = f"Reasoning LLM unavailable during threat_analysis ({exc.error_code})."
            warnings.append(reason)
            analysis = _build_degraded_analysis(state, reason)

        logger.info(
            "stage_completed",
            stage="threat_analysis",
            verdict=analysis.verdict,
            severity=analysis.severity,
            confidence=analysis.confidence,
            mitre_count=len(analysis.mitre_mappings),
            is_repair_pass=is_repair,
        )

        update: InvestigationState = {
            "threat_analysis": analysis,
            "rag_evidence": rag_chunks,
            "rag_degraded": rag_degraded,
            "rag_failed_collections": rag_failed_collections,
            "provenance_records": rag_provenance,
            "warnings": warnings,
        }
        if budget_delta is not None:
            # Strict incremental delta for THIS single LLM call
            update["budget_usage"] = budget_delta
        return update

    return threat_analysis_node
