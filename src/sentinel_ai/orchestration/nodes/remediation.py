"""Stage 4 Reasoning-LLM Remediation & Draft Sigma Detection Rule node."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import LLMBudgetExceededError, LLMProviderUnavailableError
from sentinel_ai.domain.schemas.investigation import (
    ActionStep,
    RemediationPlanOutput,
    VerificationDiff,
)
from sentinel_ai.orchestration.prompts import build_remediation_prompts
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.rag.query_builder import (
    build_remediation_retrieval_tasks,
    retrieve_collections_safely,
)
from sentinel_ai.security.sigma_validator import validate_sigma_rule

logger = get_logger(__name__)


def _fallback_remediation_plan(state: InvestigationState, reason: str) -> RemediationPlanOutput:
    alert = state["canonical_alert"]
    target = (
        "[INTERNAL_HOST_1]"
        if (alert.host and alert.host.hostname)
        else alert.external_alert_id
    )
    return RemediationPlanOutput(
        containment_steps=[
            ActionStep(
                priority=1,
                action=(
                    "Review collected telemetry, IOC enrichment, and SOC context manually; "
                    "prepare host/network containment subject to Tier 2/Lead analyst approval."
                ),
                target=target,
                requires_human_approval=True,
                rollback_notes="No automated changes were executed.",
            )
        ],
        eradication_recovery_steps=[],
        sigma_rules=[],
        escalation_notes=f"Automated remediation drafting degraded: {reason}"[:1500],
    )


def make_remediation_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Stage 4 Remediation & Sigma Drafting node bound to InvestigationRuntime."""

    async def remediation_node(state: InvestigationState) -> InvestigationState:
        analysis = state.get("threat_analysis")
        if analysis is None:
            return {
                "remediation_plan": None,
                "sigma_validation_errors": {},
            }

        verification = state.get("verification_result")
        repair_diff: VerificationDiff | None = (
            verification.diff
            if verification is not None and verification.status == "retrying"
            else None
        )
        prior_sigma_errors = state.get("sigma_validation_errors") or {}
        is_repair = repair_diff is not None

        logger.info(
            "stage_started",
            stage="remediation",
            verdict=analysis.verdict,
            severity=analysis.severity,
            is_repair_pass=is_repair,
        )

        warnings: list[str] = []
        existing_rag = list(state.get("rag_evidence", []))
        merged_by_id = {c.chunk_id: c for c in existing_rag}
        rag_degraded = bool(state.get("rag_degraded", False))
        rag_failed_collections = list(state.get("rag_failed_collections", []))
        rag_provenance = []

        if runtime.knowledge_retriever is not None and not is_repair:
            has_incident_already = any(
                c.collection == "incident_knowledge" for c in existing_rag
            )
            tasks = build_remediation_retrieval_tasks(
                state["canonical_alert"],
                analysis,
                state.get("triage_result"),
                top_k=runtime.settings.sentinel_rag_top_k,
                include_incident_knowledge=not has_incident_already,
            )
            batch = await retrieve_collections_safely(
                runtime.knowledge_retriever,
                tasks,
                stage="remediation",
            )
            # Preserve ALL existing rag_evidence (including mitre_attack & vulnerabilities)
            # and merge newly retrieved remediation chunks by chunk_id
            for chunk in batch.chunks:
                prev = merged_by_id.get(chunk.chunk_id)
                if prev is None or chunk.score > prev.score:
                    merged_by_id[chunk.chunk_id] = chunk
            rag_provenance = list(batch.provenance_records)
            if batch.degraded:
                rag_degraded = True
            for col in batch.failed_collections:
                if col not in rag_failed_collections:
                    rag_failed_collections.append(col)
            warnings.extend(batch.warnings)

        merged_rag_evidence = sorted(
            merged_by_id.values(),
            key=lambda c: (c.collection, -c.score, c.chunk_id),
        )
        prompt_rag_chunks = [
            c
            for c in merged_rag_evidence
            if c.collection in {"playbooks_rules", "incident_knowledge"}
        ]

        sys_prompt, usr_prompt = build_remediation_prompts(
            alert=state["canonical_alert"],
            threat_analysis=analysis,
            soc_context=state.get("soc_context"),
            redactor=runtime.redactor,
            redaction_map=runtime.redaction_map,
            rag_chunks=prompt_rag_chunks,
            rag_degraded=rag_degraded,
            rag_failed_collections=rag_failed_collections,
            repair_diff=repair_diff,
            sigma_validation_errors=prior_sigma_errors if is_repair else None,
            verdict_decision=state.get("verdict_decision"),
            effective_verdict=state.get("effective_verdict"),
            effective_severity=state.get("effective_severity"),
        )

        budget_delta = None
        try:
            call_res = await runtime.llm_runner.invoke_structured(
                tier="reasoning",
                schema=RemediationPlanOutput,
                system_prompt=sys_prompt,
                user_prompt=usr_prompt,
                stage="remediation",
                budget_tracker=runtime.budget_tracker,
            )
            plan = call_res.parsed
            budget_delta = call_res.usage_delta
            if call_res.used_fallback:
                warnings.append(
                    f"Remediation used fallback LLM ({call_res.provider}/{call_res.model})."
                )
        except (LLMProviderUnavailableError, LLMBudgetExceededError) as exc:
            reason = f"Reasoning LLM unavailable during remediation ({exc.error_code})."
            warnings.append(reason)
            plan = _fallback_remediation_plan(state, reason)

        # Immediately validate every generated Sigma rule via Phase 0 safe YAML validator
        sigma_errors: dict[str, list[str]] = {}
        for draft in plan.sigma_rules:
            if draft.format == "sigma":
                res = validate_sigma_rule(draft.rule_body)
                if not res.valid:
                    sigma_errors[draft.title] = list(res.errors)
                    logger.warning(
                        "sigma_draft_validation_failed",
                        stage="remediation",
                        rule_title=draft.title,
                        errors=list(res.errors),
                    )

        logger.info(
            "stage_completed",
            stage="remediation",
            containment_steps=len(plan.containment_steps),
            eradication_steps=len(plan.eradication_recovery_steps),
            sigma_rules=len(plan.sigma_rules),
            invalid_sigma_rules=len(sigma_errors),
            is_repair_pass=is_repair,
        )

        update: InvestigationState = {
            "remediation_plan": plan,
            "sigma_validation_errors": sigma_errors,
            "rag_evidence": merged_rag_evidence,
            "rag_degraded": rag_degraded,
            "rag_failed_collections": rag_failed_collections,
            "provenance_records": rag_provenance,
            "warnings": warnings,
        }
        if budget_delta is not None:
            # Strict incremental delta for THIS single LLM call
            update["budget_usage"] = budget_delta
        return update

    return remediation_node
