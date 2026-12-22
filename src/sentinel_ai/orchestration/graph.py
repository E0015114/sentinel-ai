"""LangGraph StateGraph assembly with explicit parallel join barrier & bounded retries."""

from __future__ import annotations

from typing import Any

from langgraph.graph import END, START, StateGraph

from sentinel_ai.orchestration.nodes import (
    make_enrich_soc_context_node,
    make_enrich_threat_intel_node,
    make_remediation_node,
    make_threat_analysis_node,
    make_triage_node,
    make_verify_and_report_node,
)
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState

DEFAULT_RECURSION_LIMIT = 15


def route_after_triage(state: InvestigationState) -> str | list[str]:
    """Route safe fast-path closures to verify_and_report; otherwise fan out in parallel."""
    triage = state.get("triage_result")
    if triage is not None and triage.fast_path_close:
        return "verify_and_report"
    return ["enrich_threat_intel", "enrich_soc_context"]


def route_after_threat_analysis(state: InvestigationState) -> str:
    """Skip remediation only for confirmed high-confidence low-severity false positives."""
    analysis = state.get("threat_analysis")
    if (
        analysis is not None
        and analysis.verdict == "false_positive"
        and analysis.severity == "low"
        and analysis.confidence >= 0.85
    ):
        return "verify_and_report"
    return "remediation"


def route_after_verification(state: InvestigationState) -> str:
    """Route bounded single-retry repair passes or terminate cleanly at END."""
    verification = state.get("verification_result")
    if verification is None or verification.status != "retrying":
        return END

    diff = verification.diff
    analysis = state.get("threat_analysis")
    analysis_chunk_ids: set[str] = set()
    if analysis is not None:
        analysis_chunk_ids.update(
            m.rag_chunk_id for m in analysis.mitre_mappings if m.rag_chunk_id
        )
        analysis_chunk_ids.update(
            c.rag_chunk_id for c in analysis.cve_correlations if c.rag_chunk_id
        )
    analysis_bad_chunk = any(cid in analysis_chunk_ids for cid in diff.ungrounded_chunk_ids)

    analysis_failed = bool(
        diff.ungrounded_ioc_ids
        or diff.ungrounded_evidence_refs
        or diff.ungrounded_mitre_ids
        or diff.ungrounded_cve_ids
        or analysis_bad_chunk
        or "threat_analysis" in diff.leaked_secret_fields
    )
    if analysis_failed:
        return "threat_analysis"
    return "remediation"


def build_investigation_graph(runtime: InvestigationRuntime) -> Any:
    """Compile the Phase 3 LangGraph StateGraph bound to an InvestigationRuntime.

    Uses LangGraph's explicit multi-predecessor join barrier:
        `builder.add_edge(["enrich_threat_intel", "enrich_soc_context"], "threat_analysis")`
    guaranteeing `threat_analysis` executes strictly once, only after BOTH parallel
    enrichment branches have completed.
    """
    builder: Any = StateGraph(InvestigationState)

    builder.add_node("triage", make_triage_node(runtime))
    builder.add_node("enrich_threat_intel", make_enrich_threat_intel_node(runtime))
    builder.add_node("enrich_soc_context", make_enrich_soc_context_node(runtime))
    builder.add_node("threat_analysis", make_threat_analysis_node(runtime))
    builder.add_node("remediation", make_remediation_node(runtime))
    builder.add_node("verify_and_report", make_verify_and_report_node(runtime))

    builder.add_edge(START, "triage")

    builder.add_conditional_edges(
        "triage",
        route_after_triage,
        ["enrich_threat_intel", "enrich_soc_context", "verify_and_report"],
    )

    # Explicit parallel wait-for-all join barrier
    builder.add_edge(["enrich_threat_intel", "enrich_soc_context"], "threat_analysis")

    builder.add_conditional_edges(
        "threat_analysis",
        route_after_threat_analysis,
        {"remediation": "remediation", "verify_and_report": "verify_and_report"},
    )
    builder.add_edge("remediation", "verify_and_report")

    builder.add_conditional_edges(
        "verify_and_report",
        route_after_verification,
        {"threat_analysis": "threat_analysis", "remediation": "remediation", END: END},
    )

    return builder.compile()
