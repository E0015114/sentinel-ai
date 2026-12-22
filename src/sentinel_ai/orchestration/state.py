"""Typed LangGraph InvestigationState, deterministic parallel reducers, and local runtime."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any, TypedDict

from sentinel_ai.config.settings import HITLPolicy, Settings
from sentinel_ai.domain.ports.retriever import KnowledgeRetriever
from sentinel_ai.domain.schemas.alert import CanonicalAlert
from sentinel_ai.domain.schemas.approval import (
    AnalystDecision,
    RemediationApprovalStatus,
    RemediationDecision,
)
from sentinel_ai.domain.schemas.investigation import (
    AllowlistConflict,
    BudgetUsage,
    EvidenceItem,
    EvidenceProvenance,
    FinalInvestigationReport,
    InvestigationPlan,
    InvestigationSeverity,
    InvestigationStatus,
    RemediationPlanOutput,
    RetrievedChunk,
    ThreatAnalysisOutput,
    TriageOutput,
    VerdictType,
    VerificationOutput,
)
from sentinel_ai.domain.schemas.mcp import (
    AllowlistMatch,
    IOCEnrichmentResult,
    SocContextResult,
)
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.llm.router import StructuredLLMRunner
from sentinel_ai.orchestration.mcp_client import MCPSocContextClient, MCPThreatIntelClient
from sentinel_ai.persistence.bootstrap import DEFAULT_ALLOWLISTS_SEED_PATH
from sentinel_ai.security.mitre_validator import MitreCatalog, get_default_mitre_catalog
from sentinel_ai.security.redactor import RedactionMap, Redactor


def _merge_ioc_enrichments(
    left: list[IOCEnrichmentResult],
    right: list[IOCEnrichmentResult],
) -> list[IOCEnrichmentResult]:
    """Deduplicate by ioc_id and sort deterministically regardless of parallel timing."""
    merged: dict[str, IOCEnrichmentResult] = {item.ioc_id: item for item in left}
    for item in right:
        merged[item.ioc_id] = item
    return [merged[key] for key in sorted(merged)]


def _merge_evidence_items(
    left: list[EvidenceItem],
    right: list[EvidenceItem],
) -> list[EvidenceItem]:
    """Deduplicate by evidence_id and sort deterministically."""
    merged: dict[str, EvidenceItem] = {item.evidence_id: item for item in left}
    for item in right:
        merged[item.evidence_id] = item
    return [merged[key] for key in sorted(merged)]


def _merge_provenance_records(
    left: list[EvidenceProvenance],
    right: list[EvidenceProvenance],
) -> list[EvidenceProvenance]:
    """Append provenance records and sort deterministically across parallel branches."""
    combined = [*left, *right]
    deduped: list[EvidenceProvenance] = []
    seen: set[tuple[str, str, str, str, str, bool]] = set()
    for item in combined:
        key = (
            item.server,
            item.tool,
            item.target_ref or "",
            item.source,
            item.timestamp.isoformat(),
            item.ok,
        )
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    deduped.sort(
        key=lambda p: (
            p.server,
            p.tool,
            p.target_ref or "",
            p.source,
            p.timestamp.isoformat(),
        )
    )
    return deduped


def _append_unique_str(left: list[str], right: list[str]) -> list[str]:
    """Preserve insertion order while avoiding duplicate warning/error messages."""
    seen = set(left)
    result = list(left)
    for item in right:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _accumulate_budget_delta(left: BudgetUsage, right: BudgetUsage) -> BudgetUsage:
    """Accumulate strictly incremental per-node BudgetUsage deltas exactly once."""
    return BudgetUsage(
        prompt_tokens=left.prompt_tokens + right.prompt_tokens,
        completion_tokens=left.completion_tokens + right.completion_tokens,
        elapsed_ms=left.elapsed_ms + right.elapsed_ms,
        llm_calls=left.llm_calls + right.llm_calls,
    )


def _merge_retrieved_chunks(
    left: list[RetrievedChunk],
    right: list[RetrievedChunk],
) -> list[RetrievedChunk]:
    """Deduplicate retrieved RAG chunks by chunk_id, keeping highest RRF score deterministically."""
    merged: dict[str, RetrievedChunk] = {c.chunk_id: c for c in left}
    for chunk in right:
        prev = merged.get(chunk.chunk_id)
        if prev is None or chunk.score > prev.score:
            merged[chunk.chunk_id] = chunk
    return sorted(merged.values(), key=lambda c: (c.collection, -c.score, c.chunk_id))


def _or_bool(left: bool, right: bool) -> bool:
    """Monotonic boolean OR reducer so degradation flags are never cleared by later nodes."""
    return bool(left or right)


class InvestigationState(TypedDict, total=False):
    """Strongly typed LangGraph shared state for Phase 3 SOC investigation orchestration.

    Security invariants:
    - Raw SIEM payloads, API keys, MCP auth tokens, and RedactionMap are NEVER stored here.
    - Parallel enrichment branches write to disjoint keys + deterministic reducer keys.
    - LLM nodes return strictly incremental `budget_usage` deltas (never cumulative totals).
    """

    # Immutable correlation identifiers
    investigation_id: str
    alert_id: str
    correlation_id: str

    # Normalized alert (Phase 0 CanonicalAlert)
    canonical_alert: CanonicalAlert

    # Stage 1: Triage & deterministic allowlist/security pre-checks
    allowlist_match: AllowlistMatch | None
    allowlist_conflicts: list[AllowlistConflict]
    prompt_injection_detected: bool
    prompt_injection_rules: list[str]
    triage_result: TriageOutput | None
    investigation_plan: InvestigationPlan | None

    # Stage 2: Parallel Enrichment (enrich_threat_intel || enrich_soc_context)
    ioc_enrichments: Annotated[list[IOCEnrichmentResult], _merge_ioc_enrichments]
    soc_context: SocContextResult | None
    soc_details: dict[str, Any]
    ti_degraded: bool
    soc_degraded: bool

    # Shared evidence & provenance (parallel-safe, deterministically sorted)
    evidence_items: Annotated[list[EvidenceItem], _merge_evidence_items]
    provenance_records: Annotated[list[EvidenceProvenance], _merge_provenance_records]

    # Phase 4 Hybrid RAG retrieved knowledge & symmetric degradation tracking
    rag_evidence: Annotated[list[RetrievedChunk], _merge_retrieved_chunks]
    rag_degraded: Annotated[bool, _or_bool]
    rag_failed_collections: Annotated[list[str], _append_unique_str]

    # Stage 3 & 4: Reasoning outputs (threat_analysis remains immutable original model output)
    threat_analysis: ThreatAnalysisOutput | None
    remediation_plan: RemediationPlanOutput | None
    sigma_validation_errors: dict[str, list[str]]

    # Phase 5 Human-in-the-Loop (HITL) approval gates
    hitl_required: bool
    verdict_decision: AnalystDecision | None
    effective_verdict: VerdictType | None
    effective_severity: InvestigationSeverity | None
    remediation_decision: RemediationDecision | None
    remediation_approval_status: RemediationApprovalStatus
    rejected_remediation_draft: RemediationPlanOutput | None
    rejected_remediation_digest: str | None

    # Stage 5: Deterministic Verification & Report
    verification_result: VerificationOutput | None
    verification_retries: int
    final_report: FinalInvestigationReport | None

    # Execution accounting & diagnostics
    budget_usage: Annotated[BudgetUsage, _accumulate_budget_delta]
    warnings: Annotated[list[str], _append_unique_str]
    errors: Annotated[list[str], _append_unique_str]
    status: InvestigationStatus


@dataclass
class InvestigationRuntime:
    """Non-serialized execution dependencies injected into LangGraph node closures.

    Keeps secrets, MCP sessions, LLM router, and ephemeral reversible `RedactionMap`
    strictly outside `InvestigationState`.
    """

    settings: Settings
    llm_runner: StructuredLLMRunner
    ti_client: MCPThreatIntelClient
    soc_client: MCPSocContextClient
    redactor: Redactor
    budget_tracker: BudgetTracker
    redaction_map: RedactionMap = field(default_factory=RedactionMap)
    mitre_catalog: MitreCatalog = field(default_factory=get_default_mitre_catalog)
    knowledge_retriever: KnowledgeRetriever | None = None
    allowlists_path: Path = DEFAULT_ALLOWLISTS_SEED_PATH
    restore_internal_entities: bool = False
    hitl_enabled: bool = False
    hitl_policy: HITLPolicy = "risk_gated"
