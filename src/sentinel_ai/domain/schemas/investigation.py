"""Investigation lifecycle, agent output contracts, RAG chunk, and final report schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.schemas.alert import CanonicalAlert
from sentinel_ai.domain.schemas.approval import (
    AnalystDecision,
    InterruptPayload,
    RemediationApprovalStatus,
    RemediationDecision,
)
from sentinel_ai.domain.schemas.mcp import (
    AllowlistMatch,
    CVEEnrichmentResult,
    IOCEnrichmentResult,
    SocContextResult,
    ToolProvenanceMode,
)
from sentinel_ai.domain.schemas.remediation import (
    ActionStep as ActionStep,
)
from sentinel_ai.domain.schemas.remediation import (
    DetectionRuleDraft as DetectionRuleDraft,
)
from sentinel_ai.domain.schemas.remediation import (
    RemediationPlanOutput as RemediationPlanOutput,
)

InvestigationStatus = Literal[
    "queued",
    "running",
    "awaiting_approval",
    "completed",
    "failed_retryable",
    "failed",
    "cancelled",
]

AlertCategory = Literal[
    "malware",
    "credential_access",
    "lateral_movement",
    "c2_beaconing",
    "reconnaissance",
    "data_exfiltration",
    "web_exploit",
    "policy_violation",
    "benign_activity",
    "other",
]

VerdictType = Literal[
    "true_positive",
    "benign_positive",
    "false_positive",
    "suspicious_needs_escalation",
]

InvestigationSeverity = Literal["low", "medium", "high", "critical"]
InvestigationScope = Literal["fast_path_close", "standard", "deep"]
EvidenceCategory = Literal["alert", "allowlist", "threat_intel", "soc_context"]


class AllowlistConflict(BaseModel):
    """Deterministic high-risk signal that prevents safe allowlist auto-closure."""

    model_config = ConfigDict(extra="forbid")

    rule_id: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=1, max_length=500)
    field_source: str = Field(min_length=1, max_length=128)


class InvestigationPlan(BaseModel):
    """Structured triage investigation plan guiding enrichment scope and targets."""

    model_config = ConfigDict(extra="forbid")

    scope: InvestigationScope = "standard"
    target_ioc_ids: list[str] = Field(default_factory=list)
    soc_lookup_targets: list[str] = Field(default_factory=list)
    enrichment_steps: list[str] = Field(default_factory=list)
    rationale: str = Field(min_length=1, max_length=500)


class EvidenceItem(BaseModel):
    """Normalized, verifiable forensic evidence record collected during investigation."""

    model_config = ConfigDict(extra="forbid")

    evidence_id: str = Field(min_length=2, max_length=128)
    category: EvidenceCategory
    source: str = Field(min_length=1, max_length=128)
    summary: str = Field(min_length=1, max_length=1500)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    is_mock: bool = False


class EvidenceProvenance(BaseModel):
    """Preserved MCP/external intelligence or internal SOC provenance record."""

    model_config = ConfigDict(extra="forbid")

    server: str = Field(min_length=1, max_length=64)
    tool: str = Field(min_length=1, max_length=64)
    source: str = Field(min_length=1, max_length=128)
    mode: ToolProvenanceMode = "live"
    target_ref: str | None = Field(default=None, max_length=128)
    ok: bool = True
    error_code: str | None = Field(default=None, max_length=64)
    error_message: str | None = Field(default=None, max_length=500)
    is_mock: bool = False
    cached: bool = False
    latency_ms: int = Field(default=0, ge=0)
    providers_queried: list[str] = Field(default_factory=list)
    providers_unconfigured: list[str] = Field(default_factory=list)
    providers_unsupported: list[str] = Field(default_factory=list)
    providers_mocked: list[str] = Field(default_factory=list)
    provider_errors: list[str] = Field(default_factory=list)
    note: str | None = Field(default=None, max_length=500)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class EvidenceClaim(BaseModel):
    """Direct observation grounded strictly in collected alert, TI, or SOC evidence."""

    model_config = ConfigDict(extra="forbid")

    statement: str = Field(min_length=1, max_length=600)
    evidence_refs: list[str] = Field(default_factory=list)


class InferredConclusion(BaseModel):
    """Analytical inference explicitly separated from direct observations."""

    model_config = ConfigDict(extra="forbid")

    conclusion: str = Field(min_length=1, max_length=600)
    supporting_evidence_refs: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = Field(default="", max_length=600)


class BudgetUsage(BaseModel):
    """Cumulative token and compute latency accounting for an investigation."""

    model_config = ConfigDict(extra="forbid")

    prompt_tokens: int = Field(default=0, ge=0)
    completion_tokens: int = Field(default=0, ge=0)
    elapsed_ms: int = Field(default=0, ge=0)
    llm_calls: int = Field(default=0, ge=0)

    @property
    def total_tokens(self) -> int:
        """Total prompt + completion tokens consumed."""
        return self.prompt_tokens + self.completion_tokens


class RetrievedChunk(BaseModel):
    """Hybrid RAG chunk returned by KnowledgeRetriever with full provenance."""

    model_config = ConfigDict(extra="forbid")

    chunk_id: str = Field(min_length=1, max_length=160)
    collection: Literal[
        "mitre_attack",
        "vulnerabilities",
        "playbooks_rules",
        "incident_knowledge",
    ]
    external_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1)
    score: float
    source: str = Field(default="unknown", min_length=1, max_length=128)
    document_version: str = Field(default="unknown", min_length=1, max_length=128)
    content_hash: str | None = Field(default=None, max_length=64)
    is_synthetic: bool = False
    dense_score: float | None = None
    sparse_score: float | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class TriageOutput(BaseModel):
    """Stage 1b Fast-LLM structured triage classification contract."""

    model_config = ConfigDict(extra="forbid")

    alert_category: AlertCategory
    initial_severity: InvestigationSeverity
    false_positive_likelihood: float = Field(ge=0.0, le=1.0)
    fast_path_close: bool = False
    investigation_scope: InvestigationScope = "standard"
    target_ioc_ids: list[str] = Field(default_factory=list)
    enrichment_steps: list[str] = Field(default_factory=list)
    investigation_hypotheses: list[str] = Field(default_factory=list, max_length=4)
    rationale: str = Field(min_length=1, max_length=500)


class TimelineEvent(BaseModel):
    """Grounded event in the reconstructed attack timeline."""

    model_config = ConfigDict(extra="forbid")

    timestamp: str = Field(min_length=1, max_length=64)
    description: str = Field(min_length=1, max_length=500)
    evidence_refs: list[str] = Field(default_factory=list)


class MitreMapping(BaseModel):
    """MITRE ATT&CK technique attribution validated against local catalogue or RAG."""

    model_config = ConfigDict(extra="forbid")

    technique_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    technique_name: str = Field(min_length=1, max_length=200)
    tactic: str = Field(min_length=1, max_length=128)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_refs: list[str] = Field(default_factory=list)
    rag_chunk_id: str | None = Field(default=None, max_length=128)


class CVECorrelation(BaseModel):
    """Vulnerability correlation grounded to enrichment or RAG evidence."""

    model_config = ConfigDict(extra="forbid")

    cve_id: str = Field(pattern=r"^CVE-\d{4}-\d{4,7}$")
    is_kev: bool = False
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    relevance: str = Field(min_length=1, max_length=500)
    rag_chunk_id: str | None = Field(default=None, max_length=128)


class ThreatAnalysisOutput(BaseModel):
    """Stage 3 Reasoning-LLM structured threat and MITRE correlation contract."""

    model_config = ConfigDict(extra="forbid")

    verdict: VerdictType
    severity: InvestigationSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    original_model_verdict: VerdictType | None = None
    original_model_severity: InvestigationSeverity | None = None
    original_model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    verdict_overridden_by_analyst: bool = False
    executive_summary: str = Field(min_length=1, max_length=2500)
    observed_evidence: list[EvidenceClaim] = Field(default_factory=list)
    inferred_conclusions: list[InferredConclusion] = Field(default_factory=list)
    attack_timeline: list[TimelineEvent] = Field(default_factory=list)
    mitre_mappings: list[MitreMapping] = Field(default_factory=list)
    cve_correlations: list[CVECorrelation] = Field(default_factory=list)
    cited_ioc_ids: list[str] = Field(default_factory=list)
    conflicting_signals: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)


class VerificationDiff(BaseModel):
    """Explicit ungrounded citations or invalid rules identified by Stage 5."""

    model_config = ConfigDict(extra="forbid")

    ungrounded_ioc_ids: list[str] = Field(default_factory=list)
    ungrounded_evidence_refs: list[str] = Field(default_factory=list)
    ungrounded_mitre_ids: list[str] = Field(default_factory=list)
    ungrounded_cve_ids: list[str] = Field(default_factory=list)
    ungrounded_chunk_ids: list[str] = Field(default_factory=list)
    invalid_sigma_titles: list[str] = Field(default_factory=list)
    leaked_secret_fields: list[str] = Field(default_factory=list)


class VerificationOutput(BaseModel):
    """Stage 5 deterministic evidence verification result."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    status: Literal["verified", "retrying", "degraded"]
    diff: VerificationDiff = Field(default_factory=VerificationDiff)
    stripped_items: list[str] = Field(default_factory=list)


class FinalInvestigationReport(BaseModel):
    """Compiled final investigation report (JSON + escaped Markdown)."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID
    alert_id: UUID
    verdict: VerdictType
    severity: InvestigationSeverity
    confidence: float = Field(ge=0.0, le=1.0)
    original_model_verdict: VerdictType | None = None
    original_model_severity: InvestigationSeverity | None = None
    original_model_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    verdict_overridden_by_analyst: bool = False
    executive_summary: str
    observed_evidence: list[EvidenceClaim] = Field(default_factory=list)
    inferred_conclusions: list[InferredConclusion] = Field(default_factory=list)
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    provenance: list[EvidenceProvenance] = Field(default_factory=list)
    allowlist_match: AllowlistMatch | None = None
    allowlist_conflicts: list[AllowlistConflict] = Field(default_factory=list)
    soc_context: SocContextResult | None = None
    mitre_mappings: list[MitreMapping] = Field(default_factory=list)
    cve_correlations: list[CVECorrelation] = Field(default_factory=list)
    retrieved_knowledge: list[RetrievedChunk] = Field(default_factory=list)
    ioc_enrichments: list[IOCEnrichmentResult] = Field(default_factory=list)
    remediation_plan: RemediationPlanOutput | None = None
    analyst_decision: AnalystDecision | None = None
    remediation_decision: RemediationDecision | None = None
    remediation_approval_status: RemediationApprovalStatus = "not_required"
    rejected_remediation_digest: str | None = Field(default=None, max_length=64)
    verification_status: Literal["verified", "degraded"] = "verified"
    limitations: list[str] = Field(default_factory=list)
    unresolved_questions: list[str] = Field(default_factory=list)
    warnings: list[str] = Field(default_factory=list)
    markdown_report: str = Field(default="")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class InvestigationRecord(BaseModel):
    """Top-level investigation read model exposed by API and repositories."""

    model_config = ConfigDict(extra="forbid")

    investigation_id: UUID = Field(default_factory=uuid4)
    alert_id: UUID
    status: InvestigationStatus = "queued"
    verdict: VerdictType | None = None
    severity: InvestigationSeverity | None = None
    confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    hitl_required: bool = False
    active_approval_id: UUID | None = None
    remediation_approval_status: RemediationApprovalStatus = "not_required"
    interrupt_payload: InterruptPayload | None = None
    last_completed_stage: str | None = None
    canonical_alert: CanonicalAlert | None = None
    triage_result: TriageOutput | None = None
    ioc_enrichments: list[IOCEnrichmentResult] = Field(default_factory=list)
    cve_enrichments: list[CVEEnrichmentResult] = Field(default_factory=list)
    soc_context: SocContextResult | None = None
    evidence_items: list[EvidenceItem] = Field(default_factory=list)
    provenance: list[EvidenceProvenance] = Field(default_factory=list)
    retrieved_knowledge: list[RetrievedChunk] = Field(default_factory=list)
    threat_analysis: ThreatAnalysisOutput | None = None
    remediation_plan: RemediationPlanOutput | None = None
    final_report: FinalInvestigationReport | None = None
    budget_usage: BudgetUsage = Field(default_factory=BudgetUsage)
    warnings: list[str] = Field(default_factory=list)
    error_code: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
