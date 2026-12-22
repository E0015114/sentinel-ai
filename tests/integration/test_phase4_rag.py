"""Phase 4 integration smoke tests: Qdrant hybrid RAG + LangGraph grounding & degradation."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel

from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import KnowledgeStoreError
from sentinel_ai.domain.ports.retriever import (
    KnowledgeCollection,
    KnowledgeRetriever,
    MetadataFilter,
)
from sentinel_ai.domain.schemas.alert import RawAlertEnvelope
from sentinel_ai.domain.schemas.investigation import (
    ActionStep,
    BudgetUsage,
    CVECorrelation,
    DetectionRuleDraft,
    EvidenceClaim,
    MitreMapping,
    RemediationPlanOutput,
    RetrievedChunk,
    ThreatAnalysisOutput,
    TriageOutput,
)
from sentinel_ai.llm.budget import BudgetTracker
from sentinel_ai.llm.router import ModelTier, StructuredCallResult
from sentinel_ai.orchestration.normalizers import default_normalizer_registry
from sentinel_ai.rag.embeddings import CyberTFBM25SparseProvider, HashDenseProvider
from sentinel_ai.rag.ingestion.manager import IngestionManager, IngestionOptions
from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, QdrantKnowledgeStore
from sentinel_ai.rag.query_builder import (
    build_threat_analysis_retrieval_tasks,
    strip_ioc_values_from_query,
)
from sentinel_ai.services.investigation_runner import InvestigationRunnerService

TModel = TypeVar("TModel", bound=BaseModel)

SAMPLE_SENTINEL_PATH = Path("knowledge/sample_alerts/ms_sentinel_brute_force.json")
SAMPLE_C2_PATH = Path("knowledge/sample_alerts/canonical_c2.json")

VALID_SIGMA_KERBEROAST = """\
title: Kerberoasting via Rubeus
status: experimental
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\rubeus.exe'
    CommandLine|contains: 'kerberoast'
  condition: selection
level: critical
tags:
  - attack.credential-access
  - attack.t1558.003
"""


class _FakeLLM:
    def __init__(
        self,
        handler: Callable[[str, str, str, int], BaseModel],
    ) -> None:
        self._handler = handler
        self._counts: dict[str, int] = {}
        self.calls: list[dict[str, Any]] = []

    async def invoke_structured(
        self,
        *,
        tier: ModelTier,
        schema: type[TModel],
        system_prompt: str,
        user_prompt: str,
        stage: str,
        budget_tracker: BudgetTracker | None = None,
    ) -> StructuredCallResult[TModel]:
        if budget_tracker is not None:
            budget_tracker.check_available(stage=stage)
        idx = self._counts.get(stage, 0) + 1
        self._counts[stage] = idx
        self.calls.append(
            {
                "stage": stage,
                "idx": idx,
                "system_prompt": system_prompt,
                "user_prompt": user_prompt,
            }
        )
        parsed = self._handler(stage, system_prompt, user_prompt, idx)
        delta = BudgetUsage(prompt_tokens=120, completion_tokens=45, elapsed_ms=4, llm_calls=1)
        if budget_tracker is not None:
            budget_tracker.record_delta(delta)
        return StructuredCallResult(
            parsed=schema.model_validate(parsed),
            usage_delta=delta,
            provider="fake",
            model=f"fake-{tier}",
            used_fallback=False,
        )


def _make_settings(tmp_path: Path, name: str) -> Settings:
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_database_url=f"sqlite+aiosqlite:///{(tmp_path / f'{name}.db').as_posix()}",
        sentinel_qdrant_mode="embedded",
        sentinel_qdrant_path=str(tmp_path / f"{name}_qdrant"),
        sentinel_ti_mock_fallback=True,
        sentinel_rag_enabled=True,
    )


def test_query_builder_strictly_excludes_ioc_reputation_values() -> None:
    """RAG queries must never embed or search raw IP, domain, URL, or file hash IOCs."""
    raw = json.loads(SAMPLE_C2_PATH.read_text(encoding="utf-8"))
    alert = default_normalizer_registry().normalize(RawAlertEnvelope.model_validate(raw))
    tasks = build_threat_analysis_retrieval_tasks(alert, triage_result=None, top_k=5)
    assert tasks

    forbidden = [
        "185.220.101.45",
        "185[.]220[.]101[.]45",
        "evil-c2-stage.example.com",
        "evil-c2-stage.example[.]com",
        "https://evil-c2-stage.example.com/beacon/v1",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ]
    for task in tasks:
        for bad in forbidden:
            assert bad.lower() not in task.query_text.lower()
    assert "CVE-2024-3094" in strip_ioc_values_from_query(
        "Check 185.220.101.45 and CVE-2024-3094", alert
    )


async def test_langgraph_rag_grounding_synthetic_labels_and_chunk_verification(
    tmp_path: Path,
) -> None:
    """Verify Stage 3/4/5 RAG grounding, synthetic demo labels, and fabricated chunk repair."""
    settings = _make_settings(tmp_path, "rag_e2e")
    dense = HashDenseProvider(dimension=64)
    sparse = CyberTFBM25SparseProvider()

    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        IngestionManager(store, settings=settings).run(IngestionOptions())
        retriever = QdrantKnowledgeRetriever(store, owns_store=False)

        # Pre-check exact chunk IDs that will be retrieved for ms_sentinel_brute_force.json
        mitre_hits = await retriever.hybrid_search(
            collection="mitre_attack",
            query_text="Kerberoasting rubeus.exe Brute Force Domain Controller",
            top_k=5,
        )
        vuln_hits = await retriever.hybrid_search(
            collection="vulnerabilities",
            query_text="CVE-2023-23397",
            filters=MetadataFilter(external_ids=["CVE-2023-23397"]),
            top_k=4,
        )
        rb_hits = await retriever.hybrid_search(
            collection="playbooks_rules",
            query_text="Kerberoasting Domain Controller containment",
            filters=MetadataFilter(document_type="runbook", mitre_techniques=["T1558.003"]),
            top_k=3,
        )
        t1558_chunk = next(c for c in mitre_hits if c.external_id == "T1558.003")
        cve_chunk = next(c for c in vuln_hits if c.external_id == "CVE-2023-23397")
        rb_chunk = rb_hits[0]

        def handler(stage: str, _sys: str, _usr: str, idx: int) -> BaseModel:
            if stage == "triage":
                return TriageOutput(
                    alert_category="credential_access",
                    initial_severity="critical",
                    false_positive_likelihood=0.05,
                    fast_path_close=False,
                    investigation_scope="deep",
                    investigation_hypotheses=[
                        "Kerberoasting via rubeus.exe targeting Domain Controller"
                    ],
                    rationale="Critical credential access and CVE-2023-23397 reference.",
                )
            if stage == "threat_analysis":
                # Pass 1 intentionally cites a fabricated rag_chunk_id -> triggers bounded repair
                bad_chunk = "mitre_attack:mitre_stix:T9999:c9" if idx == 1 else t1558_chunk.chunk_id
                return ThreatAnalysisOutput(
                    verdict="true_positive",
                    severity="critical",
                    confidence=0.91,
                    executive_summary="Confirmed Kerberoasting with CVE-2023-23397 KEV reference.",
                    observed_evidence=[
                        EvidenceClaim(
                            statement="Process rubeus.exe kerberoast observed.",
                            evidence_refs=["ev_alert_process"],
                        )
                    ],
                    mitre_mappings=[
                        MitreMapping(
                            technique_id="T1558.003",
                            technique_name="Kerberoasting",
                            tactic="credential-access",
                            confidence=0.92,
                            evidence_refs=["ev_alert_process"],
                            rag_chunk_id=bad_chunk,
                        )
                    ],
                    cve_correlations=[
                        CVECorrelation(
                            cve_id="CVE-2023-23397",
                            is_kev=True,
                            cvss_score=9.8,
                            relevance="Referenced in alert; listed in CISA KEV for Outlook NTLM.",
                            rag_chunk_id=cve_chunk.chunk_id,
                        )
                    ],
                    cited_ioc_ids=[],
                )
            return RemediationPlanOutput(
                containment_steps=[
                    ActionStep(
                        priority=1,
                        action="Isolate initiating endpoint and rotate targeted SPN credentials.",
                        target="[INTERNAL_HOST_1]",
                        requires_human_approval=True,
                        rollback_notes="Lift isolation after password rotation.",
                        source_chunk_id=rb_chunk.chunk_id,
                    )
                ],
                sigma_rules=[
                    DetectionRuleDraft(
                        title="Kerberoasting via Rubeus",
                        format="sigma",
                        rule_body=VALID_SIGMA_KERBEROAST,
                        mitre_technique_ids=["T1558.003"],
                    )
                ],
                escalation_notes="Escalate immediately to Identity Engineering.",
            )

        fake_llm = _FakeLLM(handler)
        runner = InvestigationRunnerService(
            settings,
            llm_runner=fake_llm,
            mcp_transport="in_process",
            knowledge_retriever=retriever,
        )
        try:
            outcome = await runner.run_for_alert_file(SAMPLE_SENTINEL_PATH)
        finally:
            await runner.close()

        assert outcome.report is not None
        assert outcome.report.verification_status == "verified"
        assert outcome.final_state["verification_retries"] == 1
        assert len(outcome.report.cve_correlations) == 1
        assert outcome.report.cve_correlations[0].cve_id == "CVE-2023-23397"
        assert outcome.report.cve_correlations[0].is_kev is True
        assert outcome.report.mitre_mappings[0].rag_chunk_id == t1558_chunk.chunk_id
        assert outcome.report.remediation_plan is not None
        assert (
            outcome.report.remediation_plan.containment_steps[0].source_chunk_id
            == rb_chunk.chunk_id
        )
        assert outcome.report.retrieved_knowledge
        # Synthetic/demo incident knowledge explicitly labeled in report & limitations
        assert any(
            c.collection == "incident_knowledge" and c.is_synthetic
            for c in outcome.report.retrieved_knowledge
        )
        assert "SYNTHETIC DEMO" in outcome.report.markdown_report
        assert any(
            "SYNTHETIC DEMO" in lim and "NOT represent genuine historical" in lim
            for lim in outcome.report.limitations
        )
        # Exact IOC lookups still routed through Threat Intelligence MCP
        assert any(p.server == "sentinel-threat-intel" for p in outcome.report.provenance)
        assert any(p.server == "sentinel-rag" for p in outcome.report.provenance)


async def test_symmetric_partial_rag_degradation_across_threat_analysis_and_remediation(
    tmp_path: Path,
) -> None:
    """Single-collection failures in Stage 3 & Stage 4 preserve healthy results & report clearly."""
    settings = _make_settings(tmp_path, "rag_degraded")
    dense = HashDenseProvider(dimension=64)
    sparse = CyberTFBM25SparseProvider()

    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        IngestionManager(store, settings=settings).run(IngestionOptions())
        real_retriever = QdrantKnowledgeRetriever(store, owns_store=False)

        class _PartialFailingRetriever(KnowledgeRetriever):
            async def hybrid_search(
                self,
                *,
                collection: KnowledgeCollection,
                query_text: str,
                filters: MetadataFilter | None = None,
                top_k: int = 8,
            ) -> list[RetrievedChunk]:
                # Fail `vulnerabilities` in Stage 3 AND `playbooks_rules` in Stage 4
                if collection in {"vulnerabilities", "playbooks_rules"}:
                    raise KnowledgeStoreError(f"Simulated Qdrant outage for '{collection}'")
                return await real_retriever.hybrid_search(
                    collection=collection,
                    query_text=query_text,
                    filters=filters,
                    top_k=top_k,
                )

        def handler(stage: str, _sys: str, _usr: str, _idx: int) -> BaseModel:
            if stage == "triage":
                return TriageOutput(
                    alert_category="credential_access",
                    initial_severity="high",
                    false_positive_likelihood=0.1,
                    fast_path_close=False,
                    investigation_scope="deep",
                    investigation_hypotheses=["Kerberoasting attempt against DC"],
                    rationale="High severity credential access.",
                )
            if stage == "threat_analysis":
                return ThreatAnalysisOutput(
                    verdict="true_positive",
                    severity="high",
                    confidence=0.82,
                    executive_summary="Kerberoasting detected with partial RAG degradation.",
                    observed_evidence=[
                        EvidenceClaim(
                            statement="Process rubeus.exe observed.",
                            evidence_refs=["ev_alert_process"],
                        )
                    ],
                    mitre_mappings=[
                        MitreMapping(
                            technique_id="T1558.003",
                            technique_name="Kerberoasting",
                            tactic="credential-access",
                            confidence=0.85,
                            evidence_refs=["ev_alert_process"],
                        )
                    ],
                    cve_correlations=[],
                    cited_ioc_ids=[],
                )
            return RemediationPlanOutput(
                containment_steps=[
                    ActionStep(
                        priority=1,
                        action="Rotate compromised credentials pending approval.",
                        target="[INTERNAL_HOST_1]",
                        requires_human_approval=True,
                    )
                ],
                sigma_rules=[],
            )

        runner = InvestigationRunnerService(
            settings,
            llm_runner=_FakeLLM(handler),
            mcp_transport="in_process",
            knowledge_retriever=_PartialFailingRetriever(),
        )
        try:
            outcome = await runner.run_for_alert_file(SAMPLE_SENTINEL_PATH)
        finally:
            await runner.close()

        assert outcome.report is not None
        assert outcome.final_state["rag_degraded"] is True
        failed_cols = set(outcome.final_state["rag_failed_collections"])
        assert failed_cols == {"vulnerabilities", "playbooks_rules"}
        # Healthy collections (`mitre_attack`, `incident_knowledge`) were preserved!
        retrieved_cols = {c.collection for c in outcome.report.retrieved_knowledge}
        assert "mitre_attack" in retrieved_cols
        assert "incident_knowledge" in retrieved_cols
        # Degradation surfaced in warnings, provenance, and limitations
        assert any("vulnerabilities" in w for w in outcome.report.warnings)
        assert any("playbooks_rules" in w for w in outcome.report.warnings)
        assert any(
            "degraded" in lim.lower()
            and "playbooks_rules" in lim
            and "vulnerabilities" in lim
            for lim in outcome.report.limitations
        )
        failed_provs = [
            p for p in outcome.report.provenance if p.server == "sentinel-rag" and not p.ok
        ]
        assert len(failed_provs) >= 2


async def test_phase4_rag_evaluation_recall_mrr_attribution_and_relevance(
    tmp_path: Path,
) -> None:
    """Verify standard Recall@5, MRR, Exact-ID@3, attribution, and relevance offline."""
    from sentinel_ai.rag.evaluation import DEFAULT_RAG_EVAL_DATASET_PATH, evaluate_retrieval

    settings = _make_settings(tmp_path, "rag_eval")
    dense = HashDenseProvider(dimension=128)
    sparse = CyberTFBM25SparseProvider()

    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        IngestionManager(store, settings=settings).run(IngestionOptions())
        retriever = QdrantKnowledgeRetriever(store, owns_store=False)
        report = await evaluate_retrieval(
            retriever,
            dataset_path=DEFAULT_RAG_EVAL_DATASET_PATH,
            top_k=5,
        )

    assert report.total_queries >= 20
    assert report.recall_at_5 >= 0.85, f"Recall@5 too low: {report.model_dump_json(indent=2)}"
    assert report.mrr >= 0.75, f"MRR too low: {report.model_dump_json(indent=2)}"
    assert report.exact_id_hit_rate_at_3 >= 0.95
    assert report.attribution_pass_rate == 1.0
    assert report.relevance_pass_rate >= 0.90
    assert set(report.per_collection_recall_at_5.keys()) == {
        "mitre_attack",
        "vulnerabilities",
        "playbooks_rules",
        "incident_knowledge",
    }
