"""Lightweight cybersecurity RAG retrieval evaluator (Recall@5, MRR@5, Exact-ID@3, attribution)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.ports.retriever import (
    KnowledgeCollection,
    KnowledgeRetriever,
    MetadataFilter,
)
from sentinel_ai.domain.schemas.investigation import RetrievedChunk

DEFAULT_RAG_EVAL_DATASET_PATH = Path("tests/evals/rag_eval_dataset.jsonl")


class RagEvalCase(BaseModel):
    """Single labeled cybersecurity retrieval evaluation query."""

    model_config = ConfigDict(extra="forbid")

    query_id: str = Field(min_length=1, max_length=128)
    collection: KnowledgeCollection
    query_text: str = Field(min_length=1)
    filters: MetadataFilter | None = None
    expected_external_ids: list[str] = Field(min_length=1)
    expected_sources: list[str] = Field(default_factory=list)
    required_keywords: list[str] = Field(default_factory=list)
    query_type: Literal["exact_id", "behavioral"] = "behavioral"
    expect_synthetic: bool | None = None


class RagEvalCaseResult(BaseModel):
    """Per-query retrieval quality, attribution, and relevance result."""

    model_config = ConfigDict(extra="forbid")

    query_id: str
    collection: KnowledgeCollection
    query_type: Literal["exact_id", "behavioral"]
    retrieved_external_ids: list[str] = Field(default_factory=list)
    recall_at_5: float = Field(ge=0.0, le=1.0)
    reciprocal_rank_at_5: float = Field(ge=0.0, le=1.0)
    exact_id_hit_at_3: bool | None = None
    attribution_valid: bool
    relevance_valid: bool
    attribution_issues: list[str] = Field(default_factory=list)
    relevance_issues: list[str] = Field(default_factory=list)


class RagEvalReport(BaseModel):
    """Aggregate offline RAG retrieval benchmark summary."""

    model_config = ConfigDict(extra="forbid")

    dataset_path: str
    total_queries: int = Field(ge=0)
    exact_id_queries: int = Field(ge=0)
    recall_at_5: float = Field(ge=0.0, le=1.0)
    mrr_at_5: float = Field(ge=0.0, le=1.0)
    exact_id_hit_rate_at_3: float = Field(ge=0.0, le=1.0)
    attribution_pass_rate: float = Field(ge=0.0, le=1.0)
    relevance_pass_rate: float = Field(ge=0.0, le=1.0)
    per_collection_recall_at_5: dict[str, float] = Field(default_factory=dict)
    cases: list[RagEvalCaseResult] = Field(default_factory=list)


def load_eval_dataset(path: Path = DEFAULT_RAG_EVAL_DATASET_PATH) -> list[RagEvalCase]:
    """Load and validate a JSONL cybersecurity RAG evaluation dataset."""
    cases: list[RagEvalCase] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            payload = json.loads(stripped)
            cases.append(RagEvalCase.model_validate(payload))
        except Exception as exc:
            raise ValueError(f"Invalid RAG eval entry at {path}:{line_no}: {exc}") from exc
    return cases


def _check_attribution(case: RagEvalCase, chunks: list[RetrievedChunk]) -> list[str]:
    issues: list[str] = []
    if not chunks:
        return ["No chunks returned for query"]

    expected_set = {eid.upper() for eid in case.expected_external_ids}
    expected_sources = {s.lower() for s in case.expected_sources}

    for chunk in chunks:
        if not chunk.chunk_id.strip():
            issues.append("Empty chunk_id")
        if not chunk.source.strip() or chunk.source == "unknown":
            issues.append(f"Missing source provenance on {chunk.chunk_id}")
        if not chunk.document_version.strip() or chunk.document_version == "unknown":
            issues.append(f"Missing document_version on {chunk.chunk_id}")
        if not chunk.content_hash:
            issues.append(f"Missing content_hash on {chunk.chunk_id}")
        if chunk.score <= 0.0:
            issues.append(f"Non-positive retrieval score ({chunk.score}) on {chunk.chunk_id}")
        if (
            expected_sources
            and chunk.external_id.upper() in expected_set
            and chunk.source.lower() not in expected_sources
        ):
            issues.append(
                f"Unexpected source '{chunk.source}' for expected {chunk.external_id} "
                f"(expected one of {sorted(expected_sources)})"
            )
        if case.expect_synthetic is not None and chunk.is_synthetic != case.expect_synthetic:
            issues.append(
                f"Synthetic flag mismatch on {chunk.chunk_id}: "
                f"got {chunk.is_synthetic}, expected {case.expect_synthetic}"
            )
    return issues


def _check_relevance(case: RagEvalCase, chunks: list[RetrievedChunk]) -> list[str]:
    if not case.required_keywords:
        return []
    if not chunks:
        return ["No chunks returned for relevance check"]

    top_corpus = " ".join(
        f"{c.title} {c.content} {c.external_id}" for c in chunks[:3]
    ).lower()
    missing = [kw for kw in case.required_keywords if kw.lower() not in top_corpus]
    if missing:
        return [f"Top-3 chunks missing expected domain term(s): {', '.join(missing)}"]
    return []


async def evaluate_retrieval(
    retriever: KnowledgeRetriever,
    *,
    dataset_path: Path = DEFAULT_RAG_EVAL_DATASET_PATH,
    top_k: int = 5,
) -> RagEvalReport:
    """Run offline Recall@5 (standard multi-relevant), MRR@5, Exact-ID@3, and attribution evals."""
    cases = load_eval_dataset(dataset_path)
    effective_k = max(5, top_k)

    results: list[RagEvalCaseResult] = []
    by_collection: dict[str, list[float]] = {}

    for case in cases:
        chunks = await retriever.hybrid_search(
            collection=case.collection,
            query_text=case.query_text,
            filters=case.filters,
            top_k=effective_k,
        )
        top5_chunks = chunks[:5]

        # Unique external_ids in rank order for standard multi-relevant Recall@5 and MRR@5
        unique_ext_ids: list[str] = []
        seen_ext: set[str] = set()
        for chunk in top5_chunks:
            norm_id = chunk.external_id.strip().upper()
            if norm_id not in seen_ext:
                seen_ext.add(norm_id)
                unique_ext_ids.append(norm_id)

        expected_set = {eid.strip().upper() for eid in case.expected_external_ids}
        matched_top5 = len(set(unique_ext_ids) & expected_set)
        recall_5 = matched_top5 / len(expected_set)

        rr = 0.0
        for rank_idx, ext_id in enumerate(unique_ext_ids, start=1):
            if ext_id in expected_set:
                rr = 1.0 / rank_idx
                break

        exact_hit_3: bool | None = None
        if case.query_type == "exact_id":
            top3_ids = set(unique_ext_ids[:3])
            exact_hit_3 = bool(top3_ids & expected_set)

        attr_issues = _check_attribution(case, top5_chunks)
        rel_issues = _check_relevance(case, top5_chunks)

        by_collection.setdefault(case.collection, []).append(recall_5)
        results.append(
            RagEvalCaseResult(
                query_id=case.query_id,
                collection=case.collection,
                query_type=case.query_type,
                retrieved_external_ids=unique_ext_ids,
                recall_at_5=round(recall_5, 4),
                reciprocal_rank_at_5=round(rr, 4),
                exact_id_hit_at_3=exact_hit_3,
                attribution_valid=len(attr_issues) == 0,
                relevance_valid=len(rel_issues) == 0,
                attribution_issues=attr_issues,
                relevance_issues=rel_issues,
            )
        )

    total = len(results)
    exact_cases = [r for r in results if r.query_type == "exact_id"]
    mean_recall_5 = sum(r.recall_at_5 for r in results) / total if total else 0.0
    mean_mrr_at_5 = sum(r.reciprocal_rank_at_5 for r in results) / total if total else 0.0
    exact_rate_3 = (
        sum(1 for r in exact_cases if r.exact_id_hit_at_3) / len(exact_cases)
        if exact_cases
        else 1.0
    )
    attr_rate = sum(1 for r in results if r.attribution_valid) / total if total else 0.0
    rel_rate = sum(1 for r in results if r.relevance_valid) / total if total else 0.0
    per_col = {
        col: round(sum(vals) / len(vals), 4)
        for col, vals in sorted(by_collection.items())
        if vals
    }

    return RagEvalReport(
        dataset_path=dataset_path.as_posix(),
        total_queries=total,
        exact_id_queries=len(exact_cases),
        recall_at_5=round(mean_recall_5, 4),
        mrr_at_5=round(mean_mrr_at_5, 4),
        exact_id_hit_rate_at_3=round(exact_rate_3, 4),
        attribution_pass_rate=round(attr_rate, 4),
        relevance_pass_rate=round(rel_rate, 4),
        per_collection_recall_at_5=per_col,
        cases=results,
    )
