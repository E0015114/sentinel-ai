"""Hybrid RAG retriever port contract (Qdrant Dense + BM25 Sparse + Metadata Filters)."""

from __future__ import annotations

from typing import Literal, Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.schemas.investigation import RetrievedChunk

KnowledgeCollection = Literal[
    "mitre_attack",
    "vulnerabilities",
    "playbooks_rules",
    "incident_knowledge",
]


class MetadataFilter(BaseModel):
    """Structured metadata filters applied alongside hybrid RRF retrieval."""

    model_config = ConfigDict(extra="forbid")

    source: str | None = None
    document_type: str | None = None
    external_ids: list[str] = Field(default_factory=list)
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    category: str | None = None
    severity: str | None = None
    source_version: str | None = None
    tags: list[str] = Field(default_factory=list)
    is_kev: bool | None = None
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)


@runtime_checkable
class KnowledgeRetriever(Protocol):
    """Port for hybrid semantic + lexical retrieval over curated threat knowledge."""

    async def hybrid_search(
        self,
        *,
        collection: KnowledgeCollection,
        query_text: str,
        filters: MetadataFilter | None = None,
        top_k: int = 8,
    ) -> list[RetrievedChunk]:
        """Run dense + BM25 sparse RRF search with provenance metadata."""
        ...
