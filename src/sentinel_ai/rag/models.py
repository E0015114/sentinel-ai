"""Internal typed models for Phase 4 cybersecurity RAG ingestion and Qdrant storage."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.domain.ports.retriever import KnowledgeCollection
from sentinel_ai.domain.schemas.investigation import RetrievedChunk

ALL_KNOWLEDGE_COLLECTIONS: tuple[KnowledgeCollection, ...] = (
    "mitre_attack",
    "vulnerabilities",
    "playbooks_rules",
    "incident_knowledge",
)

DataOrigin = Literal["reference_feed", "curated_template", "synthetic_demo"]
DocumentType = Literal[
    "technique",
    "mitigation",
    "kev",
    "cve",
    "sigma_rule",
    "runbook",
    "incident_case",
]
NvdSyncAttemptStatus = Literal["never", "completed", "interrupted", "truncated", "failed"]


class SparseEmbedding(BaseModel):
    """Sparse vector representation compatible with Qdrant SparseVector."""

    model_config = ConfigDict(extra="forbid")

    indices: list[int] = Field(default_factory=list)
    values: list[float] = Field(default_factory=list)


class KnowledgeDocument(BaseModel):
    """Normalized pre-chunking cybersecurity document produced by source ingestors."""

    model_config = ConfigDict(extra="forbid")

    collection: KnowledgeCollection
    source: str = Field(min_length=1, max_length=128)
    external_id: str = Field(min_length=1, max_length=128)
    document_type: DocumentType
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1)
    document_version: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)
    source_url: str | None = Field(default=None, max_length=512)
    published_at: str | None = Field(default=None, max_length=64)
    is_synthetic: bool = False
    data_origin: DataOrigin = "reference_feed"
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    category: str | None = Field(default=None, max_length=64)
    is_kev: bool | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = Field(default=None, max_length=32)
    tags: list[str] = Field(default_factory=list)
    extra_metadata: dict[str, Any] = Field(default_factory=dict)


class KnowledgeChunk(BaseModel):
    """Chunked, versioned, and deterministically keyed unit ready for Qdrant upsert."""

    model_config = ConfigDict(extra="forbid")

    point_id: str = Field(min_length=36, max_length=36)
    chunk_id: str = Field(min_length=1, max_length=160)
    collection: KnowledgeCollection
    source: str = Field(min_length=1, max_length=128)
    external_id: str = Field(min_length=1, max_length=128)
    document_type: DocumentType
    title: str = Field(min_length=1, max_length=300)
    content: str = Field(min_length=1)
    document_version: str = Field(min_length=1, max_length=128)
    source_version: str = Field(min_length=1, max_length=128)
    content_hash: str = Field(min_length=64, max_length=64)
    chunk_index: int = Field(ge=0)
    chunk_count: int = Field(ge=1)
    source_url: str | None = Field(default=None, max_length=512)
    published_at: str | None = Field(default=None, max_length=64)
    ingested_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    is_synthetic: bool = False
    data_origin: DataOrigin = "reference_feed"
    tactics: list[str] = Field(default_factory=list)
    platforms: list[str] = Field(default_factory=list)
    mitre_techniques: list[str] = Field(default_factory=list)
    category: str | None = Field(default=None, max_length=64)
    is_kev: bool | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    severity: str | None = Field(default=None, max_length=32)
    tags: list[str] = Field(default_factory=list)
    extra_metadata: dict[str, Any] = Field(default_factory=dict)

    def to_qdrant_payload(self) -> dict[str, Any]:
        """Serialize chunk into flat Qdrant payload preserving full provenance and filter fields."""
        payload: dict[str, Any] = {
            "chunk_id": self.chunk_id,
            "collection": self.collection,
            "source": self.source,
            "external_id": self.external_id,
            "document_type": self.document_type,
            "title": self.title,
            "content": self.content,
            "document_version": self.document_version,
            "source_version": self.source_version,
            "content_hash": self.content_hash,
            "chunk_index": self.chunk_index,
            "chunk_count": self.chunk_count,
            "source_url": self.source_url,
            "published_at": self.published_at,
            "ingested_at": self.ingested_at,
            "is_synthetic": self.is_synthetic,
            "data_origin": self.data_origin,
            "tactics": list(self.tactics),
            "platforms": list(self.platforms),
            "mitre_techniques": list(self.mitre_techniques),
            "category": self.category,
            "is_kev": self.is_kev,
            "cvss_score": self.cvss_score,
            "severity": self.severity,
            "tags": list(self.tags),
        }
        if self.extra_metadata:
            payload["extra"] = dict(self.extra_metadata)
        return payload

    @staticmethod
    def to_retrieved_chunk(
        payload: dict[str, Any],
        *,
        collection: KnowledgeCollection,
        score: float,
    ) -> RetrievedChunk:
        """Hydrate a domain RetrievedChunk from a Qdrant ScoredPoint payload."""
        metadata: dict[str, Any] = {
            "document_type": payload.get("document_type"),
            "source_version": payload.get("source_version"),
            "source_url": payload.get("source_url"),
            "published_at": payload.get("published_at"),
            "ingested_at": payload.get("ingested_at"),
            "chunk_index": payload.get("chunk_index", 0),
            "chunk_count": payload.get("chunk_count", 1),
            "data_origin": payload.get("data_origin", "reference_feed"),
            "is_synthetic": bool(payload.get("is_synthetic", False)),
            "tactics": list(payload.get("tactics") or []),
            "platforms": list(payload.get("platforms") or []),
            "mitre_techniques": list(payload.get("mitre_techniques") or []),
            "category": payload.get("category"),
            "is_kev": payload.get("is_kev"),
            "cvss_score": payload.get("cvss_score"),
            "severity": payload.get("severity"),
            "tags": list(payload.get("tags") or []),
        }
        extra = payload.get("extra")
        if isinstance(extra, dict):
            metadata.update(extra)

        return RetrievedChunk(
            chunk_id=str(payload["chunk_id"]),
            collection=collection,
            external_id=str(payload["external_id"]),
            title=str(payload["title"]),
            content=str(payload["content"]),
            score=float(score),
            source=str(payload.get("source") or "unknown"),
            document_version=str(payload.get("document_version") or "unknown"),
            content_hash=(
                str(payload["content_hash"]) if payload.get("content_hash") is not None else None
            ),
            is_synthetic=bool(payload.get("is_synthetic", False)),
            metadata=metadata,
        )


class IngestionStats(BaseModel):
    """Per-source ingestion accounting summary."""

    model_config = ConfigDict(extra="forbid")

    source_name: str
    collection: KnowledgeCollection
    documents_seen: int = 0
    chunks_total: int = 0
    chunks_upserted: int = 0
    chunks_skipped: int = 0
    chunks_deleted_orphans: int = 0
    duplicates_dropped: int = 0
    errors: list[str] = Field(default_factory=list)


class NvdSyncState(BaseModel):
    """Persistent incremental sync watermark and status for live NVD CVE ingestion."""

    model_config = ConfigDict(extra="forbid")

    last_successful_mod_end: str | None = None
    last_attempt_at: str | None = None
    last_attempt_status: NvdSyncAttemptStatus = "never"
    last_fetched_count: int = 0


class CollectionManifest(BaseModel):
    """Persistent manifest tracking active embedding spec and incremental sync watermarks."""

    model_config = ConfigDict(extra="forbid")

    manifest_version: str = "1.0"
    embedding_provider: str
    embedding_model: str
    embedding_dim: int = Field(ge=8, le=8192)
    sparse_provider: str
    updated_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    source_last_sync: dict[str, str] = Field(default_factory=dict)
    nvd_sync: NvdSyncState = Field(default_factory=NvdSyncState)
