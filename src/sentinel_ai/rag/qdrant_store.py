"""Local persistent / server Qdrant store and hybrid RRF KnowledgeRetriever."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import TracebackType

from qdrant_client import QdrantClient, models

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import KnowledgeStoreError, KnowledgeStoreLockError
from sentinel_ai.domain.ports.retriever import (
    KnowledgeCollection,
    KnowledgeRetriever,
    MetadataFilter,
)
from sentinel_ai.domain.schemas.investigation import RetrievedChunk
from sentinel_ai.rag.embeddings import (
    DenseEmbeddingProvider,
    SparseEmbeddingProvider,
    create_dense_embedding_provider,
    create_sparse_embedding_provider,
)
from sentinel_ai.rag.models import (
    ALL_KNOWLEDGE_COLLECTIONS,
    CollectionManifest,
    KnowledgeChunk,
    SparseEmbedding,
)

logger = get_logger(__name__)

DENSE_VECTOR_NAME = "dense"
SPARSE_VECTOR_NAME = "sparse"
MANIFEST_FILENAME = "ingestion_manifest.json"
_UPSERT_BATCH_SIZE = 64
_RETRIEVE_BATCH_SIZE = 256


def _is_lock_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    return (
        isinstance(exc, (BlockingIOError, PermissionError))
        or "already accessed by another instance" in msg
        or "portalocker" in msg
        or ("lock" in msg and "qdrant" in msg)
    )


def build_qdrant_filter(filters: MetadataFilter | None) -> models.Filter | None:
    """Translate a domain MetadataFilter into a strict Qdrant models.Filter."""
    if filters is None:
        return None

    must: list[models.Condition] = []

    if filters.source:
        must.append(
            models.FieldCondition(
                key="source",
                match=models.MatchValue(value=filters.source.strip()),
            )
        )
    if filters.document_type:
        must.append(
            models.FieldCondition(
                key="document_type",
                match=models.MatchValue(value=filters.document_type.strip()),
            )
        )
    if filters.external_ids:
        cleaned = [x.strip() for x in filters.external_ids if x.strip()]
        if cleaned:
            must.append(
                models.FieldCondition(
                    key="external_id",
                    match=models.MatchAny(any=cleaned),
                )
            )
    if filters.tactics:
        cleaned = [x.strip().lower() for x in filters.tactics if x.strip()]
        if cleaned:
            must.append(
                models.FieldCondition(
                    key="tactics",
                    match=models.MatchAny(any=cleaned),
                )
            )
    if filters.platforms:
        cleaned = [x.strip().lower() for x in filters.platforms if x.strip()]
        if cleaned:
            must.append(
                models.FieldCondition(
                    key="platforms",
                    match=models.MatchAny(any=cleaned),
                )
            )
    if filters.mitre_techniques:
        cleaned = [x.strip().upper() for x in filters.mitre_techniques if x.strip()]
        if cleaned:
            must.append(
                models.FieldCondition(
                    key="mitre_techniques",
                    match=models.MatchAny(any=cleaned),
                )
            )
    if filters.category:
        must.append(
            models.FieldCondition(
                key="category",
                match=models.MatchValue(value=filters.category.strip().lower()),
            )
        )
    if filters.severity:
        must.append(
            models.FieldCondition(
                key="severity",
                match=models.MatchValue(value=filters.severity.strip().lower()),
            )
        )
    if filters.source_version:
        must.append(
            models.FieldCondition(
                key="source_version",
                match=models.MatchValue(value=filters.source_version.strip()),
            )
        )
    if filters.tags:
        cleaned = [x.strip().lower() for x in filters.tags if x.strip()]
        if cleaned:
            must.append(
                models.FieldCondition(
                    key="tags",
                    match=models.MatchAny(any=cleaned),
                )
            )
    if filters.is_kev is not None:
        must.append(
            models.FieldCondition(
                key="is_kev",
                match=models.MatchValue(value=filters.is_kev),
            )
        )
    if filters.min_cvss is not None:
        must.append(
            models.FieldCondition(
                key="cvss_score",
                range=models.Range(gte=float(filters.min_cvss)),
            )
        )

    if not must:
        return None
    return models.Filter(must=must)


class QdrantKnowledgeStore:
    """Manages Qdrant storage (embedded local persistent or server), manifest, and upserts."""

    def __init__(
        self,
        settings: Settings,
        *,
        dense_provider: DenseEmbeddingProvider | None = None,
        sparse_provider: SparseEmbeddingProvider | None = None,
        manifest_path: Path | None = None,
    ) -> None:
        self._settings = settings
        self._dense: DenseEmbeddingProvider = (
            dense_provider
            if dense_provider is not None
            else create_dense_embedding_provider(settings)
        )
        self._sparse: SparseEmbeddingProvider = (
            sparse_provider
            if sparse_provider is not None
            else create_sparse_embedding_provider(settings)
        )
        self._storage_path = Path(settings.sentinel_qdrant_path)
        self._manifest_path = (
            manifest_path
            if manifest_path is not None
            else self._storage_path / MANIFEST_FILENAME
        )
        self._client: QdrantClient | None = None
        self._validated_collections: set[str] = set()

    @property
    def dense_provider(self) -> DenseEmbeddingProvider:
        return self._dense

    @property
    def sparse_provider(self) -> SparseEmbeddingProvider:
        return self._sparse

    @property
    def manifest_path(self) -> Path:
        return self._manifest_path

    def _open_client(self) -> QdrantClient:
        if self._client is not None:
            return self._client

        try:
            if self._settings.sentinel_qdrant_mode == "server":
                if not self._settings.sentinel_qdrant_url:
                    raise KnowledgeStoreError(
                        "SENTINEL_QDRANT_URL is required when SENTINEL_QDRANT_MODE=server."
                    )
                self._client = QdrantClient(url=self._settings.sentinel_qdrant_url, timeout=15)
            else:
                self._storage_path.mkdir(parents=True, exist_ok=True)
                self._client = QdrantClient(path=str(self._storage_path))
        except KnowledgeStoreError:
            raise
        except Exception as exc:
            if _is_lock_error(exc):
                raise KnowledgeStoreLockError(
                    f"Embedded Qdrant storage at '{self._storage_path}' is locked by another "
                    "running process. Close other SentinelAI CLI/API processes before retrying.",
                    details={"qdrant_path": str(self._storage_path)},
                ) from exc
            raise KnowledgeStoreError(
                f"Failed to initialize Qdrant client ({self._settings.sentinel_qdrant_mode}): "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        return self._client

    def close(self) -> None:
        """Close the Qdrant client and release Windows local file locks cleanly."""
        if self._client is not None:
            try:
                self._client.close()
            finally:
                self._client = None
                self._validated_collections.clear()

    def __enter__(self) -> QdrantKnowledgeStore:
        self._open_client()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def load_manifest(self) -> CollectionManifest | None:
        """Load the persisted ingestion manifest if present."""
        if not self._manifest_path.exists():
            return None
        try:
            raw = json.loads(self._manifest_path.read_text(encoding="utf-8"))
            return CollectionManifest.model_validate(raw)
        except Exception as exc:
            raise KnowledgeStoreError(
                f"Corrupted RAG ingestion manifest at '{self._manifest_path}': {exc}"
            ) from exc

    def save_manifest(self, manifest: CollectionManifest) -> None:
        """Atomically persist the ingestion manifest to disk."""
        self._manifest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._manifest_path.with_suffix(".json.tmp")
        tmp_path.write_text(manifest.model_dump_json(indent=2), encoding="utf-8")
        tmp_path.replace(self._manifest_path)

    def build_current_manifest(self) -> CollectionManifest:
        """Construct a fresh manifest matching the active embedding & sparse configuration."""
        return CollectionManifest(
            embedding_provider=self._dense.provider_name,
            embedding_model=self._dense.model_name,
            embedding_dim=self._dense.dimension,
            sparse_provider=self._sparse.provider_name,
        )

    def _extract_collection_dense_dim(self, collection: KnowledgeCollection) -> int | None:
        client = self._open_client()
        if not client.collection_exists(collection):
            return None
        info = client.get_collection(collection)
        vectors = info.config.params.vectors
        if isinstance(vectors, dict) and DENSE_VECTOR_NAME in vectors:
            return int(vectors[DENSE_VECTOR_NAME].size)
        return None

    def validate_consistency(
        self,
        *,
        collection: KnowledgeCollection | None = None,
        recreate: bool = False,
    ) -> CollectionManifest | None:
        """Validate active embedding/sparse config against manifest AND live Qdrant collections.

        Must run before BOTH ingestion and retrieval so provider/model/dimension drift fails
        loudly rather than silently corrupting vector similarity.
        """
        if recreate:
            return None

        manifest = self.load_manifest()
        if manifest is not None:
            mismatches: list[str] = []
            if manifest.embedding_provider != self._dense.provider_name:
                mismatches.append(
                    f"embedding_provider (manifest='{manifest.embedding_provider}', "
                    f"active='{self._dense.provider_name}')"
                )
            if manifest.embedding_model != self._dense.model_name:
                mismatches.append(
                    f"embedding_model (manifest='{manifest.embedding_model}', "
                    f"active='{self._dense.model_name}')"
                )
            if manifest.embedding_dim != self._dense.dimension:
                mismatches.append(
                    f"embedding_dim (manifest={manifest.embedding_dim}, "
                    f"active={self._dense.dimension})"
                )
            if manifest.sparse_provider != self._sparse.provider_name:
                mismatches.append(
                    f"sparse_provider (manifest='{manifest.sparse_provider}', "
                    f"active='{self._sparse.provider_name}')"
                )
            if mismatches:
                raise KnowledgeStoreError(
                    "Qdrant RAG configuration mismatch against ingestion manifest: "
                    + "; ".join(mismatches)
                    + ". Restore previous embedding settings or re-ingest with "
                    "`sentinel ingest --all --recreate`.",
                    details={"mismatches": mismatches},
                )

        targets: tuple[KnowledgeCollection, ...] = (
            (collection,) if collection is not None else ALL_KNOWLEDGE_COLLECTIONS
        )
        for col in targets:
            actual_dim = self._extract_collection_dense_dim(col)
            if actual_dim is not None and actual_dim != self._dense.dimension:
                raise KnowledgeStoreError(
                    f"Qdrant collection '{col}' has dense vector dimension {actual_dim}, "
                    f"but active embedding provider '{self._dense.provider_name}/"
                    f"{self._dense.model_name}' requires {self._dense.dimension}. "
                    "Run `sentinel ingest --all --recreate` to rebuild collections.",
                    details={
                        "collection": col,
                        "actual_dim": actual_dim,
                        "expected_dim": self._dense.dimension,
                    },
                )
            self._validated_collections.add(col)

        return manifest

    def collection_exists(self, collection: KnowledgeCollection) -> bool:
        """Return True if the target logical Qdrant collection exists."""
        return bool(self._open_client().collection_exists(collection))

    def ensure_collection(
        self,
        collection: KnowledgeCollection,
        *,
        recreate: bool = False,
    ) -> None:
        """Ensure a Qdrant collection exists with named dense + sparse Modifier.IDF config."""
        client = self._open_client()
        exists = bool(client.collection_exists(collection))
        if exists and recreate:
            client.delete_collection(collection)
            exists = False
            self._validated_collections.discard(collection)

        if not exists:
            client.create_collection(
                collection_name=collection,
                vectors_config={
                    DENSE_VECTOR_NAME: models.VectorParams(
                        size=self._dense.dimension,
                        distance=models.Distance.COSINE,
                    )
                },
                sparse_vectors_config={
                    SPARSE_VECTOR_NAME: models.SparseVectorParams(
                        modifier=models.Modifier.IDF,
                    )
                },
            )
            logger.info(
                "qdrant_collection_created",
                collection=collection,
                dense_dim=self._dense.dimension,
                sparse_modifier="idf",
            )
        else:
            self.validate_consistency(collection=collection, recreate=False)

    def get_existing_chunk_states(
        self,
        collection: KnowledgeCollection,
        point_ids: list[str],
    ) -> dict[str, tuple[str, str]]:
        """Retrieve existing {point_id: (content_hash, document_version)} without vectors."""
        if not point_ids or not self.collection_exists(collection):
            return {}

        client = self._open_client()
        states: dict[str, tuple[str, str]] = {}
        for start in range(0, len(point_ids), _RETRIEVE_BATCH_SIZE):
            batch_ids = point_ids[start : start + _RETRIEVE_BATCH_SIZE]
            records = client.retrieve(
                collection_name=collection,
                ids=batch_ids,
                with_payload=["content_hash", "document_version"],
                with_vectors=False,
            )
            for rec in records:
                payload = rec.payload or {}
                c_hash = str(payload.get("content_hash") or "")
                d_ver = str(payload.get("document_version") or "")
                states[str(rec.id)] = (c_hash, d_ver)
        return states

    def upsert_chunks(
        self,
        collection: KnowledgeCollection,
        chunks: list[KnowledgeChunk],
        *,
        dense_vectors: list[list[float]],
        sparse_vectors: list[SparseEmbedding],
    ) -> int:
        """Upsert hybrid dense+sparse chunk points in bounded batches."""
        if not chunks:
            return 0
        if not (len(chunks) == len(dense_vectors) == len(sparse_vectors)):
            raise KnowledgeStoreError("Mismatch between chunks and dense/sparse vector lengths.")

        client = self._open_client()
        total_upserted = 0
        for start in range(0, len(chunks), _UPSERT_BATCH_SIZE):
            end = start + _UPSERT_BATCH_SIZE
            points: list[models.PointStruct] = []
            for chunk, d_vec, s_vec in zip(
                chunks[start:end],
                dense_vectors[start:end],
                sparse_vectors[start:end],
                strict=True,
            ):
                points.append(
                    models.PointStruct(
                        id=chunk.point_id,
                        vector={
                            DENSE_VECTOR_NAME: d_vec,
                            SPARSE_VECTOR_NAME: models.SparseVector(
                                indices=s_vec.indices,
                                values=s_vec.values,
                            ),
                        },
                        payload=chunk.to_qdrant_payload(),
                    )
                )
            client.upsert(collection_name=collection, points=points, wait=True)
            total_upserted += len(points)
        return total_upserted

    def delete_orphan_chunks(
        self,
        collection: KnowledgeCollection,
        *,
        source: str,
        external_id: str,
        valid_chunk_count: int,
    ) -> int:
        """Delete stale trailing chunks (chunk_index >= valid_chunk_count) after document shrink."""
        if not self.collection_exists(collection):
            return 0

        client = self._open_client()
        orphan_filter = models.Filter(
            must=[
                models.FieldCondition(key="source", match=models.MatchValue(value=source)),
                models.FieldCondition(
                    key="external_id",
                    match=models.MatchValue(value=external_id),
                ),
                models.FieldCondition(
                    key="chunk_index",
                    range=models.Range(gte=valid_chunk_count),
                ),
            ]
        )
        matched = client.count(
            collection_name=collection,
            count_filter=orphan_filter,
            exact=True,
        ).count
        if matched <= 0:
            return 0

        client.delete(
            collection_name=collection,
            points_selector=models.FilterSelector(filter=orphan_filter),
            wait=True,
        )
        return int(matched)

    def count_points(self, collection: KnowledgeCollection) -> int:
        """Return exact point count for a collection (0 if collection does not exist)."""
        if not self.collection_exists(collection):
            return 0
        return int(self._open_client().count(collection_name=collection, exact=True).count)

    def hybrid_search_sync(
        self,
        *,
        collection: KnowledgeCollection,
        query_text: str,
        filters: MetadataFilter | None = None,
        top_k: int = 5,
    ) -> list[RetrievedChunk]:
        """Execute synchronous Dense + Sparse IDF RRF hybrid search on Qdrant."""
        if top_k <= 0 or not query_text.strip():
            return []

        if collection not in self._validated_collections:
            self.validate_consistency(collection=collection, recreate=False)

        if not self.collection_exists(collection):
            return []

        dense_vec = self._dense.embed_query(query_text)
        sparse_vec = self._sparse.embed_query(query_text)
        qfilter = build_qdrant_filter(filters)
        prefetch_limit = max(20, top_k * 4)

        prefetches: list[models.Prefetch] = [
            models.Prefetch(
                query=dense_vec,
                using=DENSE_VECTOR_NAME,
                filter=qfilter,
                limit=prefetch_limit,
            )
        ]
        if sparse_vec.indices:
            prefetches.append(
                models.Prefetch(
                    query=models.SparseVector(
                        indices=sparse_vec.indices,
                        values=sparse_vec.values,
                    ),
                    using=SPARSE_VECTOR_NAME,
                    filter=qfilter,
                    limit=prefetch_limit,
                )
            )

        client = self._open_client()
        response = client.query_points(
            collection_name=collection,
            prefetch=prefetches,
            query=models.FusionQuery(fusion=models.Fusion.RRF),
            limit=top_k,
            with_payload=True,
            with_vectors=False,
        )

        chunks: list[RetrievedChunk] = []
        for point in response.points:
            payload = point.payload or {}
            if not payload.get("chunk_id") or not payload.get("content"):
                continue
            chunks.append(
                KnowledgeChunk.to_retrieved_chunk(
                    payload,
                    collection=collection,
                    score=float(point.score),
                )
            )
        return chunks


class QdrantKnowledgeRetriever(KnowledgeRetriever):
    """Async KnowledgeRetriever port implementation backed by QdrantKnowledgeStore."""

    def __init__(self, store: QdrantKnowledgeStore, *, owns_store: bool = True) -> None:
        self._store = store
        self._owns_store = owns_store

    @property
    def store(self) -> QdrantKnowledgeStore:
        return self._store

    def close(self) -> None:
        """Close the underlying store if owned by this retriever."""
        if self._owns_store:
            self._store.close()

    def __enter__(self) -> QdrantKnowledgeRetriever:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    async def hybrid_search(
        self,
        *,
        collection: KnowledgeCollection,
        query_text: str,
        filters: MetadataFilter | None = None,
        top_k: int = 8,
    ) -> list[RetrievedChunk]:
        """Run dense + BM25-inspired sparse IDF RRF search off the async event loop."""
        return await asyncio.to_thread(
            self._store.hybrid_search_sync,
            collection=collection,
            query_text=query_text,
            filters=filters,
            top_k=top_k,
        )


def create_knowledge_retriever(
    settings: Settings,
    *,
    dense_provider: DenseEmbeddingProvider | None = None,
    sparse_provider: SparseEmbeddingProvider | None = None,
) -> QdrantKnowledgeRetriever:
    """Factory creating a read-only QdrantKnowledgeRetriever from application Settings."""
    store = QdrantKnowledgeStore(
        settings,
        dense_provider=dense_provider,
        sparse_provider=sparse_provider,
    )
    return QdrantKnowledgeRetriever(store, owns_store=True)
