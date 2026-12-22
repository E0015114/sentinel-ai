"""Separated, idempotent, versioned IngestionManager with atomic NVD watermark tracking."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.ports.retriever import KnowledgeCollection
from sentinel_ai.rag.chunking import chunk_document
from sentinel_ai.rag.ingestion.feed_client import FeedHttpClient
from sentinel_ai.rag.ingestion.incident_ingestor import (
    DEFAULT_INCIDENTS_DIR,
    load_incident_documents,
)
from sentinel_ai.rag.ingestion.mitre_ingestor import (
    DEFAULT_MITRE_STIX_SEED_PATH,
    load_mitre_documents_from_file,
    parse_mitre_stix_bundle,
)
from sentinel_ai.rag.ingestion.playbook_sigma_ingestor import (
    DEFAULT_RUNBOOKS_DIR,
    DEFAULT_SIGMA_DIR,
    load_runbook_documents,
    load_sigma_rule_documents,
)
from sentinel_ai.rag.ingestion.vulnerability_ingestor import (
    DEFAULT_CISA_KEV_SEED_PATH,
    DEFAULT_NVD_CVE_SEED_PATH,
    compute_nvd_sync_window,
    load_cisa_kev_documents_from_file,
    load_nvd_documents_from_file,
    parse_cisa_kev_catalog,
    parse_nvd_cve_response,
)
from sentinel_ai.rag.models import (
    CollectionManifest,
    IngestionStats,
    KnowledgeChunk,
    KnowledgeDocument,
    NvdSyncAttemptStatus,
)
from sentinel_ai.rag.qdrant_store import QdrantKnowledgeStore

logger = get_logger(__name__)

IngestionSourceName = Literal["mitre", "kev", "nvd", "sigma", "runbooks", "incidents"]
ALL_INGESTION_SOURCES: tuple[IngestionSourceName, ...] = (
    "mitre",
    "kev",
    "nvd",
    "sigma",
    "runbooks",
    "incidents",
)


@dataclass(frozen=True)
class IngestionOptions:
    """Explicit configuration for an ingestion run (offline seed by default; opt-in live sync)."""

    sources: tuple[IngestionSourceName, ...] = ALL_INGESTION_SOURCES
    live: bool = False
    force: bool = False
    recreate: bool = False
    stix_file: Path | None = None
    kev_file: Path | None = None
    nvd_file: Path | None = None
    sigma_dir: Path | None = None
    runbooks_dir: Path | None = None
    incidents_dir: Path | None = None
    nvd_days: int = 7
    nvd_overlap_minutes: int | None = None
    nvd_max_results: int | None = None
    cve_ids: tuple[str, ...] = field(default_factory=tuple)


class IngestionSummary(BaseModel):
    """Aggregate report returned by IngestionManager.run()."""

    model_config = ConfigDict(extra="forbid")

    started_at: str
    completed_at: str
    embedding_provider: str
    embedding_model: str
    embedding_dim: int
    sparse_provider: str
    stats: list[IngestionStats] = Field(default_factory=list)
    collection_counts: dict[str, int] = Field(default_factory=dict)

    @property
    def total_upserted(self) -> int:
        return sum(s.chunks_upserted for s in self.stats)

    @property
    def total_skipped(self) -> int:
        return sum(s.chunks_skipped for s in self.stats)


class IngestionManager:
    """Orchestrates deduplicated, versioned, incremental ingestion into Qdrant."""

    def __init__(
        self,
        store: QdrantKnowledgeStore,
        *,
        settings: Settings | None = None,
        feed_client: FeedHttpClient | None = None,
    ) -> None:
        self._store = store
        self._settings = settings
        self._feed_client = feed_client

    def _prepare_manifest(self, *, recreate: bool) -> CollectionManifest:
        existing = self._store.validate_consistency(recreate=recreate)
        if existing is not None and not recreate:
            return existing
        return self._store.build_current_manifest()

    def ingest_documents(
        self,
        documents: list[KnowledgeDocument],
        *,
        source_name: str,
        collection: KnowledgeCollection,
        force: bool = False,
        recreate: bool = False,
        initial_errors: list[str] | None = None,
    ) -> IngestionStats:
        """Deduplicate, chunk, incrementally skip unchanged, upsert, and prune orphan chunks."""
        self._store.ensure_collection(collection, recreate=recreate)

        stats = IngestionStats(
            source_name=source_name,
            collection=collection,
            documents_seen=len(documents),
            errors=list(initial_errors or []),
        )

        # 1. Deduplicate documents within batch by (source, external_id), keeping latest version
        deduped_docs: dict[tuple[str, str], KnowledgeDocument] = {}
        for doc in documents:
            key = (doc.source, doc.external_id)
            prev = deduped_docs.get(key)
            if prev is None:
                deduped_docs[key] = doc
            else:
                stats.duplicates_dropped += 1
                if doc.document_version >= prev.document_version:
                    deduped_docs[key] = doc

        # 2. Chunk documents and track per-(source, external_id) chunk counts for orphan pruning
        now_dt = datetime.now(UTC)
        all_chunks: list[KnowledgeChunk] = []
        doc_chunk_counts: dict[tuple[str, str], int] = {}
        seen_chunk_ids: set[str] = set()

        for doc in deduped_docs.values():
            chunks = chunk_document(doc, ingested_at=now_dt)
            doc_chunk_counts[(doc.source, doc.external_id)] = len(chunks)
            for chunk in chunks:
                if chunk.chunk_id in seen_chunk_ids:
                    stats.duplicates_dropped += 1
                    continue
                seen_chunk_ids.add(chunk.chunk_id)
                all_chunks.append(chunk)

        stats.chunks_total = len(all_chunks)
        if not all_chunks:
            return stats

        # 3. Incremental skip-unchanged lookup
        existing_states = (
            {}
            if (force or recreate)
            else self._store.get_existing_chunk_states(
                collection,
                [c.point_id for c in all_chunks],
            )
        )

        chunks_to_upsert: list[KnowledgeChunk] = []
        updated_doc_keys: set[tuple[str, str]] = set()
        for chunk in all_chunks:
            prev_state = existing_states.get(chunk.point_id)
            if (
                prev_state is not None
                and prev_state[0] == chunk.content_hash
                and prev_state[1] == chunk.document_version
            ):
                stats.chunks_skipped += 1
            else:
                chunks_to_upsert.append(chunk)
                updated_doc_keys.add((chunk.source, chunk.external_id))

        # 4. Embed & upsert only changed/new chunks
        if chunks_to_upsert:
            texts = [c.content for c in chunks_to_upsert]
            dense_vecs = self._store.dense_provider.embed_documents(texts)
            sparse_vecs = self._store.sparse_provider.embed_documents(texts)
            stats.chunks_upserted = self._store.upsert_chunks(
                collection,
                chunks_to_upsert,
                dense_vectors=dense_vecs,
                sparse_vectors=sparse_vecs,
            )

        # 5. Prune stale trailing orphan chunks for documents that changed or shrank
        prune_keys = updated_doc_keys | set(doc_chunk_counts.keys())
        for src, ext_id in prune_keys:
            valid_count = doc_chunk_counts[(src, ext_id)]
            stats.chunks_deleted_orphans += self._store.delete_orphan_chunks(
                collection,
                source=src,
                external_id=ext_id,
                valid_chunk_count=valid_count,
            )

        logger.info(
            "rag_source_ingested",
            source=source_name,
            collection=collection,
            documents=stats.documents_seen,
            upserted=stats.chunks_upserted,
            skipped=stats.chunks_skipped,
            orphans_deleted=stats.chunks_deleted_orphans,
            duplicates_dropped=stats.duplicates_dropped,
        )
        return stats

    def _run_live_nvd_sync(
        self,
        *,
        client: FeedHttpClient,
        manifest: CollectionManifest,
        options: IngestionOptions,
        kev_cve_ids: set[str],
        recreate_collection: bool,
    ) -> IngestionStats:
        """Execute paginated live NVD sync without advancing manifest watermark prematurely."""
        now_dt = datetime.now(UTC)
        overlap = (
            options.nvd_overlap_minutes
            if options.nvd_overlap_minutes is not None
            else (
                self._settings.sentinel_nvd_sync_overlap_minutes
                if self._settings is not None
                else 15
            )
        )
        mod_start, mod_end = compute_nvd_sync_window(
            last_successful_mod_end=manifest.nvd_sync.last_successful_mod_end,
            now=now_dt,
            default_days=options.nvd_days,
            overlap_minutes=overlap,
        )

        aggregate = IngestionStats(source_name="nvd", collection="vulnerabilities")
        attempt_status: NvdSyncAttemptStatus = "failed"
        fetched_total = 0
        expected_total: int | None = None
        recreate_first = recreate_collection

        try:
            page_iter = client.iter_nvd_pages(
                mod_start=None if options.cve_ids else mod_start,
                mod_end=None if options.cve_ids else mod_end,
                cve_ids=list(options.cve_ids) if options.cve_ids else None,
                max_results=options.nvd_max_results,
            )
            for page in page_iter:
                expected_total = page.total_results
                fetched_total += page.returned_count
                docs = parse_nvd_cve_response(page.payload, kev_cve_ids=kev_cve_ids)
                page_stats = self.ingest_documents(
                    docs,
                    source_name="nvd",
                    collection="vulnerabilities",
                    force=options.force,
                    recreate=recreate_first,
                )
                recreate_first = False
                aggregate.documents_seen += page_stats.documents_seen
                aggregate.chunks_total += page_stats.chunks_total
                aggregate.chunks_upserted += page_stats.chunks_upserted
                aggregate.chunks_skipped += page_stats.chunks_skipped
                aggregate.chunks_deleted_orphans += page_stats.chunks_deleted_orphans
                aggregate.duplicates_dropped += page_stats.duplicates_dropped
                aggregate.errors.extend(page_stats.errors)

            truncated = (
                options.nvd_max_results is not None
                and expected_total is not None
                and fetched_total < expected_total
            )
            attempt_status = "truncated" if truncated else "completed"
        except KeyboardInterrupt:
            attempt_status = "interrupted"
            aggregate.errors.append(
                "NVD live sync interrupted; previously ingested pages preserved and "
                "manifest watermark was NOT advanced."
            )
        except Exception as exc:
            attempt_status = "failed"
            aggregate.errors.append(
                f"NVD live sync failed ({type(exc).__name__}: {exc}); "
                "manifest watermark was NOT advanced."
            )
            logger.warning(
                "nvd_live_sync_failed",
                error_type=type(exc).__name__,
                fetched_before_failure=fetched_total,
            )

        manifest.nvd_sync.last_attempt_at = now_dt.isoformat()
        manifest.nvd_sync.last_attempt_status = attempt_status
        manifest.nvd_sync.last_fetched_count = fetched_total

        # CRITICAL: Advance watermark ONLY on complete, uninterrupted, non-truncated window sync
        if attempt_status == "completed" and not options.cve_ids:
            manifest.nvd_sync.last_successful_mod_end = mod_end.isoformat()
            manifest.source_last_sync["nvd"] = mod_end.isoformat()

        return aggregate

    def run(self, options: IngestionOptions | None = None) -> IngestionSummary:
        """Execute ingestion for all requested sources and persist manifest atomically."""
        opts = options or IngestionOptions()
        started_at = datetime.now(UTC).isoformat()
        manifest = self._prepare_manifest(recreate=opts.recreate)

        recreated_collections: set[KnowledgeCollection] = set()

        def _should_recreate(col: KnowledgeCollection) -> bool:
            if not opts.recreate or col in recreated_collections:
                return False
            recreated_collections.add(col)
            return True

        nvd_key = (
            self._settings.nvd_api_key.get_secret_value()
            if self._settings is not None and self._settings.nvd_api_key is not None
            else None
        )
        owns_feed_client = self._feed_client is None and opts.live
        feed_client = (
            self._feed_client
            if self._feed_client is not None
            else (FeedHttpClient(nvd_api_key=nvd_key) if opts.live else None)
        )

        all_stats: list[IngestionStats] = []
        kev_cve_ids: set[str] = set()

        try:
            # Run KEV before NVD when both are selected so NVD records get KEV cross-references
            ordered_sources = list(opts.sources)
            if "kev" in ordered_sources and "nvd" in ordered_sources:
                ordered_sources.remove("kev")
                ordered_sources.insert(ordered_sources.index("nvd"), "kev")

            for src in ordered_sources:
                now_iso = datetime.now(UTC).isoformat()

                if src == "mitre":
                    if opts.stix_file is not None:
                        docs = load_mitre_documents_from_file(opts.stix_file)
                    elif opts.live and feed_client is not None:
                        docs = parse_mitre_stix_bundle(feed_client.fetch_mitre_stix())
                    else:
                        docs = load_mitre_documents_from_file(DEFAULT_MITRE_STIX_SEED_PATH)
                    all_stats.append(
                        self.ingest_documents(
                            docs,
                            source_name="mitre",
                            collection="mitre_attack",
                            force=opts.force,
                            recreate=_should_recreate("mitre_attack"),
                        )
                    )
                    manifest.source_last_sync["mitre"] = now_iso

                elif src == "kev":
                    if opts.kev_file is not None:
                        docs = load_cisa_kev_documents_from_file(opts.kev_file)
                    elif opts.live and feed_client is not None:
                        docs = parse_cisa_kev_catalog(feed_client.fetch_cisa_kev())
                    else:
                        docs = load_cisa_kev_documents_from_file(DEFAULT_CISA_KEV_SEED_PATH)
                    kev_cve_ids.update(d.external_id for d in docs)
                    all_stats.append(
                        self.ingest_documents(
                            docs,
                            source_name="kev",
                            collection="vulnerabilities",
                            force=opts.force,
                            recreate=_should_recreate("vulnerabilities"),
                        )
                    )
                    manifest.source_last_sync["kev"] = now_iso

                elif src == "nvd":
                    if not kev_cve_ids and DEFAULT_CISA_KEV_SEED_PATH.exists():
                        kev_cve_ids.update(
                            d.external_id
                            for d in load_cisa_kev_documents_from_file(DEFAULT_CISA_KEV_SEED_PATH)
                        )
                    if opts.nvd_file is not None:
                        docs = load_nvd_documents_from_file(opts.nvd_file, kev_cve_ids=kev_cve_ids)
                        all_stats.append(
                            self.ingest_documents(
                                docs,
                                source_name="nvd",
                                collection="vulnerabilities",
                                force=opts.force,
                                recreate=_should_recreate("vulnerabilities"),
                            )
                        )
                        manifest.source_last_sync["nvd"] = now_iso
                    elif opts.live and feed_client is not None:
                        all_stats.append(
                            self._run_live_nvd_sync(
                                client=feed_client,
                                manifest=manifest,
                                options=opts,
                                kev_cve_ids=kev_cve_ids,
                                recreate_collection=_should_recreate("vulnerabilities"),
                            )
                        )
                    else:
                        docs = load_nvd_documents_from_file(
                            DEFAULT_NVD_CVE_SEED_PATH,
                            kev_cve_ids=kev_cve_ids,
                        )
                        all_stats.append(
                            self.ingest_documents(
                                docs,
                                source_name="nvd",
                                collection="vulnerabilities",
                                force=opts.force,
                                recreate=_should_recreate("vulnerabilities"),
                            )
                        )
                        manifest.source_last_sync["nvd"] = now_iso

                elif src == "sigma":
                    sigma_dir = opts.sigma_dir or DEFAULT_SIGMA_DIR
                    docs, parse_errors = load_sigma_rule_documents(sigma_dir, skip_invalid=True)
                    all_stats.append(
                        self.ingest_documents(
                            docs,
                            source_name="sigma",
                            collection="playbooks_rules",
                            force=opts.force,
                            recreate=_should_recreate("playbooks_rules"),
                            initial_errors=parse_errors,
                        )
                    )
                    manifest.source_last_sync["sigma"] = now_iso

                elif src == "runbooks":
                    runbooks_dir = opts.runbooks_dir or DEFAULT_RUNBOOKS_DIR
                    docs = load_runbook_documents(runbooks_dir)
                    all_stats.append(
                        self.ingest_documents(
                            docs,
                            source_name="runbooks",
                            collection="playbooks_rules",
                            force=opts.force,
                            recreate=_should_recreate("playbooks_rules"),
                        )
                    )
                    manifest.source_last_sync["runbooks"] = now_iso

                elif src == "incidents":
                    incidents_dir = opts.incidents_dir or DEFAULT_INCIDENTS_DIR
                    docs = load_incident_documents(incidents_dir)
                    all_stats.append(
                        self.ingest_documents(
                            docs,
                            source_name="incidents",
                            collection="incident_knowledge",
                            force=opts.force,
                            recreate=_should_recreate("incident_knowledge"),
                        )
                    )
                    manifest.source_last_sync["incidents"] = now_iso
        finally:
            if owns_feed_client and feed_client is not None:
                feed_client.close()

        manifest.updated_at = datetime.now(UTC).isoformat()
        self._store.save_manifest(manifest)

        counts = {
            col: self._store.count_points(col)
            for col in ("mitre_attack", "vulnerabilities", "playbooks_rules", "incident_knowledge")
        }
        return IngestionSummary(
            started_at=started_at,
            completed_at=datetime.now(UTC).isoformat(),
            embedding_provider=self._store.dense_provider.provider_name,
            embedding_model=self._store.dense_provider.model_name,
            embedding_dim=self._store.dense_provider.dimension,
            sparse_provider=self._store.sparse_provider.provider_name,
            stats=all_stats,
            collection_counts=counts,
        )
