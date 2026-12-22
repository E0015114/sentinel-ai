"""Unit tests for Phase 4 ingestion idempotency, versioning, synthetic labeling, and NVD sync."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest

from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.ports.retriever import MetadataFilter
from sentinel_ai.rag.embeddings import CyberTFBM25SparseProvider, HashDenseProvider
from sentinel_ai.rag.ingestion.feed_client import FeedHttpClient
from sentinel_ai.rag.ingestion.manager import IngestionManager, IngestionOptions
from sentinel_ai.rag.ingestion.vulnerability_ingestor import compute_nvd_sync_window
from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, QdrantKnowledgeStore


def _make_nvd_page_payload(cve_ids: list[str], *, total_results: int, start_index: int) -> dict:
    return {
        "resultsPerPage": len(cve_ids),
        "startIndex": start_index,
        "totalResults": total_results,
        "version": "2.0",
        "vulnerabilities": [
            {
                "cve": {
                    "id": cid,
                    "published": "2026-12-01T00:00:00.000",
                    "lastModified": "2026-12-19T12:00:00.000",
                    "descriptions": [
                        {
                            "lang": "en",
                            "value": f"Test vulnerability description for {cid} remote execution.",
                        }
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 9.1,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            }
                        ]
                    },
                }
            }
            for cid in cve_ids
        ],
    }


@pytest.mark.unit
async def test_offline_seed_ingestion_idempotency_version_update_and_synthetic_labels(
    tmp_path: Path,
) -> None:
    qdrant_dir = tmp_path / "qdrant"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_qdrant_path=str(qdrant_dir),
    )
    dense = HashDenseProvider(dimension=64)
    sparse = CyberTFBM25SparseProvider()

    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        manager = IngestionManager(store, settings=settings)

        # 1. First ingestion across all 6 offline sources -> all 4 logical collections populated
        first = manager.run(IngestionOptions())
        assert first.total_upserted > 0
        assert first.total_skipped == 0
        assert first.collection_counts["mitre_attack"] > 0
        assert first.collection_counts["vulnerabilities"] > 0
        assert first.collection_counts["playbooks_rules"] > 0
        assert first.collection_counts["incident_knowledge"] > 0

        # 2. Re-running identical ingestion skips 100% of chunks with 0 duplicates
        second = manager.run(IngestionOptions())
        assert second.total_upserted == 0
        assert second.total_skipped == first.total_upserted
        assert second.collection_counts == first.collection_counts

        # 3. Verify all incident_knowledge chunks carry explicit synthetic/demo metadata & banner
        retriever = QdrantKnowledgeRetriever(store, owns_store=False)
        inc_hits = await retriever.hybrid_search(
            collection="incident_knowledge",
            query_text="PowerShell C2 workstation",
            top_k=5,
        )
        assert inc_hits
        assert all(hit.is_synthetic is True for hit in inc_hits)
        assert all(hit.metadata.get("data_origin") == "synthetic_demo" for hit in inc_hits)
        assert all("SYNTHETIC DEMO" in hit.title.upper() for hit in inc_hits)

        # 4. Verify KEV + NVD coexistence & metadata filters
        kev_hits = await retriever.hybrid_search(
            collection="vulnerabilities",
            query_text="CVE-2023-23397 Outlook NTLM",
            filters=MetadataFilter(external_ids=["CVE-2023-23397"], is_kev=True),
            top_k=5,
        )
        assert len(kev_hits) == 2  # both cisa_kev and nvd_cve cross-referenced as is_kev=True
        assert {h.source for h in kev_hits} == {"cisa_kev", "nvd_cve"}

        # 5. Version update that shrinks a runbook deletes trailing orphan chunks cleanly
        rb_dir = tmp_path / "runbooks"
        rb_dir.mkdir()
        rb_file = rb_dir / "custom_rb.md"
        rb_file.write_text(
            "---\nid: rb-custom-1\ntitle: Custom Runbook\nversion: '1.0'\n"
            "category: malware\n---\n\n## Step 1\nFirst.\n\n"
            "## Step 2\nSecond.\n\n## Step 3\nThird.\n",
            encoding="utf-8",
        )
        s1 = manager.run(IngestionOptions(sources=("runbooks",), runbooks_dir=rb_dir))
        assert s1.stats[0].chunks_upserted == 3

        rb_file.write_text(
            "---\nid: rb-custom-1\ntitle: Custom Runbook\nversion: '2.0'\n"
            "category: malware\n---\n\n## Step 1\nConsolidated single section.\n",
            encoding="utf-8",
        )
        s2 = manager.run(IngestionOptions(sources=("runbooks",), runbooks_dir=rb_dir))
        assert s2.stats[0].chunks_upserted == 1
        assert s2.stats[0].chunks_deleted_orphans == 2


@pytest.mark.unit
def test_nvd_live_sync_overlap_pagination_rate_limit_and_atomic_watermark(tmp_path: Path) -> None:
    # 1. Verify overlap window math
    now = datetime(2026, 12, 22, 12, 0, 0, tzinfo=UTC)
    prev_end = "2026-12-21T10:00:00+00:00"
    start, end = compute_nvd_sync_window(
        last_successful_mod_end=prev_end,
        now=now,
        overlap_minutes=15,
    )
    assert start == datetime(2026, 12, 21, 9, 45, 0, tzinfo=UTC)
    assert end == now

    # 2. Paginated live sync with transient 429 retry advances watermark ONLY after full completion
    qdrant_dir = tmp_path / "qdrant_nvd"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_qdrant_path=str(qdrant_dir),
        sentinel_nvd_sync_overlap_minutes=15,
    )
    dense = HashDenseProvider(dimension=64)
    sparse = CyberTFBM25SparseProvider()

    call_log: list[dict[str, str]] = []
    retry_triggered = {"done": False}

    def paginated_handler(request: httpx.Request) -> httpx.Response:
        params = dict(request.url.params)
        call_log.append(params)
        start_idx = int(params.get("startIndex", "0"))
        if start_idx == 0 and not retry_triggered["done"]:
            retry_triggered["done"] = True
            return httpx.Response(429, headers={"Retry-After": "0"})
        if start_idx == 0:
            return httpx.Response(
                200,
                json=_make_nvd_page_payload(
                    ["CVE-2026-1001", "CVE-2026-1002"],
                    total_results=3,
                    start_index=0,
                ),
            )
        return httpx.Response(
            200,
            json=_make_nvd_page_payload(
                ["CVE-2026-1003"],
                total_results=3,
                start_index=2,
            ),
        )

    client = FeedHttpClient(
        transport=httpx.MockTransport(paginated_handler),
        nvd_delay_sec=0.0,
        sleep_fn=lambda _s: None,
    )

    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        manager = IngestionManager(store, settings=settings, feed_client=client)

        # Truncated run (--nvd-max-results=2 < totalResults=3) MUST NOT advance watermark
        trunc = manager.run(
            IngestionOptions(sources=("nvd",), live=True, nvd_max_results=2)
        )
        assert trunc.stats[0].chunks_upserted == 2
        manifest_after_trunc = store.load_manifest()
        assert manifest_after_trunc is not None
        assert manifest_after_trunc.nvd_sync.last_attempt_status == "truncated"
        assert manifest_after_trunc.nvd_sync.last_successful_mod_end is None

        # Full uninterrupted run completes both pages -> advances watermark
        full = manager.run(IngestionOptions(sources=("nvd",), live=True))
        assert full.stats[0].documents_seen == 3
        manifest_after_full = store.load_manifest()
        assert manifest_after_full is not None
        assert manifest_after_full.nvd_sync.last_attempt_status == "completed"
        committed_watermark = manifest_after_full.nvd_sync.last_successful_mod_end
        assert committed_watermark is not None

        # Failing mid-sync on page 2 MUST NOT advance watermark beyond committed_watermark
        def failing_page2_handler(request: httpx.Request) -> httpx.Response:
            start_idx = int(request.url.params.get("startIndex", "0"))
            if start_idx == 0:
                return httpx.Response(
                    200,
                    json=_make_nvd_page_payload(
                        ["CVE-2026-2001"],
                        total_results=2,
                        start_index=0,
                    ),
                )
            return httpx.Response(500, text="upstream boom")

        fail_client = FeedHttpClient(
            transport=httpx.MockTransport(failing_page2_handler),
            nvd_delay_sec=0.0,
            sleep_fn=lambda _s: None,
        )
        fail_manager = IngestionManager(store, settings=settings, feed_client=fail_client)
        fail_res = fail_manager.run(IngestionOptions(sources=("nvd",), live=True))
        assert fail_res.stats[0].errors
        manifest_after_fail = store.load_manifest()
        assert manifest_after_fail is not None
        assert manifest_after_fail.nvd_sync.last_attempt_status == "failed"
        assert manifest_after_fail.nvd_sync.last_successful_mod_end == committed_watermark
        # Page 1 CVE was still safely persisted before page 2 failed!
        assert store.count_points("vulnerabilities") == 4

    # Verify manifest JSON is clean and valid
    raw_manifest = json.loads((qdrant_dir / "ingestion_manifest.json").read_text(encoding="utf-8"))
    assert raw_manifest["nvd_sync"]["last_successful_mod_end"] == committed_watermark
    assert timedelta(minutes=15) == timedelta(minutes=settings.sentinel_nvd_sync_overlap_minutes)
