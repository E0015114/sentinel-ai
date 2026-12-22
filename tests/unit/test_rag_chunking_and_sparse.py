"""Pure offline unit tests for Phase 4 embeddings, chunking, manifest validation, and Qdrant."""

from __future__ import annotations

from pathlib import Path

import pytest

from sentinel_ai.config.settings import EMBEDDING_PROVIDER_DEFAULTS, Settings
from sentinel_ai.domain.exceptions import IngestionError, KnowledgeStoreError
from sentinel_ai.domain.ports.retriever import MetadataFilter
from sentinel_ai.rag.chunking import chunk_document, make_chunk_id, make_point_id
from sentinel_ai.rag.embeddings import (
    CyberTFBM25SparseProvider,
    HashDenseProvider,
    stable_token_index,
    tokenize_cyber_text,
)
from sentinel_ai.rag.models import KnowledgeDocument
from sentinel_ai.rag.qdrant_store import QdrantKnowledgeRetriever, QdrantKnowledgeStore

VALID_SIGMA = """\
title: Encoded PowerShell Execution
id: 11111111-2222-3333-4444-555555555555
status: stable
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: '-enc'
  condition: selection
level: high
tags:
  - attack.execution
  - attack.t1059.001
"""


@pytest.mark.unit
def test_provider_specific_embedding_defaults_and_custom_dim_validation() -> None:
    for provider, expected in EMBEDDING_PROVIDER_DEFAULTS.items():
        settings = Settings(
            _env_file=None,  # type: ignore[call-arg]
            sentinel_embedding_provider=provider,
        )
        spec = settings.resolve_embedding_spec()
        assert spec.provider == provider
        assert spec.model_name == expected.model_name
        assert spec.dimension == expected.dimension

    # Unknown custom model without explicit dimension must fail loudly
    with pytest.raises(ValueError, match="SENTINEL_EMBEDDING_DIM"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            sentinel_embedding_provider="ollama",
            sentinel_embedding_model="custom-org-embed-v9",
        )

    custom = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_embedding_provider="ollama",
        sentinel_embedding_model="custom-org-embed-v9",
        sentinel_embedding_dim=512,
    )
    assert custom.resolve_embedding_spec().dimension == 512


@pytest.mark.unit
def test_cyber_tf_bm25_sparse_encoder_preserves_security_ids_and_is_deterministic() -> None:
    text = "Detected T1059.001 PowerShell and CVE-2024-3094 targeting lsass.exe with EventID 4688"
    tokens = tokenize_cyber_text(text)
    assert "t1059.001" in tokens
    assert "t1059" in tokens
    assert "cve-2024-3094" in tokens
    assert "lsass.exe" in tokens
    assert "lsass" in tokens
    assert "eventid:4688" in tokens
    assert "4688" in tokens

    # Deterministic 31-bit BLAKE2b index
    idx1 = stable_token_index("t1059.001")
    idx2 = stable_token_index("t1059.001")
    assert idx1 == idx2
    assert 0 <= idx1 <= 0x7FFF_FFFF

    encoder = CyberTFBM25SparseProvider()
    doc_vec = encoder.embed_documents([text])[0]
    query_vec = encoder.embed_query("T1059.001 CVE-2024-3094")
    assert doc_vec.indices == sorted(doc_vec.indices)
    assert len(doc_vec.indices) == len(doc_vec.values)
    assert stable_token_index("t1059.001") in doc_vec.indices
    assert stable_token_index("cve-2024-3094") in query_vec.indices


@pytest.mark.unit
def test_chunking_strategies_sigma_validation_and_synthetic_banner() -> None:
    # 1. Whole-file Sigma YAML passes and produces 1 chunk
    sigma_doc = KnowledgeDocument(
        collection="playbooks_rules",
        source="sigma_rule",
        external_id="sigma-ps-enc",
        document_type="sigma_rule",
        title="Encoded PowerShell Execution",
        content=VALID_SIGMA,
        document_version="2026-01-01",
        source_version="curated-1.0",
        mitre_techniques=["T1059.001"],
        extra_metadata={"raw_yaml": VALID_SIGMA},
    )
    sigma_chunks = chunk_document(sigma_doc)
    assert len(sigma_chunks) == 1
    expected_cid = make_chunk_id("playbooks_rules", "sigma_rule", "sigma-ps-enc", 0)
    assert sigma_chunks[0].chunk_id == expected_cid
    assert sigma_chunks[0].point_id == make_point_id(sigma_chunks[0].chunk_id)

    # 2. Unsafe Sigma YAML is rejected before indexing
    unsafe_sigma = KnowledgeDocument(
        collection="playbooks_rules",
        source="sigma_rule",
        external_id="sigma-bad",
        document_type="sigma_rule",
        title="Evil Rule",
        content="title: !!python/object/apply:os.system ['calc']",
        document_version="1.0",
        source_version="curated-1.0",
    )
    with pytest.raises(IngestionError, match="invalid Sigma rule"):
        chunk_document(unsafe_sigma)

    # 3. Synthetic/demo incident case prepends explicit synthetic banner to every chunk
    demo_inc = KnowledgeDocument(
        collection="incident_knowledge",
        source="synthetic_incident_demo",
        external_id="DEMO-INC-001",
        document_type="incident_case",
        title="Synthetic Demo PowerShell C2",
        content="## Summary\nSimulated alert walkthrough.\n\n## Containment\nIsolate endpoint.",
        document_version="1.0",
        source_version="demo-1.0",
        is_synthetic=True,
        data_origin="synthetic_demo",
        category="c2_beaconing",
        mitre_techniques=["T1059.001"],
    )
    inc_chunks = chunk_document(demo_inc)
    assert len(inc_chunks) == 2
    assert all(chunk.is_synthetic is True for chunk in inc_chunks)
    assert all("SYNTHETIC DEMO INCIDENT" in chunk.content for chunk in inc_chunks)


@pytest.mark.unit
async def test_qdrant_local_persistence_hybrid_search_manifest_guard_and_orphans(
    tmp_path: Path,
) -> None:
    qdrant_dir = tmp_path / "qdrant"
    settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        sentinel_env="test",
        sentinel_qdrant_mode="embedded",
        sentinel_qdrant_path=str(qdrant_dir),
    )
    dense = HashDenseProvider(dimension=64)
    sparse = CyberTFBM25SparseProvider()

    doc_v1 = KnowledgeDocument(
        collection="playbooks_rules",
        source="soc_runbook",
        external_id="rb-c2",
        document_type="runbook",
        title="C2 Beaconing Runbook",
        content=(
            "## Triage\nInspect outbound HTTPS beaconing and process lineage.\n\n"
            "## Containment\nIsolate host via EDR after analyst approval.\n\n"
            "## Eradication\nRemove scheduled task persistence."
        ),
        document_version="1.0",
        source_version="curated-1.0",
        category="c2_beaconing",
        platforms=["windows"],
        mitre_techniques=["T1059.001", "T1071.001"],
    )
    chunks_v1 = chunk_document(doc_v1)
    assert len(chunks_v1) == 3

    # 1. Create, persist, save manifest, and close
    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        store.ensure_collection("playbooks_rules")
        store.upsert_chunks(
            "playbooks_rules",
            chunks_v1,
            dense_vectors=dense.embed_documents([c.content for c in chunks_v1]),
            sparse_vectors=sparse.embed_documents([c.content for c in chunks_v1]),
        )
        store.save_manifest(store.build_current_manifest())
        assert store.count_points("playbooks_rules") == 3

    # 2. Reopen from local disk (verifying persistence on Windows) and execute hybrid RRF search
    with QdrantKnowledgeStore(settings, dense_provider=dense, sparse_provider=sparse) as store:
        retriever = QdrantKnowledgeRetriever(store, owns_store=False)
        hits = await retriever.hybrid_search(
            collection="playbooks_rules",
            query_text="EDR host isolation T1071.001 C2 containment",
            filters=MetadataFilter(mitre_techniques=["T1071.001"], platforms=["windows"]),
            top_k=3,
        )
        assert hits
        assert hits[0].external_id == "rb-c2"
        assert hits[0].document_version == "1.0"
        assert hits[0].source == "soc_runbook"
        assert hits[0].score > 0.0

        # 3. Orphan chunk cleanup when document shrinks from 3 chunks -> 1 chunk
        deleted = store.delete_orphan_chunks(
            "playbooks_rules",
            source="soc_runbook",
            external_id="rb-c2",
            valid_chunk_count=1,
        )
        assert deleted == 2
        assert store.count_points("playbooks_rules") == 1

    # 4. Manifest & dimension mismatch fails loudly before retrieval
    wrong_dense = HashDenseProvider(dimension=128, model_name="other-model")
    with QdrantKnowledgeStore(settings, dense_provider=wrong_dense, sparse_provider=sparse) as bad:
        bad_retriever = QdrantKnowledgeRetriever(bad, owns_store=False)
        with pytest.raises(KnowledgeStoreError, match="mismatch"):
            await bad_retriever.hybrid_search(
                collection="playbooks_rules",
                query_text="C2 containment",
                top_k=2,
            )
