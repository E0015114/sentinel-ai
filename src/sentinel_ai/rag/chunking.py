"""Source-aware chunkers, deterministic UUIDv5 point IDs, and SHA-256 content hashing."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from sentinel_ai.domain.exceptions import IngestionError
from sentinel_ai.domain.ports.retriever import KnowledgeCollection
from sentinel_ai.rag.models import KnowledgeChunk, KnowledgeDocument
from sentinel_ai.security.sigma_validator import validate_sigma_rule

SENTINEL_RAG_NAMESPACE = uuid5(NAMESPACE_URL, "https://sentinel-ai.local/rag/v1")

_MARKDOWN_HEADING_RE = re.compile(r"^(#{2,3})\s+(.+?)\s*$", re.MULTILINE)
_DEFAULT_MD_MAX_CHARS = 1800
_DEFAULT_MD_OVERLAP_CHARS = 240
_DEFAULT_MITRE_MAX_CHARS = 2400


def make_chunk_id(
    collection: KnowledgeCollection,
    source: str,
    external_id: str,
    chunk_index: int,
) -> str:
    """Create a stable, human-readable chunk citation identifier."""
    safe_src = re.sub(r"[^a-zA-Z0-9._-]+", "_", source.strip())
    safe_ext = re.sub(r"[^a-zA-Z0-9._-]+", "_", external_id.strip())
    return f"{collection}:{safe_src}:{safe_ext}:c{chunk_index}"


def make_point_id(chunk_id: str) -> str:
    """Derive a deterministic UUIDv5 Qdrant point ID from a stable chunk_id."""
    return str(uuid5(SENTINEL_RAG_NAMESPACE, chunk_id))


def compute_content_hash(
    *,
    content: str,
    title: str,
    document_version: str,
    source_version: str,
    metadata_fingerprint: dict[str, Any],
) -> str:
    """Compute a deterministic SHA-256 digest over canonical chunk text and key provenance."""
    canonical = json.dumps(
        {
            "title": title.strip(),
            "content": re.sub(r"\r\n?", "\n", content).strip(),
            "document_version": document_version.strip(),
            "source_version": source_version.strip(),
            "meta": metadata_fingerprint,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _split_long_text(text: str, *, max_chars: int, overlap_chars: int) -> list[str]:
    """Split oversized prose cleanly on paragraph/line/word boundaries with bounded overlap."""
    normalized = re.sub(r"\r\n?", "\n", text).strip()
    if len(normalized) <= max_chars:
        return [normalized]

    chunks: list[str] = []
    start = 0
    total = len(normalized)
    step_overlap = max(0, min(overlap_chars, max_chars // 3))

    while start < total:
        end = min(total, start + max_chars)
        if end < total:
            # Prefer paragraph, then newline, then whitespace boundary
            for sep in ("\n\n", "\n", " "):
                boundary = normalized.rfind(sep, start + max_chars // 2, end)
                if boundary != -1:
                    end = boundary
                    break
        segment = normalized[start:end].strip()
        if segment:
            chunks.append(segment)
        if end >= total:
            break
        start = max(end - step_overlap, start + 1)

    return chunks


def _split_markdown_by_headings(
    markdown_text: str,
    *,
    max_chars: int = _DEFAULT_MD_MAX_CHARS,
    overlap_chars: int = _DEFAULT_MD_OVERLAP_CHARS,
) -> list[tuple[str | None, str]]:
    """Split Markdown into heading-aware (section_heading, body) units."""
    cleaned = re.sub(r"\r\n?", "\n", markdown_text).strip()
    matches = list(_MARKDOWN_HEADING_RE.finditer(cleaned))
    if not matches:
        return [(None, piece) for piece in _split_long_text(
            cleaned, max_chars=max_chars, overlap_chars=overlap_chars
        )]

    sections: list[tuple[str | None, str]] = []
    preamble = cleaned[: matches[0].start()].strip()
    if preamble:
        sections.append(("Overview", preamble))

    for idx, match in enumerate(matches):
        heading = match.group(2).strip()
        body_start = match.end()
        body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned)
        body = cleaned[body_start:body_end].strip()
        if body:
            sections.append((heading, body))

    # Merge adjacent small sections when combined fits comfortably, split large sections
    output: list[tuple[str | None, str]] = []
    for heading, body in sections:
        pieces = _split_long_text(body, max_chars=max_chars, overlap_chars=overlap_chars)
        for piece in pieces:
            output.append((heading, piece))

    return output or [(None, cleaned)]


def _build_chunks_from_texts(
    doc: KnowledgeDocument,
    chunk_texts: list[str],
    *,
    ingested_at: str,
) -> list[KnowledgeChunk]:
    total = len(chunk_texts)
    fingerprint = {
        "source": doc.source,
        "external_id": doc.external_id,
        "document_type": doc.document_type,
        "is_synthetic": doc.is_synthetic,
        "data_origin": doc.data_origin,
        "tactics": sorted(doc.tactics),
        "platforms": sorted(doc.platforms),
        "mitre_techniques": sorted(doc.mitre_techniques),
        "category": doc.category,
        "is_kev": doc.is_kev,
        "cvss_score": doc.cvss_score,
        "severity": doc.severity,
        "tags": sorted(doc.tags),
    }

    chunks: list[KnowledgeChunk] = []
    for idx, text in enumerate(chunk_texts):
        chunk_id = make_chunk_id(doc.collection, doc.source, doc.external_id, idx)
        point_id = make_point_id(chunk_id)
        content_hash = compute_content_hash(
            content=text,
            title=doc.title,
            document_version=doc.document_version,
            source_version=doc.source_version,
            metadata_fingerprint=fingerprint,
        )
        chunks.append(
            KnowledgeChunk(
                point_id=point_id,
                chunk_id=chunk_id,
                collection=doc.collection,
                source=doc.source,
                external_id=doc.external_id,
                document_type=doc.document_type,
                title=doc.title,
                content=text,
                document_version=doc.document_version,
                source_version=doc.source_version,
                content_hash=content_hash,
                chunk_index=idx,
                chunk_count=total,
                source_url=doc.source_url,
                published_at=doc.published_at,
                ingested_at=ingested_at,
                is_synthetic=doc.is_synthetic,
                data_origin=doc.data_origin,
                tactics=list(doc.tactics),
                platforms=list(doc.platforms),
                mitre_techniques=list(doc.mitre_techniques),
                category=doc.category,
                is_kev=doc.is_kev,
                cvss_score=doc.cvss_score,
                severity=doc.severity,
                tags=list(doc.tags),
                extra_metadata=dict(doc.extra_metadata),
            )
        )
    return chunks


def chunk_document(
    doc: KnowledgeDocument,
    *,
    ingested_at: datetime | None = None,
) -> list[KnowledgeChunk]:
    """Chunk a KnowledgeDocument according to its source/document_type semantics."""
    ts = (ingested_at or datetime.now(UTC)).isoformat()

    # 1. Sigma YAML rules: strictly whole-file single chunk, validated via Phase 0 safe validator
    if doc.document_type == "sigma_rule":
        raw_yaml = str(doc.extra_metadata.get("raw_yaml") or doc.content)
        validation = validate_sigma_rule(raw_yaml)
        if not validation.valid:
            raise IngestionError(
                f"Refusing to index invalid Sigma rule '{doc.external_id}': "
                + "; ".join(validation.errors),
                details={"external_id": doc.external_id, "errors": list(validation.errors)},
            )
        return _build_chunks_from_texts(doc, [doc.content.strip()], ingested_at=ts)

    # 2. CISA KEV & NVD CVE: 1 vulnerability record = 1 cohesive chunk
    if doc.document_type in {"kev", "cve"}:
        return _build_chunks_from_texts(doc, [doc.content.strip()], ingested_at=ts)

    # 3. MITRE ATT&CK techniques & mitigations: cohesive primary chunk, split only if oversized
    if doc.document_type in {"technique", "mitigation"}:
        cleaned = re.sub(r"\r\n?", "\n", doc.content).strip()
        if len(cleaned) <= _DEFAULT_MITRE_MAX_CHARS:
            return _build_chunks_from_texts(doc, [cleaned], ingested_at=ts)

        header = (
            f"MITRE ATT&CK {doc.external_id} — {doc.title} "
            f"(tactics: {', '.join(doc.tactics)}; platforms: {', '.join(doc.platforms)})"
        )
        pieces = _split_long_text(
            cleaned,
            max_chars=_DEFAULT_MITRE_MAX_CHARS - len(header) - 4,
            overlap_chars=200,
        )
        chunk_texts = [
            piece if idx == 0 else f"{header}\n\n{piece}"
            for idx, piece in enumerate(pieces)
        ]
        return _build_chunks_from_texts(doc, chunk_texts, ingested_at=ts)

    # 4. SOC runbooks & synthetic/demo incident cases: heading-aware Markdown splitter
    sections = _split_markdown_by_headings(
        doc.content,
        max_chars=_DEFAULT_MD_MAX_CHARS,
        overlap_chars=_DEFAULT_MD_OVERLAP_CHARS,
    )
    synthetic_prefix = (
        "[SYNTHETIC DEMO INCIDENT — POC demonstration reference only, "
        "NOT a real historical organizational incident]\n"
        if doc.is_synthetic
        else ""
    )
    meta_line_parts = [f"ID: {doc.external_id}", f"Title: {doc.title}"]
    if doc.category:
        meta_line_parts.append(f"Category: {doc.category}")
    if doc.mitre_techniques:
        meta_line_parts.append(f"MITRE: {', '.join(doc.mitre_techniques)}")
    meta_line = " | ".join(meta_line_parts)

    chunk_texts = []
    for heading, body in sections:
        heading_line = f"Section: {heading}\n" if heading else ""
        chunk_texts.append(f"{synthetic_prefix}{meta_line}\n{heading_line}\n{body}".strip())

    return _build_chunks_from_texts(doc, chunk_texts, ingested_at=ts)
