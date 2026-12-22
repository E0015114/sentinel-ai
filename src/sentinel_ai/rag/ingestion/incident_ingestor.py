"""Synthetic/demo incident knowledge ingestor for the `incident_knowledge` collection.

All bundled demonstration cases are explicitly tagged `is_synthetic=True` and
`data_origin="synthetic_demo"` so they are never presented as genuine historical
organizational incidents.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from sentinel_ai.domain.exceptions import IngestionError
from sentinel_ai.rag.ingestion.playbook_sigma_ingestor import parse_markdown_frontmatter
from sentinel_ai.rag.models import DataOrigin, KnowledgeDocument

DEFAULT_INCIDENTS_DIR = Path("knowledge/incident_knowledge")


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


def load_incident_documents(
    incidents_dir: Path = DEFAULT_INCIDENTS_DIR,
) -> list[KnowledgeDocument]:
    """Load curated incident reference Markdown documents with explicit synthetic/demo tagging."""
    if not incidents_dir.exists():
        raise IngestionError(f"Incident knowledge directory not found: {incidents_dir}")

    is_default_seed_dir = incidents_dir.resolve() == DEFAULT_INCIDENTS_DIR.resolve()
    docs: list[KnowledgeDocument] = []

    for path in sorted(incidents_dir.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        meta, body = parse_markdown_frontmatter(raw)
        if not body:
            continue

        ext_id = str(meta.get("id") or path.stem).strip()
        raw_title = str(meta.get("title") or path.stem.replace("_", " ").title()).strip()
        version = str(
            meta.get("version") or hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
        ).strip()

        # Default bundled demo seeds MUST always be marked synthetic/demo
        is_synthetic = bool(meta.get("is_synthetic", is_default_seed_dir))
        if is_default_seed_dir:
            is_synthetic = True
        data_origin: DataOrigin = (
            "synthetic_demo"
            if is_synthetic
            else (
                "curated_template"
                if str(meta.get("data_origin") or "") == "curated_template"
                else "reference_feed"
            )
        )
        title = (
            raw_title
            if (not is_synthetic or "[SYNTHETIC DEMO]" in raw_title.upper())
            else f"[SYNTHETIC DEMO] {raw_title}"
        )

        category = str(meta.get("category") or "").strip().lower() or None
        severity = str(meta.get("severity") or "").strip().lower() or None
        verdict = str(meta.get("verdict") or "").strip().lower() or None
        platforms = sorted({p.lower() for p in _as_str_list(meta.get("platforms"))})
        mitre_ids = sorted({t.upper() for t in _as_str_list(meta.get("mitre_techniques"))})
        cves = sorted({c.upper() for c in _as_str_list(meta.get("cves"))})
        tags = sorted(
            {
                "incident_knowledge",
                *(["synthetic_demo"] if is_synthetic else []),
                *(t.lower() for t in _as_str_list(meta.get("tags"))),
                *(t.lower() for t in mitre_ids),
                *(c.lower() for c in cves),
                *([category] if category else []),
            }
        )

        docs.append(
            KnowledgeDocument(
                collection="incident_knowledge",
                source="synthetic_incident_demo" if is_synthetic else "incident_case",
                external_id=ext_id,
                document_type="incident_case",
                title=title[:300],
                content=body,
                document_version=version,
                source_version="synthetic-demo-v1" if is_synthetic else "curated-incidents-v1",
                source_url=path.as_posix(),
                is_synthetic=is_synthetic,
                data_origin=data_origin,
                platforms=platforms,
                mitre_techniques=mitre_ids,
                category=category,
                severity=severity,
                tags=tags,
                extra_metadata={
                    "verdict": verdict,
                    "cves": cves,
                    "file_name": path.name,
                },
            )
        )

    return docs
