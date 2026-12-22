"""MITRE ATT&CK Enterprise STIX 2.1 ingestor for the `mitre_attack` Qdrant collection."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from sentinel_ai.domain.exceptions import IngestionError
from sentinel_ai.rag.models import KnowledgeDocument
from sentinel_ai.security.mitre_validator import normalize_tactic

DEFAULT_MITRE_STIX_SEED_PATH = Path("knowledge/mitre_stix_seed.json")
_MITRE_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def _extract_mitre_ref(obj: dict[str, Any]) -> tuple[str | None, str | None]:
    refs = obj.get("external_references")
    if not isinstance(refs, list):
        return None, None
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            ext_id = str(ref["external_id"]).strip().upper()
            url = str(ref["url"]).strip() if ref.get("url") else None
            return ext_id, url
    return None, None


def parse_mitre_stix_bundle(
    bundle: dict[str, Any],
    *,
    source_version_override: str | None = None,
) -> list[KnowledgeDocument]:
    """Parse a MITRE ATT&CK Enterprise STIX 2.1 bundle into normalized KnowledgeDocuments."""
    objects = bundle.get("objects")
    if not isinstance(objects, list):
        raise IngestionError("MITRE STIX bundle is missing a valid 'objects' list.")

    source_version = (
        source_version_override
        or str(bundle.get("x_sentinel_source_version") or "")
        or str(bundle.get("spec_version") or "stix-2.1")
    )

    # First pass: index active mitigations (course-of-action) and mitigates relationships
    mitigations_by_stix_id: dict[str, tuple[str, str, str]] = {}
    mitigations_for_technique: dict[str, list[str]] = {}

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj.get("type") == "course-of-action":
            mit_id, _ = _extract_mitre_ref(obj)
            name = str(obj.get("name") or "").strip()
            desc = str(obj.get("description") or "").strip()
            stix_id = str(obj.get("id") or "")
            if stix_id and mit_id and name:
                mitigations_by_stix_id[stix_id] = (mit_id, name, desc)

    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue
        if obj.get("type") == "relationship" and obj.get("relationship_type") == "mitigates":
            src = str(obj.get("source_ref") or "")
            tgt = str(obj.get("target_ref") or "")
            if src in mitigations_by_stix_id and tgt:
                mit_id, mit_name, _ = mitigations_by_stix_id[src]
                rel_desc = str(obj.get("description") or "").strip()
                summary = (
                    f"{mit_id} ({mit_name}): {rel_desc}"
                    if rel_desc
                    else f"{mit_id} ({mit_name})"
                )
                mitigations_for_technique.setdefault(tgt, []).append(summary)

    # Second pass: parse active attack-pattern techniques and sub-techniques
    docs: list[KnowledgeDocument] = []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        if obj.get("type") != "attack-pattern":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            continue

        technique_id, source_url = _extract_mitre_ref(obj)
        if not technique_id or not _MITRE_TECHNIQUE_RE.match(technique_id):
            continue

        name = str(obj.get("name") or "").strip()
        description = str(obj.get("description") or "").strip()
        if not name or not description:
            continue

        detection = str(obj.get("x_mitre_detection") or "").strip()
        raw_platforms = obj.get("x_mitre_platforms") or []
        platforms = sorted(
            {
                str(p).strip().lower()
                for p in raw_platforms
                if isinstance(p, str) and p.strip()
            }
        )

        raw_phases = obj.get("kill_chain_phases") or []
        tactics = sorted(
            {
                normalize_tactic(str(phase.get("phase_name") or ""))
                for phase in raw_phases
                if isinstance(phase, dict)
                and phase.get("kill_chain_name") == "mitre-attack"
                and str(phase.get("phase_name") or "").strip()
            }
        )

        mitre_ver = str(obj.get("x_mitre_version") or "1.0").strip()
        modified = str(obj.get("modified") or obj.get("created") or "unknown").strip()
        doc_version = f"{mitre_ver}@{modified[:10]}" if modified != "unknown" else mitre_ver
        published_at = str(obj.get("created") or "").strip() or None

        stix_id = str(obj.get("id") or "")
        linked_mitigations = sorted(set(mitigations_for_technique.get(stix_id, [])))

        content_parts = [
            f"MITRE ATT&CK Technique: {technique_id} — {name}",
            f"Tactics: {', '.join(tactics) if tactics else 'unspecified'}",
            f"Platforms: {', '.join(platforms) if platforms else 'unspecified'}",
            "",
            f"Description:\n{description}",
        ]
        if detection:
            content_parts.append(f"\nDetection:\n{detection}")
        if linked_mitigations:
            content_parts.append(
                "\nMitigations:\n" + "\n".join(f"- {m}" for m in linked_mitigations)
            )

        docs.append(
            KnowledgeDocument(
                collection="mitre_attack",
                source="mitre_stix",
                external_id=technique_id,
                document_type="technique",
                title=name,
                content="\n".join(content_parts).strip(),
                document_version=doc_version,
                source_version=source_version,
                source_url=source_url,
                published_at=published_at,
                is_synthetic=False,
                data_origin="reference_feed",
                tactics=tactics,
                platforms=platforms,
                mitre_techniques=[technique_id],
                tags=sorted({*tactics, *platforms, technique_id.lower()}),
                extra_metadata={
                    "technique_id": technique_id,
                    "technique_name": name,
                    "mitre_version": mitre_ver,
                },
            )
        )

    docs.sort(key=lambda d: d.external_id)
    return docs


def load_mitre_documents_from_file(
    path: Path = DEFAULT_MITRE_STIX_SEED_PATH,
) -> list[KnowledgeDocument]:
    """Load and parse a local MITRE ATT&CK STIX 2.1 JSON file."""
    if not path.exists():
        raise IngestionError(f"MITRE STIX file not found: {path}")
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        raise IngestionError(f"Failed to read MITRE STIX JSON at {path}: {exc}") from exc
    if not isinstance(bundle, dict):
        raise IngestionError(f"MITRE STIX file {path} must contain a JSON object")
    return parse_mitre_stix_bundle(bundle)
