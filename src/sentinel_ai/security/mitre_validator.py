"""Deterministic MITRE ATT&CK validation against the versioned local Phase 3 catalogue.

This module validates MITRE technique IDs, canonical names, and technique-to-tactic
relationships against knowledge/mitre_attack_catalog.yml (a curated subset of ATT&CK
Enterprise; not comprehensive). Full STIX 2.1 ingestion and RAG are deferred to Phase 4.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

DEFAULT_MITRE_CATALOG_PATH = Path("knowledge/mitre_attack_catalog.yml")
_TECHNIQUE_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def normalize_tactic(tactic: str) -> str:
    """Normalize ATT&CK tactic names to canonical lowercase hyphenated slugs."""
    cleaned = re.sub(r"[\s_]+", "-", tactic.strip().lower())
    return re.sub(r"-{2,}", "-", cleaned).strip("-")


def normalize_technique_name(name: str) -> str:
    """Normalize technique names for deterministic case/whitespace-insensitive comparison."""
    return re.sub(r"\s+", " ", name.strip().lower())


@dataclass(frozen=True)
class MitreCatalogMetadata:
    """Provenance metadata for the curated local MITRE ATT&CK reference catalogue."""

    catalog_version: str
    attack_domain: str
    attack_version: str
    source: str
    updated_at: str
    is_comprehensive: bool
    scope_note: str


@dataclass(frozen=True)
class MitreTechniqueEntry:
    """Single canonical technique entry in the local MITRE ATT&CK catalogue."""

    technique_id: str
    name: str
    tactics: tuple[str, ...]


@dataclass(frozen=True)
class MitreValidationResult:
    """Outcome of validating one MITRE technique mapping against the local catalogue."""

    valid: bool
    errors: tuple[str, ...] = ()
    canonical_entry: MitreTechniqueEntry | None = None


class MitreCatalog:
    """In-memory curated MITRE ATT&CK Enterprise reference catalogue."""

    def __init__(
        self,
        metadata: MitreCatalogMetadata,
        techniques: dict[str, MitreTechniqueEntry],
    ) -> None:
        self.metadata = metadata
        self._techniques = dict(sorted(techniques.items()))

    @property
    def technique_count(self) -> int:
        """Number of curated techniques loaded in this catalogue."""
        return len(self._techniques)

    def get(self, technique_id: str) -> MitreTechniqueEntry | None:
        """Lookup a technique entry by exact ATT&CK ID (case-normalized)."""
        return self._techniques.get(technique_id.strip().upper())

    def all_entries(self) -> tuple[MitreTechniqueEntry, ...]:
        """Return all curated entries in deterministic technique_id order."""
        return tuple(self._techniques.values())

    def validate_mapping(
        self,
        *,
        technique_id: str,
        technique_name: str,
        tactic: str,
    ) -> MitreValidationResult:
        """Validate technique ID, canonical name, and official tactic relationship."""
        normalized_id = technique_id.strip().upper()
        if not _TECHNIQUE_ID_RE.match(normalized_id):
            return MitreValidationResult(
                valid=False,
                errors=(f"Malformed MITRE technique_id '{technique_id}'",),
            )

        entry = self._techniques.get(normalized_id)
        if entry is None:
            return MitreValidationResult(
                valid=False,
                errors=(
                    f"Technique '{normalized_id}' is not present in the curated local "
                    f"MITRE ATT&CK v{self.metadata.attack_version} reference catalogue "
                    f"(catalog v{self.metadata.catalog_version})",
                ),
            )

        errors: list[str] = []
        if normalize_technique_name(technique_name) != normalize_technique_name(entry.name):
            errors.append(
                f"Technique name mismatch for {normalized_id}: got '{technique_name}', "
                f"expected '{entry.name}'"
            )

        normalized_tactic = normalize_tactic(tactic)
        if normalized_tactic not in entry.tactics:
            errors.append(
                f"Invalid tactic '{tactic}' for {normalized_id} ({entry.name}); "
                f"allowed tactics: {', '.join(entry.tactics)}"
            )

        return MitreValidationResult(
            valid=len(errors) == 0,
            errors=tuple(errors),
            canonical_entry=entry,
        )

    def format_prompt_reference(self) -> str:
        """Render a compact deterministic reference list for Threat Analysis prompts."""
        lines = [
            (
                f"Curated MITRE ATT&CK Enterprise v{self.metadata.attack_version} "
                f"Reference Catalogue (catalog v{self.metadata.catalog_version}, "
                f"updated {self.metadata.updated_at}; curated subset, NOT comprehensive):"
            )
        ]
        for entry in self.all_entries():
            lines.append(
                f"- {entry.technique_id} | {entry.name} | tactics: {', '.join(entry.tactics)}"
            )
        return "\n".join(lines)


def load_mitre_catalog(path: Path = DEFAULT_MITRE_CATALOG_PATH) -> MitreCatalog:
    """Load and validate the versioned local MITRE ATT&CK YAML catalogue."""
    raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"MITRE catalogue at {path} must be a YAML mapping")

    meta_raw = raw.get("metadata")
    if not isinstance(meta_raw, dict):
        raise ValueError(f"MITRE catalogue at {path} is missing required 'metadata' mapping")

    metadata = MitreCatalogMetadata(
        catalog_version=str(meta_raw["catalog_version"]),
        attack_domain=str(meta_raw["attack_domain"]),
        attack_version=str(meta_raw["attack_version"]),
        source=str(meta_raw["source"]),
        updated_at=str(meta_raw["updated_at"]),
        is_comprehensive=bool(meta_raw.get("is_comprehensive", False)),
        scope_note=str(meta_raw["scope_note"]),
    )

    entries_raw = raw.get("techniques")
    if not isinstance(entries_raw, list) or not entries_raw:
        raise ValueError(f"MITRE catalogue at {path} must define a non-empty 'techniques' list")

    techniques: dict[str, MitreTechniqueEntry] = {}
    for item in entries_raw:
        if not isinstance(item, dict):
            raise ValueError("Each MITRE catalogue technique entry must be a mapping")
        tid = str(item["technique_id"]).strip().upper()
        if not _TECHNIQUE_ID_RE.match(tid):
            raise ValueError(f"Invalid technique_id in MITRE catalogue: {tid}")
        name = str(item["name"]).strip()
        raw_tactics = item.get("tactics", [])
        if not isinstance(raw_tactics, list) or not raw_tactics:
            raise ValueError(f"Technique {tid} must specify at least one tactic")
        tactics = tuple(sorted({normalize_tactic(str(t)) for t in raw_tactics if str(t).strip()}))
        techniques[tid] = MitreTechniqueEntry(technique_id=tid, name=name, tactics=tactics)

    return MitreCatalog(metadata=metadata, techniques=techniques)


@lru_cache(maxsize=4)
def get_default_mitre_catalog(
    catalog_path: str = str(DEFAULT_MITRE_CATALOG_PATH),
) -> MitreCatalog:
    """Load and cache the default curated local MITRE ATT&CK catalogue."""
    return load_mitre_catalog(Path(catalog_path))
