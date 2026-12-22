"""SOC runbooks (Markdown) and Sigma detection rules (YAML) ingestors for `playbooks_rules`."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import IngestionError
from sentinel_ai.rag.models import KnowledgeDocument
from sentinel_ai.security.mitre_validator import normalize_tactic
from sentinel_ai.security.sigma_validator import validate_sigma_rule

logger = get_logger(__name__)

DEFAULT_RUNBOOKS_DIR = Path("knowledge/runbooks")
DEFAULT_SIGMA_DIR = Path("knowledge/sigma_rules")

_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.DOTALL)
_MITRE_TAG_TID_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def parse_markdown_frontmatter(raw_text: str) -> tuple[dict[str, Any], str]:
    """Parse optional YAML frontmatter (`--- ... ---`) safely using yaml.safe_load."""
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n").lstrip("\ufeff")
    match = _FRONTMATTER_RE.match(normalized)
    if not match:
        return {}, normalized.strip()
    try:
        meta = yaml.safe_load(match.group(1))
    except yaml.YAMLError as exc:
        raise IngestionError(f"Invalid YAML frontmatter in Markdown document: {exc}") from exc
    if not isinstance(meta, dict):
        raise IngestionError("Markdown YAML frontmatter must be a mapping.")
    return meta, match.group(2).strip()


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:12]


def _as_str_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(v).strip() for v in value if str(v).strip()]


def load_runbook_documents(runbooks_dir: Path = DEFAULT_RUNBOOKS_DIR) -> list[KnowledgeDocument]:
    """Load all Markdown SOC investigation runbooks from a directory."""
    if not runbooks_dir.exists():
        raise IngestionError(f"SOC runbooks directory not found: {runbooks_dir}")

    docs: list[KnowledgeDocument] = []
    for path in sorted(runbooks_dir.glob("*.md")):
        raw = path.read_text(encoding="utf-8")
        meta, body = parse_markdown_frontmatter(raw)
        if not body:
            continue

        ext_id = str(meta.get("id") or path.stem).strip()
        title = str(meta.get("title") or path.stem.replace("_", " ").title()).strip()
        version = str(meta.get("version") or _short_hash(raw)).strip()
        category = str(meta.get("category") or "").strip().lower() or None
        severity = str(meta.get("severity") or "").strip().lower() or None
        platforms = sorted({p.lower() for p in _as_str_list(meta.get("platforms"))})
        mitre_ids = sorted({t.upper() for t in _as_str_list(meta.get("mitre_techniques"))})
        tags = sorted(
            {
                "soc_runbook",
                *(t.lower() for t in _as_str_list(meta.get("tags"))),
                *(t.lower() for t in mitre_ids),
                *([category] if category else []),
            }
        )

        docs.append(
            KnowledgeDocument(
                collection="playbooks_rules",
                source="soc_runbook",
                external_id=ext_id,
                document_type="runbook",
                title=title[:300],
                content=body,
                document_version=version,
                source_version="curated-runbooks-v1",
                source_url=path.as_posix(),
                is_synthetic=False,
                data_origin="curated_template",
                platforms=platforms,
                mitre_techniques=mitre_ids,
                category=category,
                severity=severity,
                tags=tags,
                extra_metadata={"file_name": path.name},
            )
        )
    return docs


def load_sigma_rule_documents(
    sigma_dir: Path = DEFAULT_SIGMA_DIR,
    *,
    skip_invalid: bool = True,
) -> tuple[list[KnowledgeDocument], list[str]]:
    """Load and validate Sigma YAML detection rules from a directory (recursive)."""
    if not sigma_dir.exists():
        raise IngestionError(f"Sigma rules directory not found: {sigma_dir}")

    docs: list[KnowledgeDocument] = []
    errors: list[str] = []
    paths = sorted([*sigma_dir.rglob("*.yml"), *sigma_dir.rglob("*.yaml")])

    for path in paths:
        raw = path.read_text(encoding="utf-8")
        validation = validate_sigma_rule(raw)
        if not validation.valid:
            msg = f"Skipped invalid Sigma rule '{path.name}': {'; '.join(validation.errors)}"
            if not skip_invalid:
                raise IngestionError(msg)
            logger.warning(
                "sigma_ingest_skipped_invalid",
                file=path.as_posix(),
                errors=list(validation.errors),
            )
            errors.append(msg)
            continue

        parsed = yaml.safe_load(raw)
        assert isinstance(parsed, dict)

        ext_id = str(parsed.get("id") or path.stem).strip()
        title = str(parsed.get("title") or path.stem).strip()
        description = str(parsed.get("description") or "").strip()
        level = str(parsed.get("level") or "medium").strip().lower()
        doc_version = str(
            parsed.get("modified") or parsed.get("date") or _short_hash(raw)
        ).strip()

        raw_logsource = parsed.get("logsource")
        logsource: dict[str, Any] = raw_logsource if isinstance(raw_logsource, dict) else {}
        product = str(logsource.get("product") or "").strip().lower()
        log_category = str(logsource.get("category") or "").strip().lower()
        service = str(logsource.get("service") or "").strip().lower()

        platforms: list[str] = [product] if product else []

        mitre_ids: set[str] = set()
        tactics: set[str] = set()
        extra_tags: set[str] = {"sigma_rule"}
        for tag in _as_str_list(parsed.get("tags")):
            low = tag.lower()
            extra_tags.add(low)
            m = _MITRE_TAG_TID_RE.match(low)
            if m:
                mitre_ids.add(m.group(1).upper())
            elif low.startswith("attack."):
                tactics.add(normalize_tactic(low.removeprefix("attack.")))

        if log_category:
            extra_tags.add(log_category)
        if service:
            extra_tags.add(service)

        header_lines = [
            f"Sigma Detection Rule: {title} (ID: {ext_id})",
            (
                f"Level: {level} | Logsource: product={product or 'any'}, "
                f"category={log_category or 'any'}, service={service or 'any'}"
            ),
        ]
        if mitre_ids:
            header_lines.append(f"MITRE Techniques: {', '.join(sorted(mitre_ids))}")
        if description:
            header_lines.append(f"Description: {description}")
        header_lines.append("\nSigma YAML:\n" + raw.strip())

        docs.append(
            KnowledgeDocument(
                collection="playbooks_rules",
                source="sigma_rule",
                external_id=ext_id,
                document_type="sigma_rule",
                title=title[:300],
                content="\n".join(header_lines).strip(),
                document_version=doc_version,
                source_version="curated-sigma-v1",
                source_url=path.as_posix(),
                is_synthetic=False,
                data_origin="curated_template",
                tactics=sorted(tactics),
                platforms=sorted(set(platforms)),
                mitre_techniques=sorted(mitre_ids),
                category=log_category or None,
                severity=level,
                tags=sorted(extra_tags),
                extra_metadata={
                    "raw_yaml": raw.strip(),
                    "logsource": logsource,
                    "file_name": path.name,
                },
            )
        )

    return docs, errors
