"""Safe Sigma YAML rule validation using yaml.safe_load only (zero code execution)."""

from __future__ import annotations

import re
from dataclasses import dataclass

import yaml

from sentinel_ai.domain.exceptions import SigmaValidationError

MAX_SIGMA_RULE_BYTES = 16_384
VALID_SIGMA_LEVELS = frozenset({"informational", "low", "medium", "high", "critical"})
_UNSAFE_YAML_TAG_RE = re.compile(r"!!\s*(?:python|exec|apply|binary|object)|!ruby/", re.IGNORECASE)
_MITRE_TAG_RE = re.compile(r"^attack\.(?:t\d{4}(?:\.\d{3})?|[a-z0-9_\-]+)$")


@dataclass(frozen=True)
class SigmaValidationResult:
    """Result of safe structural Sigma YAML validation."""

    valid: bool
    errors: tuple[str, ...]
    parsed_title: str | None = None
    mitre_tags: tuple[str, ...] = ()


def validate_sigma_rule(rule_yaml: str) -> SigmaValidationResult:
    """Validate a Sigma YAML rule safely without executing any YAML constructors."""
    errors: list[str] = []

    if not rule_yaml or not rule_yaml.strip():
        return SigmaValidationResult(valid=False, errors=("Sigma rule body is empty",))

    encoded_size = len(rule_yaml.encode("utf-8"))
    if encoded_size > MAX_SIGMA_RULE_BYTES:
        return SigmaValidationResult(
            valid=False,
            errors=(
                f"Sigma rule exceeds maximum size ({encoded_size} > {MAX_SIGMA_RULE_BYTES} bytes)",
            ),
        )

    if _UNSAFE_YAML_TAG_RE.search(rule_yaml):
        return SigmaValidationResult(
            valid=False,
            errors=("Unsafe YAML constructor tag detected and rejected",),
        )

    try:
        parsed = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as exc:
        return SigmaValidationResult(valid=False, errors=(f"Invalid YAML syntax: {exc}",))

    if not isinstance(parsed, dict):
        return SigmaValidationResult(
            valid=False,
            errors=("Sigma rule root must be a YAML mapping",),
        )

    title = parsed.get("title")
    if not isinstance(title, str) or not title.strip():
        errors.append("Missing or invalid required field: 'title' (must be non-empty string)")

    logsource = parsed.get("logsource")
    if not isinstance(logsource, dict) or not logsource:
        errors.append("Missing or invalid required field: 'logsource' (must be non-empty mapping)")

    detection = parsed.get("detection")
    if not isinstance(detection, dict) or not detection:
        errors.append("Missing or invalid required field: 'detection' (must be non-empty mapping)")
    else:
        condition = detection.get("condition")
        if not isinstance(condition, str) or not condition.strip():
            errors.append("Missing or invalid required field: 'detection.condition'")
        selection_keys = [k for k in detection if k != "condition"]
        if not selection_keys:
            errors.append("Sigma 'detection' must define at least one selection/filter block")

    level = parsed.get("level")
    if level is not None and (
        not isinstance(level, str) or level.lower() not in VALID_SIGMA_LEVELS
    ):
        errors.append(
            f"Invalid Sigma 'level': {level!r} (expected one of {sorted(VALID_SIGMA_LEVELS)})"
        )

    mitre_tags: list[str] = []
    tags = parsed.get("tags")
    if tags is not None:
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            errors.append("Sigma 'tags' must be a list of strings")
        else:
            for tag in tags:
                lowered = tag.lower()
                if lowered.startswith("attack."):
                    if not _MITRE_TAG_RE.match(lowered):
                        errors.append(f"Malformed ATT&CK tag: {tag!r}")
                    else:
                        mitre_tags.append(lowered)

    return SigmaValidationResult(
        valid=len(errors) == 0,
        errors=tuple(errors),
        parsed_title=title.strip() if isinstance(title, str) and title.strip() else None,
        mitre_tags=tuple(mitre_tags),
    )


def validate_sigma_rule_or_raise(rule_yaml: str) -> SigmaValidationResult:
    """Validate a Sigma YAML rule and raise SigmaValidationError if invalid."""
    result = validate_sigma_rule(rule_yaml)
    if not result.valid:
        raise SigmaValidationError(
            "Sigma rule failed safe validation: " + "; ".join(result.errors),
            details={"errors": list(result.errors)},
        )
    return result
