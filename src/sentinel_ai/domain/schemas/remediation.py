"""Draft remediation plan and inert detection rule schemas (never auto-executed in v1)."""

from __future__ import annotations

import hashlib
import json
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class ActionStep(BaseModel):
    """Human-approved containment or eradication playbook step (never auto-executed in v1)."""

    model_config = ConfigDict(extra="forbid")

    priority: int = Field(ge=1, le=5)
    action: str = Field(min_length=1, max_length=600)
    target: str = Field(min_length=1, max_length=255)
    requires_human_approval: Literal[True] = True
    rollback_notes: str = Field(default="", max_length=500)
    source_chunk_id: str | None = Field(default=None, max_length=128)


class DetectionRuleDraft(BaseModel):
    """Draft Sigma or KQL detection rule (inert text output)."""

    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=1, max_length=200)
    format: Literal["sigma", "kql"]
    rule_body: str = Field(min_length=1, max_length=16_384)
    mitre_technique_ids: list[str] = Field(default_factory=list)
    tuning_notes: str = Field(default="", max_length=1000)


class RemediationPlanOutput(BaseModel):
    """Stage 4 Reasoning-LLM remediation playbook and detection draft contract."""

    model_config = ConfigDict(extra="forbid")

    containment_steps: list[ActionStep] = Field(default_factory=list)
    eradication_recovery_steps: list[ActionStep] = Field(default_factory=list)
    sigma_rules: list[DetectionRuleDraft] = Field(default_factory=list)
    escalation_notes: str = Field(default="", max_length=1500)


def compute_remediation_digest(plan: RemediationPlanOutput) -> str:
    """Compute a deterministic SHA-256 hex digest of a draft RemediationPlanOutput."""
    canonical = json.dumps(
        plan.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
