"""Pure presentation helpers, stage metadata, and safe formatting for the SOC UI."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sentinel_ai.api.schemas import InvestigationProgressEvent
from sentinel_ai.domain.schemas.audit import AuditEventRecord

ProgressOrAuditEvent = AuditEventRecord | InvestigationProgressEvent


@dataclass(frozen=True)
class PipelineStageInfo:
    """Display metadata for a SentinelAI investigation pipeline stage."""

    key: str
    label: str
    description: str


PIPELINE_STAGES: tuple[PipelineStageInfo, ...] = (
    PipelineStageInfo("ingestion", "Alert Ingestion", "Validated and normalized alert"),
    PipelineStageInfo("triage", "Stage 1: Triage", "Allowlist check and fast-LLM triage"),
    PipelineStageInfo(
        "enrich_threat_intel",
        "Stage 2a: Threat Intel MCP",
        "Public IOC reputation lookups",
    ),
    PipelineStageInfo(
        "enrich_soc_context",
        "Stage 2b: SOC Context MCP",
        "Internal asset & historical context",
    ),
    PipelineStageInfo(
        "threat_analysis",
        "Stage 3: Threat Analysis",
        "Reasoning LLM correlation & RAG retrieval",
    ),
    PipelineStageInfo(
        "verdict_approval",
        "Gate 1: Verdict Approval",
        "Human-in-the-Loop verdict review",
    ),
    PipelineStageInfo(
        "remediation",
        "Stage 4: Remediation Drafts",
        "Inert containment & Sigma/KQL drafting",
    ),
    PipelineStageInfo(
        "verify_and_report",
        "Stage 5: Verification & Report",
        "Deterministic citation & Sigma verification",
    ),
    PipelineStageInfo(
        "remediation_approval",
        "Gate 2: Remediation Approval",
        "Human-in-the-Loop draft remediation review",
    ),
    PipelineStageInfo(
        "finalize_report",
        "Finalized Report",
        "Final approved report persisted",
    ),
)

STATUS_LABELS: dict[str, str] = {
    "queued": "Queued",
    "running": "Running",
    "awaiting_approval": "Awaiting Approval",
    "completed": "Completed",
    "failed_retryable": "Failed (Retryable)",
    "failed": "Failed",
    "cancelled": "Cancelled",
}

VERDICT_LABELS: dict[str, str] = {
    "true_positive": "True Positive",
    "benign_positive": "Benign Positive",
    "false_positive": "False Positive",
    "suspicious_needs_escalation": "Suspicious — Needs Escalation",
}

SEVERITY_CHOICES: tuple[str, ...] = (
    "critical",
    "high",
    "medium",
    "low",
    "informational",
    "unknown",
)

INVESTIGATION_STATUS_CHOICES: tuple[str, ...] = (
    "queued",
    "running",
    "awaiting_approval",
    "completed",
    "failed_retryable",
    "failed",
    "cancelled",
)

SOURCE_SYSTEM_CHOICES: tuple[str, ...] = (
    "canonical",
    "elastic_ecs",
    "ms_sentinel",
)


def format_timestamp(value: datetime | str | None) -> str:
    """Format an ISO/datetime timestamp concisely in UTC."""
    if value is None:
        return "—"
    if isinstance(value, str):
        return value.replace("T", " ").replace("+00:00", "Z")[:19]
    return value.strftime("%Y-%m-%d %H:%M:%S UTC")


def short_id(value: Any) -> str:
    """Return an 8-character prefix for compact UUID display."""
    if value is None:
        return "—"
    return str(value)[:8]


def format_confidence(value: float | None) -> str:
    """Format confidence score as a percentage string."""
    if value is None:
        return "—"
    return f"{round(value * 100)}%"


def format_verdict(value: str | None) -> str:
    """Human-readable label for a verdict value."""
    if not value:
        return "—"
    return VERDICT_LABELS.get(value, value.replace("_", " ").title())


def format_status(value: str | None) -> str:
    """Human-readable label for an investigation status."""
    if not value:
        return "—"
    return STATUS_LABELS.get(value, value.replace("_", " ").title())


def derive_completed_stages(
    events: Sequence[ProgressOrAuditEvent],
) -> dict[str, ProgressOrAuditEvent]:
    """Map pipeline stage keys strictly from persisted completion/decision events.

    Never fabricates node-start progress; only marks stages confirmed by persisted events.
    """
    completed: dict[str, ProgressOrAuditEvent] = {}
    for ev in events:
        if ev.event_type == "investigation_queued":
            completed["ingestion"] = ev
        elif ev.event_type in {
            "stage_completed",
            "analyst_decision_recorded",
            "investigation_completed",
        }:
            completed[ev.stage_name] = ev
    return completed


def summarize_event_for_feed(event: ProgressOrAuditEvent) -> str:
    """Build a concise, human-readable single-line summary for an audit or SSE progress event."""
    payload: dict[str, Any] = (
        dict(event.summary)
        if isinstance(event, InvestigationProgressEvent)
        else dict(event.payload)
    )
    etype = event.event_type
    if etype == "investigation_queued":
        src = payload.get("source_system", "")
        ext = payload.get("external_alert_id", "")
        return f"Alert queued ({src} / {ext})"
    if etype == "stage_started":
        retry_mode = payload.get("retry_mode", "initial")
        return f"Orchestration started (mode={retry_mode})"
    if etype == "stage_completed":
        stage = event.stage_name
        if stage == "triage":
            cat = payload.get("alert_category", "—")
            scope = payload.get("investigation_scope", "standard")
            return f"Triage completed: category={cat}, scope={scope}"
        if stage == "enrich_threat_intel":
            count = payload.get("ioc_enriched_count", 0)
            deg = " (degraded)" if payload.get("ti_degraded") else ""
            return f"Threat Intel MCP completed: {count} IOC(s) enriched{deg}"
        if stage == "enrich_soc_context":
            crit = payload.get("asset_criticality", "medium")
            deg = " (degraded)" if payload.get("soc_degraded") else ""
            return f"SOC Context MCP completed: criticality={crit}{deg}"
        if stage == "threat_analysis":
            v = payload.get("verdict", "—")
            s = payload.get("severity", "—")
            rag = payload.get("rag_chunk_count", 0)
            return f"Threat Analysis completed: {v} ({s}), {rag} RAG chunk(s)"
        if stage == "remediation":
            c = payload.get("containment_count", 0)
            sig = payload.get("sigma_count", 0)
            return f"Remediation drafts generated: {c} containment step(s), {sig} rule draft(s)"
        if stage == "verify_and_report":
            vs = payload.get("verification_status", "verified")
            return f"Evidence verification completed: status={vs}"
        return f"Stage '{stage}' completed"
    if etype == "approval_required":
        gate = payload.get("gate_type", "verdict")
        if isinstance(event, AuditEventRecord) and payload.get("reason_for_pause"):
            return f"Paused at {gate} gate: {payload['reason_for_pause']}"
        return f"Paused at {gate} gate (human review required)"
    if etype == "analyst_decision_recorded":
        gate = payload.get("gate_type", "verdict")
        dec = payload.get("decision", "")
        if isinstance(event, AuditEventRecord):
            return f"Analyst '{event.actor_id}' recorded {gate} decision: {dec}"
        return f"Analyst recorded {gate} decision: {dec}"
    if etype == "investigation_completed":
        v = payload.get("verdict", "—")
        s = payload.get("severity", "—")
        return f"Investigation completed: verdict={v}, severity={s}"
    if etype == "investigation_failed":
        code = payload.get("error_code", "ERR_ORCHESTRATION_FAILED")
        return f"Investigation failed ({code})"
    return f"{etype} ({event.stage_name})"
