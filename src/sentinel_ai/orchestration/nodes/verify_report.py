"""Stage 5 deterministic Evidence Verification & Final Investigation Report Compiler."""

from __future__ import annotations

import html
import re
from collections.abc import Awaitable, Callable
from uuid import UUID

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.schemas.investigation import (
    AllowlistConflict,
    CVECorrelation,
    EvidenceClaim,
    EvidenceItem,
    EvidenceProvenance,
    FinalInvestigationReport,
    InferredConclusion,
    MitreMapping,
    RemediationPlanOutput,
    RetrievedChunk,
    ThreatAnalysisOutput,
    VerificationDiff,
    VerificationOutput,
)
from sentinel_ai.orchestration.state import InvestigationRuntime, InvestigationState
from sentinel_ai.security.mitre_validator import normalize_tactic, normalize_technique_name
from sentinel_ai.security.redactor import Redactor
from sentinel_ai.security.sigma_validator import validate_sigma_rule

logger = get_logger(__name__)

MAX_VERIFICATION_RETRIES = 1
_SCRIPT_TAG_RE = re.compile(r"(?i)</?\s*script\b[^>]*>")
_BACKTICK_RUN_RE = re.compile(r"`+")


def _unique_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        cleaned = item.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            out.append(cleaned)
    return out


def _scrub_and_optionally_restore(text: str, runtime: InvestigationRuntime) -> str:
    """Always scrub secrets permanently; mask/restore internal entities per policy."""
    # Mandatory permanent secret scrubbing (independent of PII redaction setting)
    secret_scrubbed, _ = Redactor.scrub_secrets_only(text)
    if not runtime.redactor.mask_pii_enabled:
        return secret_scrubbed

    redacted = str(
        runtime.redactor.redact_text(
            secret_scrubbed,
            redaction_map=runtime.redaction_map,
        ).redacted
    )
    if not runtime.restore_internal_entities:
        return redacted
    # RedactionMap ONLY stores reversible internal hosts/IPs/emails, NEVER secrets
    return runtime.redaction_map.restore(redacted)


def _escape_md_inline(text: str) -> str:
    """Neutralize raw HTML/script tags in untrusted prose while keeping Markdown readable."""
    neutralized = _SCRIPT_TAG_RE.sub(lambda m: html.escape(m.group(0)), text)
    return neutralized.replace("<", "&lt;").replace(">", "&gt;")


def _render_fenced_code_block(body: str, *, lang: str = "yaml") -> list[str]:
    """Render a CommonMark-safe fenced code block that content cannot prematurely close."""
    normalized = body.replace("\r\n", "\n").replace("\r", "\n").rstrip()
    max_ticks = max(
        (len(match.group(0)) for match in _BACKTICK_RUN_RE.finditer(normalized)),
        default=0,
    )
    fence = "`" * max(3, max_ticks + 1)
    return [f"{fence}{lang}", normalized, fence]


def _clean_internal_field(
    value: str,
    *,
    category: str,
    runtime: InvestigationRuntime,
    prefer_redactor_match: bool = False,
) -> str:
    """Always scrub secrets permanently; mask internal metadata per PII/protected policy."""
    secret_scrubbed, _ = Redactor.scrub_secrets_only(value)
    if not runtime.redactor.mask_pii_enabled:
        return secret_scrubbed

    redacted = str(
        runtime.redactor.redact_text(
            secret_scrubbed,
            redaction_map=runtime.redaction_map,
        ).redacted
    )
    if not runtime.restore_internal_entities:
        if prefer_redactor_match and redacted != secret_scrubbed:
            return redacted
        if not redacted:
            return redacted
        return runtime.redaction_map.register(category, redacted)
    return runtime.redaction_map.restore(redacted)


def _sanitize_report_structures(
    report: FinalInvestigationReport,
    runtime: InvestigationRuntime,
) -> FinalInvestigationReport:
    """Apply secret scrubbing and opt-in protected internal-entity restoration to report fields."""

    def _clean(val: str) -> str:
        return _scrub_and_optionally_restore(val, runtime)

    observed = [
        claim.model_copy(update={"statement": _clean(claim.statement)})
        for claim in report.observed_evidence
    ]
    inferred = [
        item.model_copy(
            update={
                "conclusion": _clean(item.conclusion),
                "reasoning": _clean(item.reasoning),
            }
        )
        for item in report.inferred_conclusions
    ]
    evidence_items = [
        ev.model_copy(update={"summary": _clean(ev.summary)}) for ev in report.evidence_items
    ]
    provenance = [
        prov.model_copy(
            update={
                "source": _clean(prov.source),
                "target_ref": _clean(prov.target_ref) if prov.target_ref else None,
                "error_message": _clean(prov.error_message) if prov.error_message else None,
                "provider_errors": [_clean(err) for err in prov.provider_errors],
                "note": _clean(prov.note) if prov.note else None,
            }
        )
        for prov in report.provenance
    ]
    ioc_enrichments = [
        ioc.model_copy(
            update={
                "defanged_value": _clean(ioc.defanged_value),
                "provider_hits": [
                    hit.model_copy(
                        update={
                            "provider": _clean(hit.provider),
                            "summary": _clean(hit.summary),
                            "tags": [_clean(tag) for tag in hit.tags],
                        }
                    )
                    for hit in ioc.provider_hits
                ],
            }
        )
        for ioc in report.ioc_enrichments
    ]
    soc_context = report.soc_context
    if soc_context is not None:
        soc_context = soc_context.model_copy(
            update={
                "asset_id": (
                    _clean_internal_field(
                        soc_context.asset_id,
                        category="ASSET_ID",
                        runtime=runtime,
                    )
                    if soc_context.asset_id
                    else None
                ),
                "hostname": (
                    _clean_internal_field(
                        soc_context.hostname,
                        category="INTERNAL_HOST",
                        runtime=runtime,
                        prefer_redactor_match=True,
                    )
                    if soc_context.hostname
                    else None
                ),
                "owner_team": (
                    _clean_internal_field(
                        soc_context.owner_team,
                        category="OWNER_TEAM",
                        runtime=runtime,
                    )
                    if soc_context.owner_team
                    else None
                ),
                "related_alert_ids": [_clean(aid) for aid in soc_context.related_alert_ids],
                "allowlist_hits": [_clean(hit) for hit in soc_context.allowlist_hits],
            }
        )
    allowlist_match = report.allowlist_match
    if allowlist_match is not None and allowlist_match.reason:
        allowlist_match = allowlist_match.model_copy(
            update={"reason": _clean(allowlist_match.reason)}
        )
    allowlist_conflicts = [
        conflict.model_copy(update={"reason": _clean(conflict.reason)})
        for conflict in report.allowlist_conflicts
    ]
    remediation = report.remediation_plan
    if remediation is not None:
        remediation = remediation.model_copy(
            update={
                "containment_steps": [
                    step.model_copy(
                        update={
                            "action": _clean(step.action),
                            "target": _clean(step.target),
                            "rollback_notes": _clean(step.rollback_notes),
                        }
                    )
                    for step in remediation.containment_steps
                ],
                "eradication_recovery_steps": [
                    step.model_copy(
                        update={
                            "action": _clean(step.action),
                            "target": _clean(step.target),
                            "rollback_notes": _clean(step.rollback_notes),
                        }
                    )
                    for step in remediation.eradication_recovery_steps
                ],
                "sigma_rules": [
                    draft.model_copy(
                        update={
                            "title": _clean(draft.title),
                            "rule_body": _clean(draft.rule_body),
                            "tuning_notes": _clean(draft.tuning_notes),
                        }
                    )
                    for draft in remediation.sigma_rules
                ],
                "escalation_notes": _clean(remediation.escalation_notes),
            }
        )

    cve_correlations = [
        corr.model_copy(update={"relevance": _clean(corr.relevance)})
        for corr in report.cve_correlations
    ]
    retrieved_knowledge = [
        chunk.model_copy(
            update={
                "title": _clean(chunk.title),
                "content": _clean(chunk.content),
            }
        )
        for chunk in report.retrieved_knowledge
    ]

    return report.model_copy(
        update={
            "executive_summary": _clean(report.executive_summary),
            "observed_evidence": observed,
            "inferred_conclusions": inferred,
            "evidence_items": evidence_items,
            "provenance": provenance,
            "cve_correlations": cve_correlations,
            "retrieved_knowledge": retrieved_knowledge,
            "ioc_enrichments": ioc_enrichments,
            "allowlist_match": allowlist_match,
            "allowlist_conflicts": allowlist_conflicts,
            "soc_context": soc_context,
            "remediation_plan": remediation,
            "analyst_decision": (
                report.analyst_decision.model_copy(
                    update={
                        "analyst_notes": (
                            _clean(report.analyst_decision.analyst_notes)
                            if report.analyst_decision.analyst_notes
                            else None
                        )
                    }
                )
                if report.analyst_decision is not None
                else None
            ),
            "remediation_decision": (
                report.remediation_decision.model_copy(
                    update={
                        "analyst_notes": (
                            _clean(report.remediation_decision.analyst_notes)
                            if report.remediation_decision.analyst_notes
                            else None
                        )
                    }
                )
                if report.remediation_decision is not None
                else None
            ),
            "limitations": [_clean(x) for x in report.limitations],
            "unresolved_questions": [_clean(x) for x in report.unresolved_questions],
            "warnings": [_clean(x) for x in report.warnings],
        }
    )


def remediation_has_drafts(plan: RemediationPlanOutput | None) -> bool:
    """Return True if a draft RemediationPlanOutput contains steps or detection rules."""
    if plan is None:
        return False
    return bool(plan.containment_steps or plan.eradication_recovery_steps or plan.sigma_rules)


def finalize_and_render_report(
    report: FinalInvestigationReport,
    *,
    alert_title: str,
    runtime: InvestigationRuntime,
) -> FinalInvestigationReport:
    """Sanitize structured report fields and render HTML-safe Markdown."""
    sanitized = _sanitize_report_structures(report, runtime)
    md = _render_markdown_report(
        sanitized,
        alert_title=_scrub_and_optionally_restore(alert_title, runtime),
        restore_internal_entities=runtime.restore_internal_entities,
    )
    return sanitized.model_copy(update={"markdown_report": md})


def _render_markdown_report(
    report: FinalInvestigationReport,
    *,
    alert_title: str,
    restore_internal_entities: bool,
) -> str:
    """Compile a structured, HTML-safe Markdown investigation report."""
    lines: list[str] = [
        f"# SentinelAI Investigation Report — {_escape_md_inline(alert_title)}",
        "",
        f"- **Investigation ID**: `{report.investigation_id}`",
        f"- **Alert ID**: `{report.alert_id}`",
        f"- **Verdict**: `{report.verdict}`",
        f"- **Severity**: `{report.severity}`",
        f"- **Confidence**: `{report.confidence:.2f}`",
        *(
            [
                f"- **Original AI Model Verdict**: `{report.original_model_verdict}`",
                f"- **Original AI Model Severity**: `{report.original_model_severity}`",
                f"- **Original AI Model Confidence**: `{report.original_model_confidence:.2f}`"
                if report.original_model_confidence is not None
                else "- **Original AI Model Confidence**: `n/a`",
                f"- **Verdict Overridden by Analyst**: `{report.verdict_overridden_by_analyst}`",
            ]
            if report.original_model_verdict is not None
            else []
        ),
        f"- **Remediation Approval Status**: `{report.remediation_approval_status}`",
        f"- **Verification Status**: `{report.verification_status}`",
        (
            "- **Entity Display Mode**: `protected_internal` "
            "(internal hostnames/IPs restored; secrets permanently redacted)"
            if restore_internal_entities
            else "- **Entity Display Mode**: `redacted` (internal entities and secrets masked)"
        ),
        f"- **Generated At (UTC)**: `{report.generated_at.isoformat()}`",
        "",
        "## Executive Summary",
        _escape_md_inline(report.executive_summary),
        "",
    ]

    if report.allowlist_match is not None:
        lines.extend(
            [
                "## Allowlist Assessment",
                f"- **Matched Rule**: `{report.allowlist_match.rule_name or 'allowlist'}`",
                f"- **Reason**: {_escape_md_inline(report.allowlist_match.reason or '')}",
            ]
        )
        if report.allowlist_conflicts:
            lines.append("- **Auto-Close Blocked Due to Conflicting High-Risk Indicators**:")
            for conflict in report.allowlist_conflicts:
                lines.append(
                    f"  - `{conflict.rule_id}` (`{conflict.field_source}`): "
                    f"{_escape_md_inline(conflict.reason)}"
                )
        lines.append("")

    lines.append("## Observed Evidence")
    if report.observed_evidence:
        for claim in report.observed_evidence:
            refs = ", ".join(f"`{r}`" for r in claim.evidence_refs) or "`none`"
            lines.append(f"- {_escape_md_inline(claim.statement)} _(refs: {refs})_")
    else:
        lines.append("- No direct observations recorded.")
    lines.append("")

    lines.append("## Inferred Conclusions")
    if report.inferred_conclusions:
        for conc in report.inferred_conclusions:
            refs = ", ".join(f"`{r}`" for r in conc.supporting_evidence_refs) or "`none`"
            reason_suffix = (
                f" — {_escape_md_inline(conc.reasoning)}" if conc.reasoning else ""
            )
            lines.append(
                f"- **[{conc.confidence:.2f}]** {_escape_md_inline(conc.conclusion)}"
                f"{reason_suffix} _(supporting refs: {refs})_"
            )
    else:
        lines.append("- No inferred conclusions recorded.")
    lines.append("")

    lines.append("## MITRE ATT&CK Mappings")
    if report.mitre_mappings:
        lines.extend(
            [
                "| Technique ID | Technique Name | Tactic | Confidence | Evidence Refs |",
                "| :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for m in report.mitre_mappings:
            refs = ", ".join(f"`{r}`" for r in m.evidence_refs)
            chunk_suffix = f" (rag: `{m.rag_chunk_id}`)" if m.rag_chunk_id else ""
            lines.append(
                f"| `{m.technique_id}` | {_escape_md_inline(m.technique_name)} "
                f"| `{m.tactic}` | {m.confidence:.2f} | {refs}{chunk_suffix} |"
            )
    else:
        lines.append("- No verified MITRE ATT&CK mappings.")
    lines.append("")

    if report.cve_correlations:
        lines.extend(
            [
                "## CVE & KEV Correlations",
                "| CVE ID | CISA KEV | CVSS | Relevance | RAG Chunk ID |",
                "| :--- | :---: | :---: | :--- | :--- |",
            ]
        )
        for corr in report.cve_correlations:
            cvss_str = f"{corr.cvss_score:.1f}" if corr.cvss_score is not None else "n/a"
            lines.append(
                f"| `{corr.cve_id}` | `{corr.is_kev}` | `{cvss_str}` "
                f"| {_escape_md_inline(corr.relevance)} | `{corr.rag_chunk_id or '-'}` |"
            )
        lines.append("")

    if report.retrieved_knowledge:
        lines.extend(
            [
                "## Retrieved Knowledge & Provenance",
                "| Chunk ID | Collection | Source ID | Source | Version | Score | Origin |",
                "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for chunk in report.retrieved_knowledge:
            origin = (
                "`SYNTHETIC DEMO`"
                if chunk.is_synthetic
                else f"`{chunk.metadata.get('data_origin', 'reference_feed')}`"
            )
            lines.append(
                f"| `{chunk.chunk_id}` | `{chunk.collection}` | `{chunk.external_id}` "
                f"| `{_escape_md_inline(chunk.source)}` "
                f"| `{_escape_md_inline(chunk.document_version)}` "
                f"| {chunk.score:.4f} | {origin} |"
            )
        lines.append("")

    lines.append("## Threat Intelligence Enrichment (Defanged IOCs)")
    if report.ioc_enrichments:
        lines.extend(
            [
                "| IOC ID | Type | Defanged Indicator | Verdict | Risk | Mock | Cached |",
                "| :--- | :--- | :--- | :--- | :---: | :---: | :---: |",
            ]
        )
        for ioc in report.ioc_enrichments:
            lines.append(
                f"| `{ioc.ioc_id}` | `{ioc.ioc_type}` | `{_escape_md_inline(ioc.defanged_value)}` "
                f"| `{ioc.verdict}` | {ioc.risk_score} | `{ioc.is_mock}` | `{ioc.cached}` |"
            )
    else:
        lines.append("- No external IOC enrichment executed.")
    lines.append("")

    if report.soc_context is not None:
        soc = report.soc_context
        lines.extend(
            [
                "## Internal SOC Context",
                f"- **Asset ID**: `{_escape_md_inline(soc.asset_id or 'unmatched')}`",
                f"- **Hostname**: `{_escape_md_inline(soc.hostname or 'unknown')}`",
                f"- **Asset Criticality**: `{soc.asset_criticality}`",
                f"- **Owner Team**: `{_escape_md_inline(soc.owner_team or 'unknown')}`",
                (
                    f"- **Related Alerts (24h / Total)**: `{soc.recent_alert_count_24h}` / "
                    f"`{len(soc.related_alert_ids)}`"
                ),
                "",
            ]
        )

    lines.append("## Remediation Recommendations (DRAFT ONLY — Human Approval Required)")
    lines.append(
        "_All remediation actions remain inert drafts. No automated containment was executed._"
    )
    if report.remediation_approval_status == "rejected":
        lines.append(
            "- **Status**: Draft remediation was **rejected** by an authorized analyst; "
            "active remediation steps were cleared."
        )
        if report.rejected_remediation_digest:
            lines.append(
                f"- **Preserved Rejected Draft Digest (SHA-256)**: "
                f"`{report.rejected_remediation_digest}`"
            )
        if report.remediation_decision and report.remediation_decision.analyst_notes:
            lines.append(
                f"- **Rejection Rationale**: "
                f"{_escape_md_inline(report.remediation_decision.analyst_notes)}"
            )
    elif report.remediation_plan is not None:
        if report.remediation_plan.containment_steps:
            lines.append("### Containment")
            for step in sorted(
                report.remediation_plan.containment_steps, key=lambda s: s.priority
            ):
                lines.append(
                    f"- **[P{step.priority}]** {_escape_md_inline(step.action)} "
                    f"(target: `{_escape_md_inline(step.target)}`, "
                    f"human_approval=`{step.requires_human_approval}`)"
                )
        if report.remediation_plan.eradication_recovery_steps:
            lines.append("### Eradication & Recovery")
            for step in sorted(
                report.remediation_plan.eradication_recovery_steps, key=lambda s: s.priority
            ):
                lines.append(
                    f"- **[P{step.priority}]** {_escape_md_inline(step.action)} "
                    f"(target: `{_escape_md_inline(step.target)}`, "
                    f"human_approval=`{step.requires_human_approval}`)"
                )
        if report.remediation_plan.sigma_rules:
            lines.append("### Draft Sigma Detection Rules (Validated YAML)")
            for draft in report.remediation_plan.sigma_rules:
                lines.append(f"#### {_escape_md_inline(draft.title)}")
                lines.extend(_render_fenced_code_block(draft.rule_body, lang="yaml"))
                if draft.tuning_notes:
                    lines.append(f"_Tuning notes: {_escape_md_inline(draft.tuning_notes)}_")
        if report.remediation_plan.escalation_notes:
            esc = _escape_md_inline(report.remediation_plan.escalation_notes)
            lines.append(f"\n**Escalation Notes**: {esc}")
    else:
        lines.append("- No remediation actions required.")
    lines.append("")

    if report.analyst_decision is not None or report.remediation_decision is not None:
        lines.append("## Human-in-the-Loop Approval Decisions")
        if report.analyst_decision is not None:
            vd = report.analyst_decision
            lines.extend(
                [
                    "### Gate 1 — Verdict Approval",
                    f"- **Decision**: `{vd.decision}`",
                    f"- **Actor**: `{_escape_md_inline(vd.analyst_id)}` "
                    f"(role: `{_escape_md_inline(vd.analyst_role or 'unknown')}`)",
                    f"- **Decided At (UTC)**: `{vd.decided_at.isoformat()}`",
                    f"- **Model Assessment -> Final Decision**: "
                    f"`{report.original_model_verdict or report.verdict}` / "
                    f"`{report.original_model_severity or report.severity}` -> "
                    f"`{report.verdict}` / `{report.severity}`",
                ]
            )
            if vd.analyst_notes:
                lines.append(f"- **Comments**: {_escape_md_inline(vd.analyst_notes)}")
        if report.remediation_decision is not None:
            rd = report.remediation_decision
            lines.extend(
                [
                    "### Gate 2 — Remediation Approval",
                    f"- **Decision**: `{rd.decision}` "
                    f"(status: `{report.remediation_approval_status}`)",
                    f"- **Actor**: `{_escape_md_inline(rd.analyst_id)}` "
                    f"(role: `{_escape_md_inline(rd.analyst_role or 'unknown')}`)",
                    f"- **Decided At (UTC)**: `{rd.decided_at.isoformat()}`",
                ]
            )
            if rd.analyst_notes:
                lines.append(f"- **Comments**: {_escape_md_inline(rd.analyst_notes)}")
        lines.append("")

    lines.append("## Intelligence & SOC Provenance")
    if report.provenance:
        lines.extend(
            [
                "| Server | Tool | Target | Source | Mode | OK | Error / Note |",
                "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |",
            ]
        )
        for prov in report.provenance:
            detail = prov.error_code or prov.note or ""
            lines.append(
                f"| `{prov.server}` | `{prov.tool}` | `{prov.target_ref or '-'}` "
                f"| `{_escape_md_inline(prov.source)}` | `{prov.mode}` | `{prov.ok}` "
                f"| {_escape_md_inline(detail[:120])} |"
            )
    else:
        lines.append("- No external MCP tool calls executed.")
    lines.append("")

    lines.append("## Limitations")
    for item in report.limitations:
        lines.append(f"- {_escape_md_inline(item)}")
    lines.append("")

    lines.append("## Unresolved Questions")
    if report.unresolved_questions:
        for question in report.unresolved_questions:
            lines.append(f"- {_escape_md_inline(question)}")
    else:
        lines.append("- None identified.")
    lines.append("")

    if report.warnings:
        lines.append("## Warnings")
        for warn in report.warnings:
            lines.append(f"- {_escape_md_inline(warn)}")
        lines.append("")

    return "\n".join(lines).strip() + "\n"


def _build_standard_limitations(
    state: InvestigationState,
    runtime: InvestigationRuntime,
) -> list[str]:
    meta = runtime.mitre_catalog.metadata
    rag_evidence: list[RetrievedChunk] = list(state.get("rag_evidence", []))
    rag_degraded = bool(state.get("rag_degraded", False))
    rag_failed_cols = list(state.get("rag_failed_collections", []))
    has_mitre_rag = any(c.collection == "mitre_attack" for c in rag_evidence)
    has_vuln_rag = any(c.collection == "vulnerabilities" for c in rag_evidence)
    has_synthetic_incident = any(
        c.collection == "incident_knowledge" and c.is_synthetic for c in rag_evidence
    )

    limitations: list[str] = []
    if has_mitre_rag:
        mitre_versions = sorted(
            {
                str(c.metadata.get("source_version") or c.document_version)
                for c in rag_evidence
                if c.collection == "mitre_attack"
            }
        )
        limitations.append(
            "MITRE ATT&CK attribution used hybrid Qdrant RAG (`mitre_attack`, versions: "
            f"{', '.join(mitre_versions[:3])}) with the curated local Enterprise "
            f"v{meta.attack_version} catalogue as fallback."
        )
    else:
        limitations.append(
            f"MITRE ATT&CK validation uses the curated local Enterprise v{meta.attack_version} "
            f"reference catalogue (catalog v{meta.catalog_version}, updated {meta.updated_at}, "
            f"{runtime.mitre_catalog.technique_count} techniques; NOT comprehensive)."
        )

    if rag_degraded:
        failed_str = ", ".join(sorted(set(rag_failed_cols))) or "unspecified"
        limitations.append(
            f"Knowledge retrieval was partially or fully degraded for collection(s): "
            f"{failed_str}; results from healthy collections were preserved and missing "
            "collections fell back safely."
        )

    if has_synthetic_incident:
        limitations.append(
            "Retrieved `incident_knowledge` entries are clearly labeled SYNTHETIC DEMO POC "
            "reference cases and do NOT represent genuine historical organizational incidents."
        )

    alert = state["canonical_alert"]
    if alert.extracted_cves and not has_vuln_rag:
        reason_suffix = (
            "because Phase 4 RAG knowledge retrieval is not attached."
            if runtime.knowledge_retriever is None
            else "because no matching `vulnerabilities` RAG records were retrieved."
        )
        limitations.append(
            "CVE identifier(s) referenced in alert metadata "
            f"({', '.join(sorted(set(alert.extracted_cves)))}) were NOT correlated against "
            f"NVD/CISA KEV {reason_suffix}"
        )

    ioc_enrichments = state.get("ioc_enrichments", [])
    provenance = state.get("provenance_records", [])
    ti_degraded = bool(state.get("ti_degraded", False))
    any_mock = any(item.is_mock for item in ioc_enrichments)
    any_ti_error = any(
        prov.server == "sentinel-threat-intel" and not prov.ok for prov in provenance
    )
    if ti_degraded or any_mock or any_ti_error:
        limitations.append(
            "External threat intelligence was partial, unavailable, or ran in opt-in mock mode; "
            "missing/unknown/mock IOC results were NOT interpreted as benign."
        )

    if state.get("soc_degraded", False):
        limitations.append(
            "Internal SOC context enrichment was partial or unavailable; asset criticality "
            "and historical alert correlation may be incomplete."
        )

    return limitations


def _validate_mitre_against_rag(
    mapping: MitreMapping,
    chunk: RetrievedChunk,
) -> list[str]:
    """Validate a MitreMapping against a specific retrieved `mitre_attack` RAG chunk."""
    errors: list[str] = []
    if chunk.collection != "mitre_attack":
        errors.append(
            f"{mapping.technique_id}: rag_chunk_id '{chunk.chunk_id}' is not from 'mitre_attack'"
        )
        return errors
    if chunk.external_id.strip().upper() != mapping.technique_id.strip().upper():
        errors.append(
            f"{mapping.technique_id}: rag_chunk_id '{chunk.chunk_id}' belongs to "
            f"'{chunk.external_id}', not '{mapping.technique_id}'"
        )
    expected_name = str(chunk.metadata.get("technique_name") or chunk.title).strip()
    if normalize_technique_name(mapping.technique_name) != normalize_technique_name(expected_name):
        errors.append(
            f"Technique name mismatch for {mapping.technique_id}: got "
            f"'{mapping.technique_name}', expected '{expected_name}'"
        )
    chunk_tactics = [normalize_tactic(str(t)) for t in (chunk.metadata.get("tactics") or [])]
    norm_tactic = normalize_tactic(mapping.tactic)
    if chunk_tactics and norm_tactic not in chunk_tactics:
        errors.append(
            f"Invalid tactic '{mapping.tactic}' for {mapping.technique_id}; "
            f"allowed tactics: {', '.join(sorted(set(chunk_tactics)))}"
        )
    return errors


def make_verify_and_report_node(
    runtime: InvestigationRuntime,
) -> Callable[[InvestigationState], Awaitable[InvestigationState]]:
    """Build Stage 5 deterministic Evidence Verification & Final Report node."""

    async def verify_and_report_node(state: InvestigationState) -> InvestigationState:
        alert = state["canonical_alert"]
        inv_uuid = UUID(state["investigation_id"])
        alert_uuid = UUID(state["alert_id"])
        retries = int(state.get("verification_retries", 0))
        analysis = state.get("threat_analysis")
        remediation = state.get("remediation_plan")
        evidence_items: list[EvidenceItem] = list(state.get("evidence_items", []))
        provenance_records: list[EvidenceProvenance] = list(state.get("provenance_records", []))
        ioc_enrichments = list(state.get("ioc_enrichments", []))
        allowlist_match = state.get("allowlist_match")
        allowlist_conflicts: list[AllowlistConflict] = list(
            state.get("allowlist_conflicts", [])
        )
        triage = state.get("triage_result")
        warnings = list(state.get("warnings", []))

        logger.info(
            "stage_started",
            stage="verify_and_report",
            retries=retries,
            has_analysis=analysis is not None,
            has_remediation=remediation is not None,
        )

        # --- Fast-path close compilation (came directly from triage) ---
        if analysis is None:
            observed_claims = [
                EvidenceClaim(statement=ev.summary[:600], evidence_refs=[ev.evidence_id])
                for ev in evidence_items
            ]
            rationale = (
                triage.rationale
                if triage is not None
                else "Closed on deterministic fast-path."
            )
            inferred_claims = [
                InferredConclusion(
                    conclusion=rationale[:600],
                    supporting_evidence_refs=[ev.evidence_id for ev in evidence_items],
                    confidence=0.95 if allowlist_match else 0.90,
                    reasoning=(
                        "Deterministic allowlist match with zero conflicting high-risk indicators."
                        if allowlist_match
                        else (
                            "Validated low-severity benign fast-path triage with zero "
                            "high-risk indicators."
                        )
                    ),
                )
            ]
            limitations = _unique_preserve(
                [
                    (
                        "Fast-path closure skipped external Threat Intelligence and SOC "
                        "Context enrichment."
                    ),
                    *_build_standard_limitations(state, runtime),
                ]
            )
            unresolved = [
                (
                    "Confirm periodically that the matched allowlist/benign suppression "
                    "rule remains authorized."
                )
            ]
            report = FinalInvestigationReport(
                investigation_id=inv_uuid,
                alert_id=alert_uuid,
                verdict="false_positive" if allowlist_match else "benign_positive",
                severity="low",
                confidence=0.95 if allowlist_match else 0.90,
                executive_summary=rationale,
                observed_evidence=observed_claims,
                inferred_conclusions=inferred_claims,
                evidence_items=evidence_items,
                provenance=provenance_records,
                allowlist_match=allowlist_match,
                allowlist_conflicts=allowlist_conflicts,
                soc_context=state.get("soc_context"),
                mitre_mappings=[],
                cve_correlations=[],
                ioc_enrichments=[],
                remediation_plan=None,
                verification_status="verified",
                limitations=limitations,
                unresolved_questions=unresolved,
                warnings=_unique_preserve(warnings),
            )
            report = _sanitize_report_structures(report, runtime)
            md = _render_markdown_report(
                report,
                alert_title=_scrub_and_optionally_restore(alert.title, runtime),
                restore_internal_entities=runtime.restore_internal_entities,
            )
            report = report.model_copy(update={"markdown_report": md})
            verification = VerificationOutput(passed=True, status="verified")
            logger.info(
                "stage_completed",
                stage="verify_and_report",
                verification_status="verified",
                fast_path=True,
            )
            return {
                "verification_result": verification,
                "final_report": report,
                "status": "completed",
            }

        # --- Full deterministic verification ---
        valid_ioc_ids = {item.ioc_id for item in ioc_enrichments} | {
            ioc.ioc_id for ioc in alert.extracted_iocs if ioc.scope == "public"
        }
        valid_evidence_ids = {ev.evidence_id for ev in evidence_items} | valid_ioc_ids

        ungrounded_ioc_ids = sorted(
            {ioc_id for ioc_id in analysis.cited_ioc_ids if ioc_id not in valid_ioc_ids}
        )

        ungrounded_evidence_refs_set: set[str] = set()
        for claim in analysis.observed_evidence:
            for ref in claim.evidence_refs:
                if ref not in valid_evidence_ids:
                    ungrounded_evidence_refs_set.add(ref)
        for conc in analysis.inferred_conclusions:
            for ref in conc.supporting_evidence_refs:
                if ref not in valid_evidence_ids:
                    ungrounded_evidence_refs_set.add(ref)
        for event in analysis.attack_timeline:
            for ref in event.evidence_refs:
                if ref not in valid_evidence_ids:
                    ungrounded_evidence_refs_set.add(ref)

        # Index retrieved RAG chunks for deterministic citation & grounding checks
        rag_evidence: list[RetrievedChunk] = list(state.get("rag_evidence", []))
        rag_by_id: dict[str, RetrievedChunk] = {c.chunk_id: c for c in rag_evidence}
        mitre_rag_by_tid: dict[str, list[RetrievedChunk]] = {}
        vuln_rag_by_cve: dict[str, list[RetrievedChunk]] = {}
        for chunk in rag_evidence:
            if chunk.collection == "mitre_attack":
                mitre_rag_by_tid.setdefault(chunk.external_id.upper(), []).append(chunk)
            elif chunk.collection == "vulnerabilities":
                vuln_rag_by_cve.setdefault(chunk.external_id.upper(), []).append(chunk)

        ungrounded_chunk_ids_set: set[str] = set()

        # MITRE ATT&CK verification: retrieved `mitre_attack` RAG chunks OR local catalogue
        invalid_mitre_reasons: list[str] = []
        valid_mitre_mappings: list[MitreMapping] = []
        for mapping in analysis.mitre_mappings:
            mapping_errors: list[str] = []
            if mapping.rag_chunk_id is not None:
                rag_chunk = rag_by_id.get(mapping.rag_chunk_id)
                if rag_chunk is None:
                    ungrounded_chunk_ids_set.add(mapping.rag_chunk_id)
                    mapping_errors.append(
                        f"{mapping.technique_id}: ungrounded rag_chunk_id "
                        f"'{mapping.rag_chunk_id}'"
                    )
                else:
                    rag_errs = _validate_mitre_against_rag(mapping, rag_chunk)
                    if rag_errs:
                        if rag_chunk.collection != "mitre_attack":
                            ungrounded_chunk_ids_set.add(mapping.rag_chunk_id)
                        mapping_errors.extend(rag_errs)
            else:
                rag_candidates = mitre_rag_by_tid.get(mapping.technique_id.upper(), [])
                if rag_candidates:
                    best_rag_errs = min(
                        (_validate_mitre_against_rag(mapping, c) for c in rag_candidates),
                        key=len,
                    )
                    mapping_errors.extend(best_rag_errs)
                else:
                    cat_res = runtime.mitre_catalog.validate_mapping(
                        technique_id=mapping.technique_id,
                        technique_name=mapping.technique_name,
                        tactic=mapping.tactic,
                    )
                    mapping_errors.extend(cat_res.errors)

            bad_refs = [ref for ref in mapping.evidence_refs if ref not in valid_evidence_ids]
            ungrounded_evidence_refs_set.update(bad_refs)

            if not mapping.evidence_refs:
                mapping_errors.append(f"{mapping.technique_id}: missing required evidence_refs")
            elif bad_refs:
                bad_list = ", ".join(sorted(bad_refs))
                mapping_errors.append(
                    f"{mapping.technique_id}: ungrounded evidence_refs ({bad_list})"
                )

            if mapping_errors:
                invalid_mitre_reasons.extend(mapping_errors)
            else:
                valid_mitre_mappings.append(
                    mapping.model_copy(update={"tactic": normalize_tactic(mapping.tactic)})
                )

        # CVE/KEV verification: strictly grounded in retrieved `vulnerabilities` RAG chunks
        ungrounded_cve_ids_set: set[str] = set()
        valid_cve_correlations: list[CVECorrelation] = []
        for corr in analysis.cve_correlations:
            cve_key = corr.cve_id.strip().upper()
            matching_vuln_chunks = vuln_rag_by_cve.get(cve_key, [])
            if not matching_vuln_chunks:
                ungrounded_cve_ids_set.add(corr.cve_id)
                if corr.rag_chunk_id is not None and corr.rag_chunk_id not in rag_by_id:
                    ungrounded_chunk_ids_set.add(corr.rag_chunk_id)
                continue

            cve_valid = True
            if corr.rag_chunk_id is not None:
                cited_chunk = rag_by_id.get(corr.rag_chunk_id)
                if (
                    cited_chunk is None
                    or cited_chunk.collection != "vulnerabilities"
                    or cited_chunk.external_id.upper() != cve_key
                ):
                    ungrounded_chunk_ids_set.add(corr.rag_chunk_id)
                    ungrounded_cve_ids_set.add(corr.cve_id)
                    cve_valid = False

            if cve_valid and corr.is_kev:
                any_kev = any(bool(c.metadata.get("is_kev")) for c in matching_vuln_chunks)
                if not any_kev:
                    ungrounded_cve_ids_set.add(corr.cve_id)
                    cve_valid = False

            if cve_valid:
                valid_cve_correlations.append(corr)

        ungrounded_cve_ids = sorted(ungrounded_cve_ids_set)

        # Remediation playbook citation & Sigma YAML validation
        sigma_errors: dict[str, list[str]] = {}
        valid_sigma_rules = []
        remediation_bad_chunks: set[str] = set()
        if remediation is not None:
            for step in (*remediation.containment_steps, *remediation.eradication_recovery_steps):
                if step.source_chunk_id is not None:
                    ref_chunk = rag_by_id.get(step.source_chunk_id)
                    if ref_chunk is None or ref_chunk.collection not in {
                        "playbooks_rules",
                        "incident_knowledge",
                    }:
                        remediation_bad_chunks.add(step.source_chunk_id)
                        ungrounded_chunk_ids_set.add(step.source_chunk_id)

            for draft in remediation.sigma_rules:
                if draft.format == "sigma":
                    sigma_res = validate_sigma_rule(draft.rule_body)
                    if not sigma_res.valid:
                        sigma_errors[draft.title] = list(sigma_res.errors)
                    else:
                        valid_sigma_rules.append(draft)
                else:
                    valid_sigma_rules.append(draft)

        # Secret-leak scan on LLM outputs
        leaked_secret_fields: list[str] = []
        if Redactor.contains_unmasked_secret(analysis.model_dump_json()):
            leaked_secret_fields.append("threat_analysis")
        if remediation is not None and Redactor.contains_unmasked_secret(
            remediation.model_dump_json()
        ):
            leaked_secret_fields.append("remediation_plan")

        diff = VerificationDiff(
            ungrounded_ioc_ids=ungrounded_ioc_ids,
            ungrounded_evidence_refs=sorted(ungrounded_evidence_refs_set),
            ungrounded_mitre_ids=sorted(set(invalid_mitre_reasons)),
            ungrounded_cve_ids=ungrounded_cve_ids,
            ungrounded_chunk_ids=sorted(ungrounded_chunk_ids_set),
            invalid_sigma_titles=sorted(sigma_errors.keys()),
            leaked_secret_fields=leaked_secret_fields,
        )

        analysis_bad_chunks = ungrounded_chunk_ids_set - remediation_bad_chunks
        analysis_failed = bool(
            diff.ungrounded_ioc_ids
            or diff.ungrounded_evidence_refs
            or diff.ungrounded_mitre_ids
            or diff.ungrounded_cve_ids
            or analysis_bad_chunks
            or "threat_analysis" in diff.leaked_secret_fields
        )
        remediation_failed = bool(
            diff.invalid_sigma_titles
            or remediation_bad_chunks
            or "remediation_plan" in diff.leaked_secret_fields
        )
        passed = not analysis_failed and not remediation_failed

        # Bounded single-retry repair pass with explicit stale-state reset
        can_retry = (
            not passed
            and retries < MAX_VERIFICATION_RETRIES
            and runtime.budget_tracker.has_headroom()
        )
        if can_retry:
            retry_target = "threat_analysis" if analysis_failed else "remediation"
            logger.warning(
                "verification_failed",
                stage="verify_and_report",
                retry_target=retry_target,
                retries=retries,
                diff=diff.model_dump(mode="json"),
            )
            return {
                "verification_result": VerificationOutput(
                    passed=False,
                    status="retrying",
                    diff=diff,
                ),
                "verification_retries": retries + 1,
                # Explicit stale-state reset: never reuse prior remediation/report on retry
                "remediation_plan": None,
                "sigma_validation_errors": {} if analysis_failed else sigma_errors,
                "final_report": None,
                "warnings": [
                    f"Verification failed on pass {retries + 1}; triggering single bounded "
                    f"repair pass for '{retry_target}'."
                ],
            }

        # --- Final pass: strip unverified items & compile FinalInvestigationReport ---
        stripped_items: list[str] = []
        clean_analysis: ThreatAnalysisOutput = analysis
        clean_remediation: RemediationPlanOutput | None = remediation

        if not passed:
            for bad_ioc in diff.ungrounded_ioc_ids:
                stripped_items.append(f"ungrounded_ioc:{bad_ioc}")
            for bad_ref in diff.ungrounded_evidence_refs:
                stripped_items.append(f"ungrounded_evidence_ref:{bad_ref}")
            for bad_mitre in diff.ungrounded_mitre_ids:
                stripped_items.append(f"invalid_mitre:{bad_mitre}")
            for bad_cve in diff.ungrounded_cve_ids:
                stripped_items.append(f"ungrounded_cve:{bad_cve}")
            for bad_chunk in diff.ungrounded_chunk_ids:
                stripped_items.append(f"ungrounded_chunk:{bad_chunk}")
            for bad_sigma in diff.invalid_sigma_titles:
                stripped_items.append(f"invalid_sigma:{bad_sigma}")
            for secret_field in diff.leaked_secret_fields:
                stripped_items.append(f"scrubbed_secret_in:{secret_field}")

            clean_observed = [
                claim.model_copy(
                    update={
                        "evidence_refs": [
                            r for r in claim.evidence_refs if r in valid_evidence_ids
                        ]
                    }
                )
                for claim in analysis.observed_evidence
            ]
            clean_inferred = [
                conc.model_copy(
                    update={
                        "supporting_evidence_refs": [
                            r for r in conc.supporting_evidence_refs if r in valid_evidence_ids
                        ]
                    }
                )
                for conc in analysis.inferred_conclusions
            ]
            clean_timeline = [
                ev.model_copy(
                    update={
                        "evidence_refs": [r for r in ev.evidence_refs if r in valid_evidence_ids]
                    }
                )
                for ev in analysis.attack_timeline
            ]
            clean_analysis = analysis.model_copy(
                update={
                    "observed_evidence": clean_observed,
                    "inferred_conclusions": clean_inferred,
                    "attack_timeline": clean_timeline,
                    "mitre_mappings": valid_mitre_mappings,
                    "cve_correlations": valid_cve_correlations,
                    "cited_ioc_ids": [
                        i for i in analysis.cited_ioc_ids if i in valid_ioc_ids
                    ],
                }
            )
            if clean_remediation is not None:
                clean_containment = [
                    step.model_copy(update={"source_chunk_id": None})
                    if step.source_chunk_id in remediation_bad_chunks
                    else step
                    for step in clean_remediation.containment_steps
                ]
                clean_eradication = [
                    step.model_copy(update={"source_chunk_id": None})
                    if step.source_chunk_id in remediation_bad_chunks
                    else step
                    for step in clean_remediation.eradication_recovery_steps
                ]
                clean_remediation = clean_remediation.model_copy(
                    update={
                        "containment_steps": clean_containment,
                        "eradication_recovery_steps": clean_eradication,
                        "sigma_rules": valid_sigma_rules,
                    }
                )

            warnings.append(
                "degraded_verification: Verification failed after retry cap; stripped "
                f"{len(stripped_items)} unverified/invalid item(s): {', '.join(stripped_items[:8])}"
            )
            verification_status: str = "degraded"
        else:
            clean_analysis = analysis.model_copy(
                update={
                    "mitre_mappings": valid_mitre_mappings,
                    "cve_correlations": valid_cve_correlations,
                }
            )
            verification_status = "verified"

        # Guarantee observed evidence is never blank if evidence_items exist
        final_observed = list(clean_analysis.observed_evidence)
        if not final_observed and evidence_items:
            final_observed = [
                EvidenceClaim(statement=ev.summary[:600], evidence_refs=[ev.evidence_id])
                for ev in evidence_items[:6]
            ]

        limitations = _unique_preserve(
            [*clean_analysis.limitations, *_build_standard_limitations(state, runtime)]
        )
        unresolved_questions = _unique_preserve(list(clean_analysis.unresolved_questions))
        if state.get("ti_degraded", False) and not any(
            "threat intelligence" in q.lower() or "ioc" in q.lower()
            for q in unresolved_questions
        ):
            unresolved_questions.append(
                "Re-verify external IOC reputation once live threat-intelligence provider "
                "credentials or connectivity are available."
            )
        if alert.extracted_cves and not vuln_rag_by_cve and not any(
            "cve" in q.lower() for q in unresolved_questions
        ):
            unresolved_questions.append(
                "Assess exploitability and CISA KEV status for alert-referenced CVE(s) "
                "against NVD/KEV feeds (no matching `vulnerabilities` RAG chunks retrieved)."
            )

        verdict_decision = state.get("verdict_decision")
        effective_verdict = state.get("effective_verdict") or clean_analysis.verdict
        effective_severity = state.get("effective_severity") or clean_analysis.severity
        overridden_by_analyst = bool(
            verdict_decision is not None
            and (
                effective_verdict != clean_analysis.verdict
                or effective_severity != clean_analysis.severity
                or verdict_decision.decision in {"override_verdict", "reject_as_fp"}
            )
        )
        needs_remediation_gate = bool(
            runtime.hitl_enabled and remediation_has_drafts(clean_remediation)
        )
        rem_approval_status = (
            "pending"
            if needs_remediation_gate
            else state.get("remediation_approval_status", "not_required")
        )

        report = FinalInvestigationReport(
            investigation_id=inv_uuid,
            alert_id=alert_uuid,
            verdict=effective_verdict,
            severity=effective_severity,
            confidence=clean_analysis.confidence,
            original_model_verdict=clean_analysis.verdict,
            original_model_severity=clean_analysis.severity,
            original_model_confidence=clean_analysis.confidence,
            verdict_overridden_by_analyst=overridden_by_analyst,
            executive_summary=clean_analysis.executive_summary,
            observed_evidence=final_observed,
            inferred_conclusions=list(clean_analysis.inferred_conclusions),
            evidence_items=evidence_items,
            provenance=provenance_records,
            allowlist_match=allowlist_match,
            allowlist_conflicts=allowlist_conflicts,
            soc_context=state.get("soc_context"),
            mitre_mappings=list(clean_analysis.mitre_mappings),
            cve_correlations=list(clean_analysis.cve_correlations),
            retrieved_knowledge=list(rag_evidence),
            ioc_enrichments=ioc_enrichments,
            remediation_plan=clean_remediation,
            analyst_decision=verdict_decision,
            remediation_decision=state.get("remediation_decision"),
            remediation_approval_status=rem_approval_status,
            rejected_remediation_digest=state.get("rejected_remediation_digest"),
            verification_status="verified" if verification_status == "verified" else "degraded",
            limitations=limitations,
            unresolved_questions=unresolved_questions,
            warnings=_unique_preserve(warnings),
        )
        report = finalize_and_render_report(
            report,
            alert_title=alert.title,
            runtime=runtime,
        )

        verification = VerificationOutput(
            passed=passed,
            status="verified" if passed else "degraded",
            diff=diff,
            stripped_items=stripped_items,
        )
        logger.info(
            "stage_completed",
            stage="verify_and_report",
            verification_status=verification.status,
            stripped_count=len(stripped_items),
            verdict=report.verdict,
            severity=report.severity,
            needs_remediation_gate=needs_remediation_gate,
        )
        return {
            "threat_analysis": clean_analysis,
            "remediation_plan": report.remediation_plan,
            "remediation_approval_status": rem_approval_status,
            "ioc_enrichments": list(report.ioc_enrichments),
            "soc_context": report.soc_context,
            "sigma_validation_errors": {} if passed else sigma_errors,
            "verification_result": verification,
            "final_report": report,
            "warnings": _unique_preserve(warnings),
            "status": "running" if needs_remediation_gate else "completed",
        }

    return verify_and_report_node
