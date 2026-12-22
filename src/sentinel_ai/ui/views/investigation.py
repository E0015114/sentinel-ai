"""Core Investigation Workspace: live completion-based SSE progress, verdict summary, and HITL."""

from __future__ import annotations

from collections.abc import Sequence

import streamlit as st

from sentinel_ai.api.schemas import AuthMeResponse
from sentinel_ai.domain.schemas.audit import AuditEventRecord
from sentinel_ai.domain.schemas.investigation import (
    EvidenceItem,
    EvidenceProvenance,
    InvestigationRecord,
    RetrievedChunk,
)
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import (
    PIPELINE_STAGES,
    ProgressOrAuditEvent,
    derive_completed_stages,
    format_confidence,
    format_status,
    format_timestamp,
    format_verdict,
    short_id,
    summarize_event_for_feed,
)
from sentinel_ai.ui.views.common import get_api_client, navigate_to, render_api_error
from sentinel_ai.ui.views.hitl_panel import render_active_hitl_gate, render_approval_history


def _render_stage_progress(
    record: InvestigationRecord,
    events: Sequence[ProgressOrAuditEvent],
) -> None:
    """Render completed stages honestly alongside authoritative workflow status."""
    completed = derive_completed_stages(events)
    if record.status == "running":
        st.info(
            "Workflow status: **Running** — awaiting next stage completion update from LangGraph."
        )
    elif record.status == "awaiting_approval":
        gate = (
            record.interrupt_payload.gate_type.title()
            if record.interrupt_payload is not None
            else "HITL"
        )
        st.warning(f"Workflow status: **Awaiting Approval** ({gate} Gate)")
    elif record.status == "completed":
        st.success("Workflow status: **Completed**")
    elif record.status in {"failed_retryable", "failed"}:
        st.error(
            f"Workflow status: **{format_status(record.status)}** "
            f"({record.error_code or 'ERR_ORCHESTRATION_FAILED'})"
        )
    else:
        st.info(f"Workflow status: **{format_status(record.status)}**")

    cols = st.columns(5)
    for idx, stage in enumerate(PIPELINE_STAGES):
        col = cols[idx % 5]
        ev = completed.get(stage.key)
        if ev is not None:
            col.markdown(f"✅ **{stage.label}**", unsafe_allow_html=False)
            col.caption(format_timestamp(ev.created_at))
        else:
            col.markdown(f"⬜ {stage.label}", unsafe_allow_html=False)
            col.caption(stage.description)


def _render_event_feed(events: Sequence[ProgressOrAuditEvent]) -> None:
    if not events:
        st.caption("No events recorded yet.")
        return
    for ev in reversed(events[-20:]):
        st.markdown(
            f"`#{ev.seq_id}` · {format_timestamp(ev.created_at)} · "
            f"**{ev.stage_name}** — {summarize_event_for_feed(ev)}",
            unsafe_allow_html=False,
        )


@st.fragment
def _render_live_sse_monitor(
    investigation_id: str,
    record: InvestigationRecord,
    initial_events: Sequence[ProgressOrAuditEvent],
) -> None:
    """Isolated fragment consuming SSE events with Last-Event-ID reconnect and refresh recovery."""
    st.subheader("Live Investigation Progress")
    progress_box = st.empty()
    reconnect_box = st.empty()
    feed_box = st.empty()

    events: list[ProgressOrAuditEvent] = list(initial_events)
    with progress_box.container():
        _render_stage_progress(record, events)
    with feed_box.container():
        _render_event_feed(events)

    if record.status != "running":
        return

    follow_key = f"live_follow_{investigation_id}"
    auto_follow = st.checkbox(
        "Follow live SSE stream",
        value=True,
        key=follow_key,
    )
    if not auto_follow:
        return

    client = get_api_client()
    last_seq = events[-1].seq_id if events else 0

    def _on_reconnect(attempt: int, max_attempts: int, reason: str) -> None:
        reconnect_box.warning(
            f"SSE stream disconnected ({reason}) — reconnecting "
            f"(attempt {attempt}/{max_attempts}) with Last-Event-ID={last_seq}..."
        )

    saw_terminal_or_pause = False
    try:
        for ev in client.stream_investigation_events(
            investigation_id,
            last_event_id=last_seq,
            on_reconnect=_on_reconnect,
        ):
            reconnect_box.empty()
            events.append(ev)
            last_seq = ev.seq_id
            with progress_box.container():
                _render_stage_progress(record, events)
            with feed_box.container():
                _render_event_feed(events)
            if ev.event_type in {
                "approval_required",
                "investigation_completed",
                "investigation_failed",
                "investigation_cancelled",
            }:
                saw_terminal_or_pause = True
                break
    except (APIProblemError, APIConnectionError) as exc:
        render_api_error(exc)
        return

    if saw_terminal_or_pause:
        st.rerun(scope="app")


def _render_verdict_summary(record: InvestigationRecord) -> None:
    """Render primary AI verdict, analyst override comparison, executive summary, and report."""
    report = record.final_report
    analysis = record.threat_analysis

    st.subheader("Verdict & Executive Summary")

    verdict = report.verdict if report else record.verdict
    severity = report.severity if report else record.severity
    confidence = report.confidence if report else record.confidence
    overridden = bool(
        (report and report.verdict_overridden_by_analyst)
        or (analysis and analysis.verdict_overridden_by_analyst)
    )

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Final Verdict", format_verdict(verdict))
    m2.metric("Final Severity", (severity or "—").upper())
    m3.metric("Confidence", format_confidence(confidence))
    m4.metric(
        "Remediation Status",
        record.remediation_approval_status.replace("_", " ").title(),
    )

    if overridden:
        orig_v = (
            report.original_model_verdict
            if report and report.original_model_verdict
            else (analysis.verdict if analysis else None)
        )
        orig_s = (
            report.original_model_severity
            if report and report.original_model_severity
            else (analysis.severity if analysis else None)
        )
        st.info(
            f"**Analyst Override Applied:** Original AI assessment was "
            f"`{format_verdict(orig_v)}` (`{(orig_s or '—').upper()}`); "
            f"authoritative outcome is `{format_verdict(verdict)}` "
            f"(`{(severity or '—').upper()}`)."
        )

    summary_text = (
        report.executive_summary
        if report is not None
        else (analysis.executive_summary if analysis is not None else None)
    )
    if summary_text:
        st.markdown(summary_text, unsafe_allow_html=False)
    else:
        st.caption("Threat analysis summary is not available yet.")

    observed = (
        report.observed_evidence
        if report is not None
        else (analysis.observed_evidence if analysis is not None else [])
    )
    inferred = (
        report.inferred_conclusions
        if report is not None
        else (analysis.inferred_conclusions if analysis is not None else [])
    )

    if observed or inferred:
        c_obs, c_inf = st.columns(2)
        with c_obs:
            st.markdown("##### Observed Evidence", unsafe_allow_html=False)
            for claim in observed:
                refs = ", ".join(f"`{r}`" for r in claim.evidence_refs)
                st.markdown(
                    f"- {claim.statement}" + (f" ({refs})" if refs else ""),
                    unsafe_allow_html=False,
                )
        with c_inf:
            st.markdown("##### Inferred Conclusions", unsafe_allow_html=False)
            for conc in inferred:
                st.markdown(
                    f"- {conc.conclusion} *(conf: {format_confidence(conc.confidence)})*",
                    unsafe_allow_html=False,
                )

    warnings = list(report.warnings if report is not None else record.warnings)
    if warnings:
        with st.expander(f"Warnings & Degradation Notes ({len(warnings)})", expanded=False):
            for warn in warnings:
                st.warning(warn)

    if report is not None and report.markdown_report:
        with st.expander("Rendered Investigation Report (Markdown)", expanded=False):
            st.download_button(
                "Download Markdown Report",
                data=report.markdown_report,
                file_name=f"sentinel_report_{short_id(record.investigation_id)}.md",
                mime="text/markdown",
                key=f"dl_md_{record.investigation_id}",
            )
            st.markdown(report.markdown_report, unsafe_allow_html=False)

    if analysis is not None and analysis.attack_timeline:
        st.markdown("##### Reconstructed Attack Timeline", unsafe_allow_html=False)
        for ev in analysis.attack_timeline:
            refs = ", ".join(f"`{r}`" for r in ev.evidence_refs)
            st.markdown(
                f"- `{ev.timestamp}` — {ev.description}" + (f" ({refs})" if refs else ""),
                unsafe_allow_html=False,
            )

    limitations = list(
        report.limitations
        if report is not None
        else (analysis.limitations if analysis is not None else [])
    )
    unresolved = list(
        report.unresolved_questions
        if report is not None
        else (analysis.unresolved_questions if analysis is not None else [])
    )
    if limitations or unresolved:
        c_lim, c_unres = st.columns(2)
        with c_lim:
            if limitations:
                st.markdown("##### Limitations", unsafe_allow_html=False)
                for item in limitations:
                    st.markdown(f"- {item}", unsafe_allow_html=False)
        with c_unres:
            if unresolved:
                st.markdown("##### Unresolved Questions", unsafe_allow_html=False)
                for q in unresolved:
                    st.markdown(f"- {q}", unsafe_allow_html=False)


def _render_mitre_and_cves_tab(record: InvestigationRecord) -> None:
    report = record.final_report
    analysis = record.threat_analysis
    mitre_items = (
        report.mitre_mappings
        if report is not None
        else (analysis.mitre_mappings if analysis is not None else [])
    )
    cve_items = (
        report.cve_correlations
        if report is not None
        else (analysis.cve_correlations if analysis is not None else [])
    )

    st.subheader("MITRE ATT&CK Mappings")
    if not mitre_items:
        st.caption("No validated MITRE ATT&CK mappings recorded.")
    else:
        st.dataframe(
            [
                {
                    "Technique ID": m.technique_id,
                    "Technique": m.technique_name,
                    "Tactic": m.tactic,
                    "Confidence": format_confidence(m.confidence),
                    "Evidence Refs": ", ".join(m.evidence_refs),
                    "RAG Chunk": m.rag_chunk_id or "—",
                }
                for m in mitre_items
            ],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("CVE / KEV Correlations")
    if not cve_items:
        st.caption("No CVE correlations recorded.")
    else:
        st.dataframe(
            [
                {
                    "CVE ID": c.cve_id,
                    "CISA KEV": "Yes" if c.is_kev else "No",
                    "CVSS": c.cvss_score if c.cvss_score is not None else "—",
                    "Relevance": c.relevance,
                    "RAG Chunk": c.rag_chunk_id or "—",
                }
                for c in cve_items
            ],
            use_container_width=True,
            hide_index=True,
        )


def _render_ioc_and_soc_tab(record: InvestigationRecord) -> None:
    report = record.final_report
    iocs = report.ioc_enrichments if report is not None else record.ioc_enrichments
    soc = report.soc_context if report is not None else record.soc_context

    st.subheader("IOC Enrichment Results (Defanged)")
    if not iocs:
        st.caption("No external public IOC enrichments recorded.")
    else:
        st.dataframe(
            [
                {
                    "IOC ID": i.ioc_id,
                    "Type": i.ioc_type,
                    "Defanged Indicator": i.defanged_value,
                    "Verdict": i.verdict,
                    "Risk Score": i.risk_score,
                    "Mock": "Yes" if i.is_mock else "No",
                    "Cached": "Yes" if i.cached else "No",
                }
                for i in iocs
            ],
            use_container_width=True,
            hide_index=True,
        )
        for ioc in iocs:
            if ioc.provider_hits:
                with st.expander(
                    f"Provider Hits — {ioc.ioc_id} ({ioc.defanged_value})",
                    expanded=False,
                ):
                    for hit in ioc.provider_hits:
                        mock_tag = " [mock]" if hit.is_mock else ""
                        st.markdown(
                            f"- **{hit.provider}**{mock_tag}: `{hit.verdict}` "
                            f"(conf={format_confidence(hit.confidence)}) — {hit.summary}",
                            unsafe_allow_html=False,
                        )

    st.subheader("Internal SOC Context")
    if soc is None:
        st.caption("No internal SOC asset context recorded.")
    else:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Asset ID", soc.asset_id or "—")
        c2.metric("Criticality", soc.asset_criticality.upper())
        c3.metric("Owner Team", soc.owner_team or "—")
        c4.metric("Recent Alerts (24h)", soc.recent_alert_count_24h)
        if soc.allowlist_hits:
            st.markdown(
                "**Allowlist Hits:** " + ", ".join(f"`{h}`" for h in soc.allowlist_hits),
                unsafe_allow_html=False,
            )


def _render_evidence_and_provenance_tab(record: InvestigationRecord) -> None:
    report = record.final_report
    evidence_items: list[EvidenceItem] = (
        list(report.evidence_items) if report is not None else list(record.evidence_items)
    )
    provenance: list[EvidenceProvenance] = (
        list(report.provenance) if report is not None else list(record.provenance)
    )

    st.subheader("Collected Evidence")
    if not evidence_items:
        st.caption("No normalized evidence records persisted yet.")
    else:
        st.dataframe(
            [
                {
                    "Evidence ID": ev.evidence_id,
                    "Category": ev.category,
                    "Source": ev.source,
                    "Summary": ev.summary,
                    "Mock": "Yes" if ev.is_mock else "No",
                    "Observed": format_timestamp(ev.observed_at),
                }
                for ev in evidence_items
            ],
            use_container_width=True,
            hide_index=True,
        )

    st.subheader("Source & Tool Provenance")
    if not provenance:
        st.caption("No tool or RAG provenance records persisted yet.")
    else:
        st.dataframe(
            [
                {
                    "Server": p.server,
                    "Tool": p.tool,
                    "Source": p.source,
                    "Mode": p.mode,
                    "OK": "Yes" if p.ok else "No",
                    "Mock": "Yes" if p.is_mock else "No",
                    "Cached": "Yes" if p.cached else "No",
                    "Latency (ms)": p.latency_ms,
                    "Note / Error": p.error_message or p.note or "—",
                }
                for p in provenance
            ],
            use_container_width=True,
            hide_index=True,
        )


def _render_rag_and_remediation_tab(record: InvestigationRecord) -> None:
    report = record.final_report
    chunks: list[RetrievedChunk] = (
        list(report.retrieved_knowledge)
        if report is not None
        else list(record.retrieved_knowledge)
    )
    plan = report.remediation_plan if report is not None else record.remediation_plan

    st.subheader("RAG-Retrieved Knowledge")
    if not chunks:
        st.caption("No RAG knowledge chunks recorded (RAG disabled, degraded, or not yet run).")
    else:
        collections = sorted({c.collection for c in chunks})
        selected_col = st.selectbox(
            "Filter Knowledge Collection",
            options=["all", *collections],
            key=f"rag_col_filter_{record.investigation_id}",
        )
        filtered = (
            chunks if selected_col == "all" else [c for c in chunks if c.collection == selected_col]
        )
        for chunk in filtered:
            syn_badge = " · [synthetic]" if chunk.is_synthetic else ""
            with st.expander(
                f"[{chunk.collection}] {chunk.external_id} — {chunk.title} "
                f"(score={chunk.score:.3f}{syn_badge})",
                expanded=False,
            ):
                st.caption(
                    f"Chunk `{chunk.chunk_id}` · Source: `{chunk.source}` · "
                    f"Version: `{chunk.document_version}`"
                )
                st.markdown(chunk.content, unsafe_allow_html=False)

    st.subheader("Draft Remediation & Detection Recommendations")
    st.caption(
        f"Approval Status: `{record.remediation_approval_status}` "
        "(Draft only — SentinelAI never auto-executes remediation actions)."
    )
    if report is not None and report.rejected_remediation_digest:
        st.warning(
            f"Draft remediation was rejected by analyst "
            f"(preserved digest: `{report.rejected_remediation_digest[:16]}...`)."
        )
    if plan is None:
        st.caption("No active draft remediation plan.")
        return

    if plan.containment_steps:
        st.markdown("##### Containment Steps", unsafe_allow_html=False)
        for step in plan.containment_steps:
            st.markdown(
                f"- **P{step.priority}** (`{step.target}`): {step.action}  \n"
                f"  *Requires human approval: `{step.requires_human_approval}`*",
                unsafe_allow_html=False,
            )
    if plan.eradication_recovery_steps:
        st.markdown("##### Eradication & Recovery Steps", unsafe_allow_html=False)
        for step in plan.eradication_recovery_steps:
            st.markdown(
                f"- **P{step.priority}** (`{step.target}`): {step.action}",
                unsafe_allow_html=False,
            )
    if plan.sigma_rules:
        st.markdown("##### Detection Rule Drafts", unsafe_allow_html=False)
        for rule in plan.sigma_rules:
            st.markdown(f"**{rule.title}** (`{rule.format}`)", unsafe_allow_html=False)
            st.code(rule.rule_body, language="yaml" if rule.format == "sigma" else "text")
            if rule.tuning_notes:
                st.caption(f"Tuning notes: {rule.tuning_notes}")
    if plan.escalation_notes:
        st.markdown(f"**Escalation Notes:** {plan.escalation_notes}", unsafe_allow_html=False)


def _render_audit_history_tab(
    investigation_id: str,
    events: list[AuditEventRecord],
    auth: AuthMeResponse,
) -> None:
    st.subheader("Tamper-Evident Audit History")

    if auth.capabilities.can_verify_audit:
        if st.button(
            "Verify SHA-256 Audit Chain Integrity",
            key=f"verify_audit_{investigation_id}",
            type="primary",
        ):
            client = get_api_client()
            try:
                res = client.verify_audit_chain(investigation_id)
            except (APIProblemError, APIConnectionError) as exc:
                render_api_error(exc)
            else:
                if res.valid:
                    st.success(
                        f"Audit chain VALID ({res.event_count} hash-chained event(s) verified)."
                    )
                else:
                    st.error(
                        f"Audit chain INTEGRITY FAILURE at seq={res.broken_at_seq}: "
                        f"{res.reason or 'hash mismatch'}"
                    )
    else:
        st.caption(
            "Audit hash-chain cryptographic verification (`GET /api/v1/admin/audit/verify/{id}`) "
            "requires `soc_lead` or `admin`."
        )

    if not events:
        st.caption("No audit events recorded yet.")
        return

    st.dataframe(
        [
            {
                "Seq": ev.seq_id,
                "Timestamp": format_timestamp(ev.created_at),
                "Actor": ev.actor_id,
                "Stage": ev.stage_name,
                "Event Type": ev.event_type,
                "Summary": summarize_event_for_feed(ev),
                "Event Hash": f"{ev.event_hash[:12]}...",
            }
            for ev in events
        ],
        use_container_width=True,
        hide_index=True,
    )

    with st.expander("Inspect Raw Hash-Chained Audit Payloads", expanded=False):
        for ev in events:
            st.markdown(
                f"**#{ev.seq_id} · `{ev.event_type}` ({ev.stage_name})** · "
                f"actor=`{ev.actor_id}` · prev=`{ev.prev_hash[:12]}` · hash=`{ev.event_hash[:12]}`",
                unsafe_allow_html=False,
            )
            if ev.payload:
                st.json(ev.payload)


def render_investigation_workspace(auth: AuthMeResponse, investigation_id: str) -> None:
    """Render the Investigation Workspace with live SSE monitor, HITL gate, and summary."""
    if not auth.capabilities.can_view_investigations:
        st.info("Switch to `soc_analyst`, `soc_lead`, or `admin` to view investigations.")
        return

    client = get_api_client()
    try:
        record = client.get_investigation(investigation_id)
        audit_resp = client.list_audit_events(investigation_id)
        approvals_resp = client.list_investigation_approvals(investigation_id)
    except (APIProblemError, APIConnectionError) as exc:
        render_api_error(exc)
        if st.button("Back to SOC Dashboard", key="inv_err_back"):
            navigate_to("dashboard")
        return

    alert = record.canonical_alert
    title = (
        alert.title
        if alert is not None
        else f"Investigation {short_id(record.investigation_id)}"
    )

    c_back, c_title, c_actions = st.columns([1, 5, 2])
    with c_back:
        if st.button("← Dashboard", key="inv_back_btn", use_container_width=True):
            navigate_to("dashboard")
    with c_title:
        st.header(title)
        source = alert.source_system if alert else "—"
        ext_id = alert.external_alert_id if alert else "—"
        st.caption(
            f"Investigation `{record.investigation_id}` · Source `{source}` · "
            f"External ID `{ext_id}` · Tokens: `{record.budget_usage.total_tokens}` · "
            f"LLM Calls: `{record.budget_usage.llm_calls}`"
        )
    with c_actions:
        if record.status in {"queued", "failed_retryable"}:
            lbl = "Retry Investigation" if record.status == "failed_retryable" else "Start"
            if st.button(lbl, key="inv_start_btn", type="primary", use_container_width=True):
                try:
                    client.start_investigation(investigation_id)
                except (APIProblemError, APIConnectionError) as exc:
                    render_api_error(exc)
                else:
                    st.rerun()
        if st.button("Refresh Snapshot", key="inv_refresh_btn", use_container_width=True):
            st.rerun()

    _render_live_sse_monitor(investigation_id, record, audit_resp.items)

    if record.status == "awaiting_approval":
        st.divider()
        render_active_hitl_gate(approvals_resp.items, auth)

    st.divider()
    tab_sum, tab_mitre, tab_ioc, tab_ev, tab_rag, tab_ap, tab_audit = st.tabs(
        [
            "Summary & Verdict",
            "MITRE & CVEs",
            "IOC & SOC Context",
            "Evidence & Provenance",
            "RAG & Remediation",
            f"Approvals ({len(approvals_resp.items)})",
            f"Audit History ({len(audit_resp.items)})",
        ]
    )
    with tab_sum:
        _render_verdict_summary(record)
    with tab_mitre:
        _render_mitre_and_cves_tab(record)
    with tab_ioc:
        _render_ioc_and_soc_tab(record)
    with tab_ev:
        _render_evidence_and_provenance_tab(record)
    with tab_rag:
        _render_rag_and_remediation_tab(record)
    with tab_ap:
        st.subheader("Approval History")
        render_approval_history(approvals_resp.items)
    with tab_audit:
        _render_audit_history_tab(investigation_id, audit_resp.items, auth)
