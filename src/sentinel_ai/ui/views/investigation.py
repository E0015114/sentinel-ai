"""Core Investigation Workspace: live completion-based SSE progress, verdict summary, and HITL."""

from __future__ import annotations

import streamlit as st

from sentinel_ai.api.schemas import AuthMeResponse
from sentinel_ai.domain.schemas.audit import AuditEventRecord
from sentinel_ai.domain.schemas.investigation import InvestigationRecord
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import (
    PIPELINE_STAGES,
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
    events: list[AuditEventRecord],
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


def _render_event_feed(events: list[AuditEventRecord]) -> None:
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
    initial_events: list[AuditEventRecord],
) -> None:
    """Isolated fragment consuming SSE events with Last-Event-ID reconnect and refresh recovery."""
    st.subheader("Live Investigation Progress")
    progress_box = st.empty()
    reconnect_box = st.empty()
    feed_box = st.empty()

    events = list(initial_events)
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
    _render_verdict_summary(record)

    st.divider()
    st.subheader("Approval History")
    render_approval_history(approvals_resp.items)
