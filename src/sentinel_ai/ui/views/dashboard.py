"""Core SOC Dashboard view: filtered alert & investigation queue."""

from __future__ import annotations

import streamlit as st

from sentinel_ai.api.schemas import AuthMeResponse
from sentinel_ai.domain.schemas.investigation import InvestigationRecord
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import (
    INVESTIGATION_STATUS_CHOICES,
    SEVERITY_CHOICES,
    SOURCE_SYSTEM_CHOICES,
    format_confidence,
    format_status,
    format_timestamp,
    format_verdict,
    short_id,
)
from sentinel_ai.ui.views.common import get_api_client, navigate_to, render_api_error


def _effective_severity(record: InvestigationRecord) -> str:
    if record.severity:
        return record.severity
    if record.canonical_alert is not None:
        return record.canonical_alert.source_severity
    return "unknown"


def render_dashboard_view(auth: AuthMeResponse) -> None:
    """Render the SOC alert & investigation queue with status, severity, and source filters."""
    st.header("SOC Dashboard")
    if not auth.capabilities.can_view_investigations:
        st.info(
            f"Signed in as `{auth.principal_id}` (`{auth.role}`). "
            "This role has alert-ingestion access only; switch to `soc_analyst`, `soc_lead`, "
            "or `admin` to view the SOC Dashboard."
        )
        return

    client = get_api_client()

    col_status, col_sev, col_src, col_refresh = st.columns([2, 2, 2, 1])
    with col_status:
        selected_status = st.selectbox(
            "Investigation Status",
            options=["all", *INVESTIGATION_STATUS_CHOICES],
            format_func=lambda v: "All Statuses" if v == "all" else format_status(v),
            key="dash_filter_status",
        )
    with col_sev:
        selected_severity = st.selectbox(
            "Severity",
            options=["all", *SEVERITY_CHOICES],
            format_func=lambda v: "All Severities" if v == "all" else v.title(),
            key="dash_filter_severity",
        )
    with col_src:
        selected_source = st.selectbox(
            "Source System",
            options=["all", *SOURCE_SYSTEM_CHOICES],
            format_func=lambda v: "All Sources" if v == "all" else v,
            key="dash_filter_source",
        )
    with col_refresh:
        st.write("")
        st.write("")
        if st.button("Refresh", key="dash_refresh_btn", use_container_width=True):
            st.rerun()

    try:
        inv_response = client.list_investigations(
            status=None if selected_status == "all" else selected_status,
            severity=None if selected_severity == "all" else selected_severity,
            limit=50,
        )
    except (APIProblemError, APIConnectionError) as exc:
        render_api_error(exc)
        return

    items = inv_response.items
    if selected_source != "all":
        items = [
            rec
            for rec in items
            if rec.canonical_alert is not None
            and rec.canonical_alert.source_system == selected_source
        ]

    if not items:
        st.info("No investigations match the current filters. Submit an alert to begin.")
        return

    k1, k2, k3, k4, k5 = st.columns(5)
    k1.metric("Total Shown", len(items))
    k2.metric("Queued / Running", sum(1 for r in items if r.status in {"queued", "running"}))
    k3.metric("Awaiting Approval", sum(1 for r in items if r.status == "awaiting_approval"))
    k4.metric("Completed", sum(1 for r in items if r.status == "completed"))
    k5.metric(
        "Failed / Retryable",
        sum(1 for r in items if r.status in {"failed", "failed_retryable"}),
    )

    st.caption(f"Showing {len(items)} investigation(s) (newest updated first)")

    for rec in items:
        alert = rec.canonical_alert
        title = alert.title if alert is not None else f"Alert {short_id(rec.alert_id)}"
        source = alert.source_system if alert is not None else "—"
        ext_id = alert.external_alert_id if alert is not None else "—"
        sev = _effective_severity(rec)
        gate_label = (
            f" · Pending {rec.interrupt_payload.gate_type.title()} Gate"
            if rec.status == "awaiting_approval" and rec.interrupt_payload is not None
            else ""
        )

        with st.container(border=True):
            c_info, c_meta, c_actions = st.columns([4, 3, 2])
            with c_info:
                st.markdown(f"**{title}**", unsafe_allow_html=False)
                st.caption(
                    f"Inv `{short_id(rec.investigation_id)}` · Source `{source}` · "
                    f"Ext ID `{ext_id}`"
                )
            with c_meta:
                st.markdown(
                    f"**Status:** {format_status(rec.status)}{gate_label}  \n"
                    f"**Severity:** {sev.upper()} · **Verdict:** {format_verdict(rec.verdict)} "
                    f"({format_confidence(rec.confidence)})",
                    unsafe_allow_html=False,
                )
                st.caption(f"Updated: {format_timestamp(rec.updated_at)}")
            with c_actions:
                inv_id_str = str(rec.investigation_id)
                if st.button(
                    "Open",
                    key=f"dash_open_{inv_id_str}",
                    use_container_width=True,
                ):
                    navigate_to("investigation", investigation_id=inv_id_str)
                if rec.status in {"queued", "failed_retryable"}:
                    action_label = "Retry" if rec.status == "failed_retryable" else "Start"
                    if st.button(
                        action_label,
                        key=f"dash_start_{inv_id_str}",
                        type="primary",
                        use_container_width=True,
                    ):
                        try:
                            client.start_investigation(inv_id_str)
                        except (APIProblemError, APIConnectionError) as exc:
                            render_api_error(exc)
                        else:
                            navigate_to("investigation", investigation_id=inv_id_str)
