"""Global FIFO Pending Approvals Queue view (Gate 1 Verdict & Gate 2 Remediation)."""

from __future__ import annotations

import streamlit as st

from sentinel_ai.api.schemas import AuthMeResponse
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import (
    format_confidence,
    format_timestamp,
    format_verdict,
    short_id,
)
from sentinel_ai.ui.views.common import get_api_client, navigate_to, render_api_error


def render_approvals_queue_view(auth: AuthMeResponse) -> None:
    """Render FIFO queue of all pending HITL approvals across investigations."""
    st.header("Pending HITL Approvals")
    if not auth.capabilities.can_view_investigations:
        st.info(
            f"Signed in as `{auth.principal_id}` (`{auth.role}`). "
            "Approval workflows require `soc_analyst`, `soc_lead`, or `admin`."
        )
        return

    client = get_api_client()
    c_gate, c_refresh = st.columns([3, 1])
    with c_gate:
        gate_filter = st.selectbox(
            "Approval Gate",
            options=["all", "verdict", "remediation"],
            format_func=lambda v: {
                "all": "All Pending Gates",
                "verdict": "Gate 1: Verdict Approval",
                "remediation": "Gate 2: Remediation Draft Approval",
            }[v],
            key="approvals_gate_filter",
        )
    with c_refresh:
        st.write("")
        st.write("")
        if st.button("Refresh", key="approvals_refresh_btn", use_container_width=True):
            st.rerun()

    try:
        resp = client.list_pending_approvals(
            gate_type=None if gate_filter == "all" else gate_filter,
            limit=50,
        )
    except (APIProblemError, APIConnectionError) as exc:
        render_api_error(exc)
        return

    if not resp.items:
        st.success("No pending approvals in the queue.")
        return

    st.caption(f"{resp.count} pending approval(s) ordered oldest-first (FIFO)")

    for ap in resp.items:
        payload = ap.proposed_payload
        gate_title = (
            "Gate 1 — Verdict Approval"
            if ap.gate_type == "verdict"
            else "Gate 2 — Draft Remediation Approval (Never Auto-Executed)"
        )
        is_critical = payload.proposed_severity == "critical"

        with st.container(border=True):
            c_left, c_right = st.columns([4, 1])
            with c_left:
                st.markdown(f"**{gate_title}**", unsafe_allow_html=False)
                st.markdown(
                    f"Investigation `{short_id(ap.investigation_id)}` · "
                    f"Proposed: **{format_verdict(payload.proposed_verdict)}** · "
                    f"Severity: **{payload.proposed_severity.upper()}** · "
                    f"Confidence: **{format_confidence(payload.confidence)}**",
                    unsafe_allow_html=False,
                )
                st.caption(f"Reason: {payload.reason_for_pause}")
                st.caption(f"Queued at: {format_timestamp(ap.created_at)}")
                if is_critical and not auth.capabilities.can_approve_critical:
                    st.warning(
                        "Critical severity: `soc_lead` or `admin` is required for verdict "
                        "overrides/rejections and remediation approvals/edits."
                    )
            with c_right:
                st.write("")
                if st.button(
                    "Review & Decide",
                    key=f"queue_review_{ap.approval_id}",
                    type="primary",
                    use_container_width=True,
                ):
                    navigate_to("investigation", investigation_id=str(ap.investigation_id))
