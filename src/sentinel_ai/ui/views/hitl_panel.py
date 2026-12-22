"""Two-gate Human-in-the-Loop (HITL) approval review, edit, and history UI."""

from __future__ import annotations

import hashlib
import json
from typing import Any, Literal, cast

import streamlit as st
from pydantic import ValidationError

from sentinel_ai.api.schemas import (
    AuthMeResponse,
    RemediationApprovalRequest,
    VerdictApprovalRequest,
)
from sentinel_ai.domain.schemas.approval import (
    ApprovalDecisionType,
    ApprovalRecord,
    OverrideSeverityType,
    OverrideVerdictType,
    RemediationDecisionType,
)
from sentinel_ai.domain.schemas.remediation import (
    ActionStep,
    DetectionRuleDraft,
    RemediationPlanOutput,
)
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import (
    format_confidence,
    format_timestamp,
    format_verdict,
    short_id,
)
from sentinel_ai.ui.views.common import get_api_client, render_api_error

_VERDICT_OPTIONS: tuple[OverrideVerdictType, ...] = (
    "true_positive",
    "benign_positive",
    "false_positive",
    "suspicious_needs_escalation",
)
_SEVERITY_OPTIONS: tuple[OverrideSeverityType, ...] = (
    "low",
    "medium",
    "high",
    "critical",
)


def _stable_idempotency_key(approval_id: str, body: dict[str, Any]) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(f"{approval_id}:{canonical}".encode()).hexdigest()[:24]
    return f"ui-{approval_id[:8]}-{digest}"


def _render_verdict_gate(approval: ApprovalRecord, auth: AuthMeResponse) -> None:
    payload = approval.proposed_payload
    ap_id_str = str(approval.approval_id)
    is_critical = payload.proposed_severity == "critical"
    can_critical = auth.capabilities.can_approve_critical

    st.subheader("Gate 1 — Verdict Approval Required")
    st.info(f"**Reason for pause:** {payload.reason_for_pause}")

    c1, c2, c3 = st.columns(3)
    c1.metric("Proposed Verdict", format_verdict(payload.proposed_verdict))
    c2.metric("Proposed Severity", payload.proposed_severity.upper())
    c3.metric("Model Confidence", format_confidence(payload.confidence))

    st.markdown(
        f"**Key Evidence Summary:** {payload.key_evidence_summary}",
        unsafe_allow_html=False,
    )
    if payload.mitre_ids:
        st.markdown(
            "**MITRE ATT&CK IDs:** " + ", ".join(f"`{mid}`" for mid in payload.mitre_ids),
            unsafe_allow_html=False,
        )
    if payload.warnings:
        for warn in payload.warnings:
            st.warning(warn)

    if is_critical and not can_critical:
        st.warning(
            "Critical severity policy: your role (`soc_analyst`) may **approve** this verdict, "
            "but **override_verdict** and **reject_as_fp** require `soc_lead` or `admin`."
        )

    decision_options: list[ApprovalDecisionType] = ["approve", "override_verdict", "reject_as_fp"]
    decision: ApprovalDecisionType = st.radio(
        "Verdict Decision",
        options=decision_options,
        format_func=lambda v: {
            "approve": "Approve AI Verdict",
            "override_verdict": "Override Verdict / Severity",
            "reject_as_fp": "Reject as False Positive",
        }[v],
        horizontal=True,
        key=f"g1_decision_{ap_id_str}",
    )

    override_verdict: OverrideVerdictType | None = None
    override_severity: OverrideSeverityType | None = None
    if decision == "override_verdict":
        co1, co2 = st.columns(2)
        with co1:
            v_choice = st.selectbox(
                "Override Verdict",
                options=["(keep proposed)", *_VERDICT_OPTIONS],
                format_func=lambda v: v if v == "(keep proposed)" else format_verdict(v),
                key=f"g1_over_v_{ap_id_str}",
            )
            if v_choice != "(keep proposed)":
                override_verdict = cast(OverrideVerdictType, v_choice)
        with co2:
            s_choice = st.selectbox(
                "Override Severity",
                options=["(keep proposed)", *_SEVERITY_OPTIONS],
                format_func=lambda v: v if v == "(keep proposed)" else v.upper(),
                key=f"g1_over_s_{ap_id_str}",
            )
            if s_choice != "(keep proposed)":
                override_severity = cast(OverrideSeverityType, s_choice)

    comments_required = decision in {"override_verdict", "reject_as_fp"}
    comments = st.text_area(
        "Analyst Comments" + (" (required)" if comments_required else " (optional)"),
        key=f"g1_comments_{ap_id_str}",
        max_chars=2000,
        placeholder="Document rationale for audit trail...",
    )

    blocked_by_rbac = is_critical and not can_critical and decision != "approve"
    if blocked_by_rbac:
        st.error(
            f"Decision `{decision}` on a CRITICAL verdict requires `soc_lead` or `admin`."
        )

    if st.button(
        "Submit Verdict Decision",
        key=f"g1_submit_{ap_id_str}",
        type="primary",
        disabled=blocked_by_rbac,
    ):
        try:
            req = VerdictApprovalRequest(
                approval_id=approval.approval_id,
                decision=decision,
                override_verdict=override_verdict,
                override_severity=override_severity,
                comments=comments.strip() or None,
            )
        except ValidationError as exc:
            for err in exc.errors():
                st.error(str(err.get("msg", "Invalid verdict decision")))
            return

        idem_key = _stable_idempotency_key(ap_id_str, req.model_dump(mode="json"))
        client = get_api_client()
        with st.spinner("Submitting verdict decision and resuming investigation..."):
            try:
                client.submit_verdict_approval(
                    approval.investigation_id,
                    req,
                    idempotency_key=idem_key,
                )
            except (APIProblemError, APIConnectionError) as exc:
                render_api_error(exc)
                return
        st.success("Verdict decision recorded.")
        st.rerun()


def _render_remediation_editor(
    plan: RemediationPlanOutput,
    ap_id_str: str,
) -> RemediationPlanOutput:
    st.markdown(
        "**Edit Draft Remediation Plan** "
        "*(All steps keep `requires_human_approval=True` and remain inert drafts.)*",
        unsafe_allow_html=False,
    )

    edited_containment: list[ActionStep] = []
    st.markdown("##### Containment Steps", unsafe_allow_html=False)
    for idx, step in enumerate(plan.containment_steps):
        with st.container(border=True):
            c_p, c_t = st.columns([1, 3])
            prio = c_p.number_input(
                "Priority",
                min_value=1,
                max_value=5,
                value=step.priority,
                key=f"g2_c_prio_{ap_id_str}_{idx}",
            )
            target = c_t.text_input(
                "Target",
                value=step.target,
                key=f"g2_c_target_{ap_id_str}_{idx}",
            )
            action = st.text_area(
                "Action",
                value=step.action,
                height=70,
                key=f"g2_c_action_{ap_id_str}_{idx}",
            )
            rollback = st.text_input(
                "Rollback Notes",
                value=step.rollback_notes,
                key=f"g2_c_rb_{ap_id_str}_{idx}",
            )
            keep = st.checkbox(
                "Include this containment step",
                value=True,
                key=f"g2_c_keep_{ap_id_str}_{idx}",
            )
            if keep and action.strip() and target.strip():
                edited_containment.append(
                    ActionStep(
                        priority=int(prio),
                        action=action.strip(),
                        target=target.strip(),
                        requires_human_approval=True,
                        rollback_notes=rollback.strip(),
                        source_chunk_id=step.source_chunk_id,
                    )
                )

    edited_eradication: list[ActionStep] = []
    if plan.eradication_recovery_steps:
        st.markdown("##### Eradication & Recovery Steps", unsafe_allow_html=False)
        for idx, step in enumerate(plan.eradication_recovery_steps):
            with st.container(border=True):
                c_p, c_t = st.columns([1, 3])
                prio = c_p.number_input(
                    "Priority",
                    min_value=1,
                    max_value=5,
                    value=step.priority,
                    key=f"g2_e_prio_{ap_id_str}_{idx}",
                )
                target = c_t.text_input(
                    "Target",
                    value=step.target,
                    key=f"g2_e_target_{ap_id_str}_{idx}",
                )
                action = st.text_area(
                    "Action",
                    value=step.action,
                    height=70,
                    key=f"g2_e_action_{ap_id_str}_{idx}",
                )
                rollback = st.text_input(
                    "Rollback Notes",
                    value=step.rollback_notes,
                    key=f"g2_e_rb_{ap_id_str}_{idx}",
                )
                keep = st.checkbox(
                    "Include this eradication step",
                    value=True,
                    key=f"g2_e_keep_{ap_id_str}_{idx}",
                )
                if keep and action.strip() and target.strip():
                    edited_eradication.append(
                        ActionStep(
                            priority=int(prio),
                            action=action.strip(),
                            target=target.strip(),
                            requires_human_approval=True,
                            rollback_notes=rollback.strip(),
                            source_chunk_id=step.source_chunk_id,
                        )
                    )

    edited_rules: list[DetectionRuleDraft] = []
    if plan.sigma_rules:
        st.markdown("##### Detection Rule Drafts (Sigma / KQL)", unsafe_allow_html=False)
        for idx, rule in enumerate(plan.sigma_rules):
            with st.container(border=True):
                c_rt, c_rf = st.columns([3, 1])
                r_title = c_rt.text_input(
                    "Rule Title",
                    value=rule.title,
                    key=f"g2_r_title_{ap_id_str}_{idx}",
                )
                r_fmt = cast(
                    Literal["sigma", "kql"],
                    c_rf.selectbox(
                        "Format",
                        options=["sigma", "kql"],
                        index=0 if rule.format == "sigma" else 1,
                        key=f"g2_r_fmt_{ap_id_str}_{idx}",
                    ),
                )
                r_body = st.text_area(
                    "Rule Body (validated server-side for Sigma YAML safety)",
                    value=rule.rule_body,
                    height=180,
                    key=f"g2_r_body_{ap_id_str}_{idx}",
                )
                r_notes = st.text_input(
                    "Tuning Notes",
                    value=rule.tuning_notes,
                    key=f"g2_r_notes_{ap_id_str}_{idx}",
                )
                keep_rule = st.checkbox(
                    "Include this detection rule draft",
                    value=True,
                    key=f"g2_r_keep_{ap_id_str}_{idx}",
                )
                if keep_rule and r_title.strip() and r_body.strip():
                    edited_rules.append(
                        DetectionRuleDraft(
                            title=r_title.strip(),
                            format=r_fmt,
                            rule_body=r_body,
                            mitre_technique_ids=list(rule.mitre_technique_ids),
                            tuning_notes=r_notes.strip(),
                        )
                    )

    escalation_notes = st.text_area(
        "Escalation Notes",
        value=plan.escalation_notes,
        max_chars=1500,
        key=f"g2_esc_{ap_id_str}",
    )

    return RemediationPlanOutput(
        containment_steps=edited_containment,
        eradication_recovery_steps=edited_eradication,
        sigma_rules=edited_rules,
        escalation_notes=escalation_notes.strip(),
    )


def _render_remediation_gate(approval: ApprovalRecord, auth: AuthMeResponse) -> None:
    payload = approval.proposed_payload
    ap_id_str = str(approval.approval_id)
    is_critical = payload.proposed_severity == "critical"
    can_critical = auth.capabilities.can_approve_critical
    proposed_plan = payload.proposed_remediation or RemediationPlanOutput()

    st.subheader("Gate 2 — Draft Remediation Approval Required")
    st.warning(
        "Draft Remediation Only — Approved or edited containment steps and Sigma/KQL rules "
        "are inert drafts for human review and are NEVER auto-executed."
    )
    st.info(f"**Reason for pause:** {payload.reason_for_pause}")

    if is_critical and not can_critical:
        st.warning(
            "Critical severity policy: your role (`soc_analyst`) may **reject** this draft, "
            "but **approve** and **edit** require `soc_lead` or `admin`."
        )

    with st.expander("Inspect Proposed Draft Remediation Plan", expanded=True):
        if proposed_plan.containment_steps:
            st.markdown("**Containment Steps:**", unsafe_allow_html=False)
            for s in proposed_plan.containment_steps:
                st.markdown(
                    f"- **P{s.priority}** (`{s.target}`): {s.action}",
                    unsafe_allow_html=False,
                )
        if proposed_plan.eradication_recovery_steps:
            st.markdown("**Eradication / Recovery Steps:**", unsafe_allow_html=False)
            for s in proposed_plan.eradication_recovery_steps:
                st.markdown(
                    f"- **P{s.priority}** (`{s.target}`): {s.action}",
                    unsafe_allow_html=False,
                )
        if proposed_plan.sigma_rules:
            st.markdown("**Draft Detection Rules:**", unsafe_allow_html=False)
            for rule in proposed_plan.sigma_rules:
                st.markdown(f"**{rule.title}** (`{rule.format}`)", unsafe_allow_html=False)
                st.code(rule.rule_body, language="yaml" if rule.format == "sigma" else "text")
        if proposed_plan.escalation_notes:
            st.markdown(
                f"**Escalation Notes:** {proposed_plan.escalation_notes}",
                unsafe_allow_html=False,
            )

    rem_options: list[RemediationDecisionType] = ["approve", "edit", "reject"]
    decision: RemediationDecisionType = st.radio(
        "Remediation Draft Decision",
        options=rem_options,
        format_func=lambda v: {
            "approve": "Approve Draft (Inert)",
            "edit": "Edit & Approve Draft (Inert)",
            "reject": "Reject Draft Remediation",
        }[v],
        horizontal=True,
        key=f"g2_decision_{ap_id_str}",
    )

    edited_plan: RemediationPlanOutput | None = None
    if decision == "edit":
        edited_plan = _render_remediation_editor(proposed_plan, ap_id_str)

    comments_required = decision in {"edit", "reject"}
    comments = st.text_area(
        "Analyst Comments" + (" (required)" if comments_required else " (optional)"),
        key=f"g2_comments_{ap_id_str}",
        max_chars=2000,
        placeholder="Document approval, edits, or rejection rationale...",
    )

    blocked_by_rbac = is_critical and not can_critical and decision in {"approve", "edit"}
    if blocked_by_rbac:
        st.error(
            f"Decision `{decision}` on CRITICAL draft remediation requires `soc_lead` or `admin`."
        )

    if st.button(
        "Submit Remediation Decision",
        key=f"g2_submit_{ap_id_str}",
        type="primary",
        disabled=blocked_by_rbac,
    ):
        try:
            req = RemediationApprovalRequest(
                approval_id=approval.approval_id,
                decision=decision,
                edited_remediation=edited_plan if decision == "edit" else None,
                comments=comments.strip() or None,
            )
        except ValidationError as exc:
            for err in exc.errors():
                st.error(str(err.get("msg", "Invalid remediation decision")))
            return

        idem_key = _stable_idempotency_key(ap_id_str, req.model_dump(mode="json"))
        client = get_api_client()
        with st.spinner("Submitting remediation decision and finalizing report..."):
            try:
                client.submit_remediation_approval(
                    approval.investigation_id,
                    req,
                    idempotency_key=idem_key,
                )
            except (APIProblemError, APIConnectionError) as exc:
                render_api_error(exc)
                return
        st.success("Remediation decision recorded.")
        st.rerun()


def render_active_hitl_gate(
    approvals: list[ApprovalRecord],
    auth: AuthMeResponse,
) -> None:
    """Render the active pending Gate 1 or Gate 2 HITL panel if one exists."""
    pending = [ap for ap in approvals if ap.status == "pending"]
    resolving = [ap for ap in approvals if ap.status == "resolving"]

    if resolving:
        st.info(
            f"Approval `{short_id(resolving[0].approval_id)}` is currently resolving in the "
            "backend. Refresh shortly to view the updated state."
        )
        return

    if not pending:
        return

    active = pending[-1]
    with st.container(border=True):
        if active.gate_type == "remediation":
            _render_remediation_gate(active, auth)
        else:
            _render_verdict_gate(active, auth)


def render_approval_history(approvals: list[ApprovalRecord]) -> None:
    """Display chronological pending and completed HITL approval records."""
    if not approvals:
        st.caption("No HITL approval gates have been triggered for this investigation.")
        return

    for ap in approvals:
        gate_label = "Gate 1 (Verdict)" if ap.gate_type == "verdict" else "Gate 2 (Remediation)"
        with st.container(border=True):
            st.markdown(
                f"**{gate_label}** · Status: `{ap.status}` · Approval `{short_id(ap.approval_id)}`",
                unsafe_allow_html=False,
            )
            if ap.decision:
                actor = ap.analyst_id or "unknown"
                role = f" ({ap.analyst_role})" if ap.analyst_role else ""
                details = f"Decision: **`{ap.decision}`** by `{actor}`{role}"
                if ap.override_verdict or ap.override_severity:
                    details += (
                        f" · Override: verdict=`{ap.override_verdict or 'unchanged'}`, "
                        f"severity=`{ap.override_severity or 'unchanged'}`"
                    )
                st.markdown(details, unsafe_allow_html=False)
                if ap.analyst_notes:
                    st.markdown(f"**Comments:** {ap.analyst_notes}", unsafe_allow_html=False)
            st.caption(
                f"Created: {format_timestamp(ap.created_at)} · "
                f"Decided: {format_timestamp(ap.decided_at)} · "
                f"Resolved: {format_timestamp(ap.resolved_at)}"
            )
