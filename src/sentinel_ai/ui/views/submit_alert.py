"""Alert Submission view: sample alerts and SIEM JSON upload/editor."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import streamlit as st

from sentinel_ai.api.schemas import AlertSubmissionResponse, AuthMeResponse
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.models import SOURCE_SYSTEM_CHOICES, short_id
from sentinel_ai.ui.views.common import get_api_client, navigate_to, render_api_error


def _render_submission_result(
    result: AlertSubmissionResponse,
    auth: AuthMeResponse,
    *,
    started: bool = False,
) -> None:
    if result.replayed:
        st.info(
            f"Idempotent replay: alert `{result.external_alert_id}` was already ingested "
            f"(Investigation `{short_id(result.investigation_id)}`, status `{result.status}`)."
        )
    elif started:
        st.success(
            f"Alert ingested and investigation `{short_id(result.investigation_id)}` started."
        )
    else:
        st.success(
            f"Alert ingested (`{result.source_system}` / `{result.external_alert_id}`, "
            f"{result.extracted_ioc_count} IOC(s) extracted). "
            f"Investigation `{short_id(result.investigation_id)}` is `{result.status}`."
        )

    if auth.capabilities.can_view_investigations:
        inv_id_str = str(result.investigation_id)
        if st.button(
            "Open Investigation Workspace",
            key=f"sub_open_{inv_id_str}",
            type="primary",
        ):
            navigate_to("investigation", investigation_id=inv_id_str)


def _submit_envelope(
    envelope_dict: dict[str, Any],
    *,
    idempotency_key: str | None,
    auto_start: bool,
    auth: AuthMeResponse,
) -> None:
    client = get_api_client()
    try:
        result = client.submit_alert(
            envelope_dict,
            idempotency_key=idempotency_key.strip() if idempotency_key else None,
        )
    except (APIProblemError, APIConnectionError) as exc:
        render_api_error(exc)
        return

    if auto_start and auth.capabilities.can_view_investigations:
        if result.status in {"queued", "failed_retryable"}:
            try:
                client.start_investigation(result.investigation_id)
            except (APIProblemError, APIConnectionError) as exc:
                render_api_error(exc)
                _render_submission_result(result, auth, started=False)
                return
        navigate_to("investigation", investigation_id=str(result.investigation_id))
        return

    _render_submission_result(result, auth, started=False)


def render_submit_alert_view(auth: AuthMeResponse) -> None:
    """Render sample alert selector and SIEM JSON upload/paste submission forms."""
    st.header("Submit Alert")
    if not auth.capabilities.can_submit_alerts:
        st.warning("Your current role is not authorized to submit alerts.")
        return

    client = get_api_client()
    tab_sample, tab_json = st.tabs(["Sample Alerts", "SIEM JSON Upload / Paste"])

    with tab_sample:
        try:
            samples_resp = client.list_sample_alerts()
        except (APIProblemError, APIConnectionError) as exc:
            render_api_error(exc)
            samples_resp = None

        if samples_resp is not None and samples_resp.items:
            sample_map = {item.sample_id: item for item in samples_resp.items}
            selected_id = st.selectbox(
                "Select Sample Alert",
                options=list(sample_map.keys()),
                format_func=lambda sid: (
                    f"{sample_map[sid].title} "
                    f"({sample_map[sid].source_system} · "
                    f"{sample_map[sid].source_severity.upper()})"
                ),
                key="submit_sample_select",
            )
            chosen = sample_map[selected_id]

            id_key_state = f"sample_ext_id_{selected_id}"
            if id_key_state not in st.session_state:
                st.session_state[id_key_state] = chosen.external_alert_id

            c_ext, c_gen = st.columns([3, 1])
            with c_gen:
                st.write("")
                st.write("")
                if st.button("Generate Fresh ID", key="sample_gen_id", use_container_width=True):
                    suffix = uuid4().hex[:6].upper()
                    st.session_state[id_key_state] = f"{chosen.external_alert_id}-{suffix}"
            with c_ext:
                external_alert_id = st.text_input(
                    "External Alert ID (change to create a new investigation instead of replay)",
                    key=id_key_state,
                )

            sample_idem = st.text_input(
                "Optional Idempotency-Key",
                key="sample_idem_key",
                placeholder="Leave blank or supply a unique key",
            )

            envelope_payload = chosen.envelope.model_dump(mode="json")
            envelope_payload["external_alert_id"] = external_alert_id.strip()

            with st.expander("Preview RawAlertEnvelope JSON", expanded=False):
                st.code(json.dumps(envelope_payload, indent=2), language="json")

            c_q, c_run = st.columns(2)
            with c_q:
                if st.button("Submit Alert (Queue Only)", key="sample_submit_queue"):
                    _submit_envelope(
                        envelope_payload,
                        idempotency_key=sample_idem,
                        auto_start=False,
                        auth=auth,
                    )
            with c_run:
                if auth.capabilities.can_view_investigations and st.button(
                    "Submit & Start Investigation",
                    key="sample_submit_start",
                    type="primary",
                ):
                    _submit_envelope(
                        envelope_payload,
                        idempotency_key=sample_idem,
                        auto_start=True,
                        auth=auth,
                    )
        elif samples_resp is not None:
            st.info("No bundled sample alerts were returned by the backend.")

    with tab_json:
        st.caption(
            "Provide a full `RawAlertEnvelope` JSON object "
            f"(`source_system`: {', '.join(SOURCE_SYSTEM_CHOICES)}, "
            "`external_alert_id`, `payload`)."
        )
        uploaded = st.file_uploader(
            "Upload SIEM Alert JSON File",
            type=["json"],
            key="siem_json_uploader",
        )
        default_text = ""
        if uploaded is not None:
            try:
                default_text = uploaded.getvalue().decode("utf-8")
            except UnicodeDecodeError:
                st.error("Uploaded file must be UTF-8 encoded JSON.")

        raw_json_text = st.text_area(
            "Alert Envelope JSON",
            value=default_text or st.session_state.get("custom_alert_json", ""),
            height=260,
            key="custom_alert_json_input",
            placeholder=(
                '{"source_system": "canonical", "external_alert_id": "ALT-001", "payload": {...}}'
            ),
        )
        custom_idem = st.text_input(
            "Optional Idempotency-Key",
            key="custom_idem_key",
            placeholder="Leave blank or supply a unique key",
        )

        c_q2, c_run2 = st.columns(2)
        submit_queue = c_q2.button("Submit JSON (Queue Only)", key="custom_submit_queue")
        submit_start = (
            c_run2.button(
                "Submit JSON & Start Investigation",
                key="custom_submit_start",
                type="primary",
            )
            if auth.capabilities.can_view_investigations
            else False
        )

        if submit_queue or submit_start:
            st.session_state["custom_alert_json"] = raw_json_text
            if not raw_json_text.strip():
                st.error("Alert JSON cannot be empty.")
                return
            try:
                parsed = json.loads(raw_json_text)
            except json.JSONDecodeError as exc:
                st.error(f"Invalid JSON syntax at line {exc.lineno}, column {exc.colno}: {exc.msg}")
                return
            if not isinstance(parsed, dict):
                st.error("Alert JSON must be a top-level JSON object.")
                return
            _submit_envelope(
                parsed,
                idempotency_key=custom_idem,
                auto_start=submit_start,
                auth=auth,
            )
