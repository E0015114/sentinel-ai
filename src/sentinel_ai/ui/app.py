"""SentinelAI Streamlit SOC Analyst Console entrypoint.

Launch locally (single FastAPI worker + Streamlit):
    uv run uvicorn sentinel_ai.api.app:create_app --factory --host 127.0.0.1 --port 8000
    uv run streamlit run src/sentinel_ai/ui/app.py
"""

from __future__ import annotations

import os

import streamlit as st

from sentinel_ai.api.schemas import AuthMeResponse
from sentinel_ai.ui.api_client import APIConnectionError, APIProblemError
from sentinel_ai.ui.views.approvals import render_approvals_queue_view
from sentinel_ai.ui.views.common import get_api_client, navigate_to, render_api_error
from sentinel_ai.ui.views.dashboard import render_dashboard_view
from sentinel_ai.ui.views.submit_alert import render_submit_alert_view

_VALID_VIEWS = ("dashboard", "submit", "approvals", "investigation")


def _init_session_from_env_and_query() -> None:
    if "api_base_url" not in st.session_state:
        st.session_state["api_base_url"] = os.environ.get(
            "SENTINEL_API_BASE_URL",
            "http://127.0.0.1:8000",
        )

    # Optional local, single-user demo convenience only (never suitable for multi-user deployments)
    if (
        "api_key" not in st.session_state
        and not st.session_state.get("signed_out_manually", False)
    ):
        env_key = os.environ.get("SENTINEL_UI_API_KEY", "").strip()
        if env_key:
            st.session_state["api_key"] = env_key
            st.session_state["using_env_demo_key"] = True

    qp_view = st.query_params.get("view")
    if isinstance(qp_view, str) and qp_view in _VALID_VIEWS:
        st.session_state["active_view"] = qp_view
    elif "active_view" not in st.session_state:
        st.session_state["active_view"] = "dashboard"

    qp_inv = st.query_params.get("investigation_id")
    if isinstance(qp_inv, str) and qp_inv.strip():
        st.session_state["selected_investigation_id"] = qp_inv.strip()
        if "view" not in st.query_params:
            st.session_state["active_view"] = "investigation"


def _render_sidebar() -> AuthMeResponse | None:
    with st.sidebar:
        st.title("SentinelAI SOC")
        st.caption("Thin API-Driven Analyst Console")

        api_url = st.text_input(
            "FastAPI Backend URL",
            value=str(st.session_state.get("api_base_url", "http://127.0.0.1:8000")),
            key="sidebar_api_url_input",
        )
        if api_url.strip() and api_url.strip() != st.session_state.get("api_base_url"):
            st.session_state["api_base_url"] = api_url.strip()
            st.session_state["auth_me"] = None

        client = get_api_client()
        try:
            ready = client.health_ready()
            ver = client.get_version()
            if ready.status == "ready":
                st.success(f"API Ready · v{ver.app_version} ({ver.deployment_mode})")
            else:
                st.warning(f"API Degraded (db={ready.database})")
        except (APIProblemError, APIConnectionError):
            st.error("API Unreachable")

        st.divider()
        st.subheader("Authentication")

        auth_me: AuthMeResponse | None = st.session_state.get("auth_me")
        if auth_me is None and st.session_state.get("api_key"):
            try:
                auth_me = client.get_auth_me()
                st.session_state["auth_me"] = auth_me
            except APIProblemError as exc:
                st.session_state["api_key"] = None
                st.session_state["using_env_demo_key"] = False
                render_api_error(exc)
            except APIConnectionError as exc:
                render_api_error(exc)

        if auth_me is not None:
            st.markdown(
                f"**Principal:** `{auth_me.principal_id}`  \n"
                f"**Role:** `{auth_me.role}`",
                unsafe_allow_html=False,
            )
            if st.session_state.get("using_env_demo_key", False):
                st.caption(
                    "Local single-user demo key active (`SENTINEL_UI_API_KEY`). "
                    "Not suitable for multi-user deployments."
                )
            if st.button("Sign Out / Switch Key", key="sidebar_sign_out", use_container_width=True):
                st.session_state["api_key"] = None
                st.session_state["auth_me"] = None
                st.session_state["using_env_demo_key"] = False
                st.session_state["signed_out_manually"] = True
                st.rerun()
        else:
            with st.form("sidebar_login_form", clear_on_submit=True):
                entered_key = st.text_input(
                    "X-API-Key",
                    type="password",
                    placeholder="Paste API key from .env",
                )
                submitted = st.form_submit_button("Sign In", use_container_width=True)
            if submitted:
                if not entered_key.strip():
                    st.warning("Enter an X-API-Key to sign in.")
                else:
                    st.session_state["api_key"] = entered_key.strip()
                    st.session_state["using_env_demo_key"] = False
                    st.session_state["signed_out_manually"] = False
                    st.session_state["auth_me"] = None
                    st.rerun()
            return None

        st.divider()
        st.subheader("Navigation")

        pending_count = 0
        if auth_me.capabilities.can_view_investigations:
            try:
                pending_count = client.list_pending_approvals(limit=50).count
            except (APIProblemError, APIConnectionError):
                pending_count = 0

        if auth_me.capabilities.can_view_investigations:
            if st.button("SOC Dashboard", key="nav_dashboard", use_container_width=True):
                navigate_to("dashboard")
            if st.button("Submit Alert", key="nav_submit", use_container_width=True):
                navigate_to("submit")
            approvals_label = (
                f"Pending Approvals ({pending_count})"
                if pending_count > 0
                else "Pending Approvals"
            )
            if st.button(approvals_label, key="nav_approvals", use_container_width=True):
                navigate_to("approvals")
            selected_inv = st.session_state.get("selected_investigation_id")
            if selected_inv and st.button(
                f"Investigation ({str(selected_inv)[:8]})",
                key="nav_investigation",
                use_container_width=True,
            ):
                navigate_to("investigation", investigation_id=str(selected_inv))
        else:
            if st.button("Submit Alert", key="nav_submit_ingestor", use_container_width=True):
                navigate_to("submit")

        if auth_me.capabilities.can_view_admin_status:
            st.divider()
            with st.expander("Admin System Status", expanded=False):
                try:
                    admin = client.get_admin_status()
                    st.caption(
                        f"Status: `{admin.status}` · DB Ready: `{admin.database_ready}` · "
                        f"Total Alerts: `{admin.total_alerts}`"
                    )
                    if admin.investigations_by_status:
                        st.json(admin.investigations_by_status)
                except (APIProblemError, APIConnectionError) as exc:
                    render_api_error(exc)

        return auth_me


def main() -> None:
    """Render the SentinelAI SOC Analyst Console."""
    st.set_page_config(
        page_title="SentinelAI — SOC Analyst Console",
        layout="wide",
    )
    _init_session_from_env_and_query()
    auth = _render_sidebar()

    if auth is None:
        st.title("SentinelAI — SOC Analyst Console")
        st.info(
            "Sign in with a valid `X-API-Key` in the sidebar to access the SOC Analyst Console. "
            "Authentication and RBAC are enforced strictly by the FastAPI backend."
        )
        return

    active_view = str(st.session_state.get("active_view", "dashboard"))
    if not auth.capabilities.can_view_investigations and active_view != "submit":
        active_view = "submit"

    if active_view == "dashboard":
        render_dashboard_view(auth)
    elif active_view == "submit":
        render_submit_alert_view(auth)
    elif active_view == "approvals":
        render_approvals_queue_view(auth)
    elif active_view == "investigation":
        selected_inv = st.session_state.get("selected_investigation_id")
        st.header("Investigation Workspace")
        if selected_inv:
            st.info(
                f"Selected investigation `{selected_inv}`. "
                "Live SSE workspace & HITL panel are wired in Stage 5."
            )
        else:
            st.info("Select an investigation from the SOC Dashboard or Pending Approvals queue.")


if __name__ == "__main__":
    main()
