"""Shared Streamlit navigation, client retrieval, and RFC 7807 error rendering helpers."""

from __future__ import annotations

import streamlit as st

from sentinel_ai.ui.api_client import (
    APIConnectionError,
    APIProblemError,
    SentinelAPIClient,
)


def get_api_client() -> SentinelAPIClient:
    """Return a stateless SentinelAPIClient bound to current session API URL and key."""
    injected = st.session_state.get("_test_api_client")
    if isinstance(injected, SentinelAPIClient):
        return injected
    base_url = str(st.session_state.get("api_base_url", "http://127.0.0.1:8000"))
    api_key = st.session_state.get("api_key")
    return SentinelAPIClient(
        base_url=base_url,
        api_key=str(api_key) if api_key else None,
    )


def navigate_to(view: str, *, investigation_id: str | None = None) -> None:
    """Switch active view and persist non-sensitive navigation state in st.query_params."""
    st.session_state["active_view"] = view
    st.query_params["view"] = view
    if investigation_id:
        st.session_state["selected_investigation_id"] = investigation_id
        st.query_params["investigation_id"] = investigation_id
    elif view != "investigation" and "investigation_id" in st.query_params:
        del st.query_params["investigation_id"]
    st.rerun()


def render_api_error(exc: APIProblemError | APIConnectionError) -> None:
    """Render RFC 7807 Problem Details or transport errors cleanly without raw tracebacks."""
    if isinstance(exc, APIConnectionError):
        st.error(f"Backend connection error: {exc}")
        return

    if exc.status_code == 401:
        st.error(f"Authentication required ({exc.error_code}): {exc.detail}")
        st.session_state["auth_me"] = None
        return

    if exc.status_code == 403:
        st.warning(f"Insufficient permissions ({exc.error_code}): {exc.detail}")
        return

    header = f"{exc.title} ({exc.status_code} · {exc.error_code})"
    st.error(f"{header}: {exc.detail}")
    if exc.errors:
        lines = []
        for item in exc.errors:
            loc = ".".join(str(part) for part in item.get("loc", []))
            msg = str(item.get("msg", "Invalid value"))
            lines.append(f"- `{loc}`: {msg}" if loc else f"- {msg}")
        st.markdown("\n".join(lines), unsafe_allow_html=False)
    if exc.request_id:
        st.caption(f"Request ID: `{exc.request_id}`")
