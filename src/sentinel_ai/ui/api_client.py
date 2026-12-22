"""Stateless HTTP + SSE API client for the SentinelAI Streamlit SOC interface.

Architectural boundary:
- Communicates exclusively with FastAPI `/api/v1` endpoints over HTTP/SSE.
- Sends `X-API-Key` and `Idempotency-Key` strictly in HTTP headers (never query params).
- Never imports SQLite, SQLAlchemy, LangGraph, Qdrant, or backend services.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any
from uuid import UUID

import httpx

from sentinel_ai.api.schemas import (
    AdminStatusResponse,
    AlertListResponse,
    AlertSubmissionResponse,
    ApprovalDecisionResponse,
    ApprovalListResponse,
    AuditEventListResponse,
    AuthMeResponse,
    InvestigationEventsBatchResponse,
    InvestigationListResponse,
    InvestigationProgressEvent,
    InvestigationStartResponse,
    ProblemDetails,
    ReadinessResponse,
    RemediationApprovalRequest,
    SampleAlertListResponse,
    VerdictApprovalRequest,
    VersionResponse,
)
from sentinel_ai.domain.schemas.alert import RawAlertEnvelope
from sentinel_ai.domain.schemas.audit import AuditChainVerificationResult
from sentinel_ai.domain.schemas.investigation import InvestigationRecord

_ACTIVE_STATUSES: frozenset[str] = frozenset({"queued", "running"})
_STREAM_STOP_EVENTS: frozenset[str] = frozenset(
    {
        "approval_required",
        "investigation_completed",
        "investigation_failed",
        "investigation_cancelled",
    }
)


class APIProblemError(Exception):
    """Typed RFC 7807 Problem Details error returned by FastAPI."""

    def __init__(
        self,
        *,
        status_code: int,
        title: str,
        detail: str,
        error_code: str = "ERR_API",
        request_id: str | None = None,
        errors: list[dict[str, Any]] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.title = title
        self.detail = detail
        self.error_code = error_code
        self.request_id = request_id
        self.errors: list[dict[str, Any]] = errors or []


class APIConnectionError(Exception):
    """Raised when the FastAPI backend is unreachable or times out."""


@dataclass(frozen=True)
class SSEFrame:
    """Single parsed Server-Sent Events frame."""

    event_id: int | None
    event_type: str | None
    data: str


def iter_sse_lines(lines: Iterable[str]) -> Iterator[SSEFrame]:
    """Parse standard SSE text lines into SSEFrame records (ignoring comment heartbeats)."""
    event_id: int | None = None
    event_type: str | None = None
    data_lines: list[str] = []

    for raw_line in lines:
        line = raw_line.rstrip("\r\n")
        if line == "":
            if data_lines:
                yield SSEFrame(
                    event_id=event_id,
                    event_type=event_type,
                    data="\n".join(data_lines),
                )
            event_id = None
            event_type = None
            data_lines = []
            continue
        if line.startswith(":"):
            # Heartbeat or comment frame
            continue
        field, sep, value = line.partition(":")
        if not sep:
            continue
        if value.startswith(" "):
            value = value[1:]
        if field == "id":
            cleaned = value.strip()
            event_id = int(cleaned) if cleaned.isdigit() else None
        elif field == "event":
            event_type = value.strip()
        elif field == "data":
            data_lines.append(value)

    if data_lines:
        yield SSEFrame(
            event_id=event_id,
            event_type=event_type,
            data="\n".join(data_lines),
        )


def _raise_for_problem(response: httpx.Response) -> None:
    if 200 <= response.status_code < 300:
        return
    try:
        raw = response.json()
    except ValueError:
        raw = None
    if isinstance(raw, dict) and "detail" in raw and "error_code" in raw:
        try:
            problem = ProblemDetails.model_validate(raw)
        except ValueError:
            problem = None
        if problem is not None:
            raise APIProblemError(
                status_code=problem.status,
                title=problem.title,
                detail=problem.detail,
                error_code=problem.error_code,
                request_id=problem.request_id,
                errors=problem.errors,
            )
    raise APIProblemError(
        status_code=response.status_code,
        title=response.reason_phrase or "HTTP Error",
        detail=response.text[:500] or f"Request failed with status {response.status_code}",
        error_code=f"ERR_HTTP_{response.status_code}",
    )


class SentinelAPIClient:
    """Stateless synchronous httpx client for SentinelAI /api/v1 endpoints and SSE."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str | None = None,
        timeout_sec: float = 30.0,
        sse_read_timeout_sec: float = 25.0,
        transport: httpx.BaseTransport | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key.strip() if api_key else None
        self._timeout_sec = timeout_sec
        self._sse_read_timeout_sec = sse_read_timeout_sec
        self._transport = transport
        self._sleep = sleep_fn

    @property
    def base_url(self) -> str:
        """Return normalized API base URL."""
        return self._base_url

    def _headers(
        self,
        *,
        include_auth: bool = True,
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if include_auth and self._api_key:
            headers["X-API-Key"] = self._api_key
        if extra:
            headers.update(extra)
        return headers

    def _new_client(self, *, timeout: httpx.Timeout | float) -> httpx.Client:
        return httpx.Client(
            base_url=self._base_url,
            timeout=timeout,
            transport=self._transport,
        )

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        include_auth: bool = True,
        params: dict[str, Any] | None = None,
        json_body: Any | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout_sec: float | None = None,
    ) -> Any:
        cleaned_params = (
            {k: v for k, v in params.items() if v is not None}
            if params is not None
            else None
        )
        try:
            with self._new_client(timeout=timeout_sec or self._timeout_sec) as client:
                response = client.request(
                    method,
                    path,
                    params=cleaned_params,
                    json=json_body,
                    headers=self._headers(include_auth=include_auth, extra=extra_headers),
                )
        except httpx.HTTPError as exc:
            raise APIConnectionError(f"Could not reach SentinelAI API: {exc}") from exc
        _raise_for_problem(response)
        return response.json()

    # --- Public Health & Version ---

    def health_ready(self) -> ReadinessResponse:
        """Check backend readiness (public)."""
        data = self._request_json(
            "GET",
            "/api/v1/health/ready",
            include_auth=False,
            timeout_sec=5.0,
        )
        return ReadinessResponse.model_validate(data)

    def get_version(self) -> VersionResponse:
        """Fetch service version metadata (public)."""
        data = self._request_json("GET", "/api/v1/version", include_auth=False, timeout_sec=5.0)
        return VersionResponse.model_validate(data)

    # --- Auth & Admin ---

    def get_auth_me(self) -> AuthMeResponse:
        """Validate current X-API-Key and return principal_id, role, and capabilities."""
        data = self._request_json("GET", "/api/v1/auth/me", timeout_sec=10.0)
        return AuthMeResponse.model_validate(data)

    def get_admin_status(self) -> AdminStatusResponse:
        """Fetch admin-only operational status summary."""
        data = self._request_json("GET", "/api/v1/admin/status", timeout_sec=10.0)
        return AdminStatusResponse.model_validate(data)

    # --- Alerts ---

    def list_sample_alerts(self) -> SampleAlertListResponse:
        """Fetch bundled sample alert envelopes from the API."""
        data = self._request_json("GET", "/api/v1/alerts/samples")
        return SampleAlertListResponse.model_validate(data)

    def submit_alert(
        self,
        envelope: RawAlertEnvelope | dict[str, Any],
        *,
        idempotency_key: str | None = None,
    ) -> AlertSubmissionResponse:
        """Submit an alert envelope through POST /api/v1/alerts."""
        body = (
            envelope.model_dump(mode="json")
            if isinstance(envelope, RawAlertEnvelope)
            else envelope
        )
        extra = {"Idempotency-Key": idempotency_key.strip()} if idempotency_key else None
        data = self._request_json(
            "POST",
            "/api/v1/alerts",
            json_body=body,
            extra_headers=extra,
        )
        return AlertSubmissionResponse.model_validate(data)

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        source_system: str | None = None,
        limit: int = 50,
    ) -> AlertListResponse:
        """List recent canonical alerts with optional severity/source filters."""
        data = self._request_json(
            "GET",
            "/api/v1/alerts",
            params={"severity": severity, "source_system": source_system, "limit": limit},
        )
        return AlertListResponse.model_validate(data)

    # --- Investigations ---

    def list_investigations(
        self,
        *,
        status: str | None = None,
        severity: str | None = None,
        limit: int = 50,
    ) -> InvestigationListResponse:
        """List persisted investigations filtered by status and/or severity."""
        data = self._request_json(
            "GET",
            "/api/v1/investigations",
            params={"status": status, "severity": severity, "limit": limit},
        )
        return InvestigationListResponse.model_validate(data)

    def get_investigation(self, investigation_id: UUID | str) -> InvestigationRecord:
        """Fetch full InvestigationRecord snapshot for recovery or inspection."""
        data = self._request_json("GET", f"/api/v1/investigations/{investigation_id}")
        return InvestigationRecord.model_validate(data)

    def start_investigation(self, investigation_id: UUID | str) -> InvestigationStartResponse:
        """Asynchronously start or retry an investigation (202 Accepted)."""
        data = self._request_json("POST", f"/api/v1/investigations/{investigation_id}/start")
        return InvestigationStartResponse.model_validate(data)

    # --- Approvals (Phase 5 HITL) ---

    def list_pending_approvals(
        self,
        *,
        gate_type: str | None = None,
        investigation_id: UUID | str | None = None,
        limit: int = 50,
    ) -> ApprovalListResponse:
        """Fetch FIFO queue of pending HITL approvals."""
        data = self._request_json(
            "GET",
            "/api/v1/approvals/pending",
            params={
                "gate_type": gate_type,
                "investigation_id": str(investigation_id) if investigation_id else None,
                "limit": limit,
            },
        )
        return ApprovalListResponse.model_validate(data)

    def list_investigation_approvals(self, investigation_id: UUID | str) -> ApprovalListResponse:
        """List pending and resolved HITL approvals for an investigation."""
        data = self._request_json("GET", f"/api/v1/investigations/{investigation_id}/approvals")
        return ApprovalListResponse.model_validate(data)

    def submit_verdict_approval(
        self,
        investigation_id: UUID | str,
        request: VerdictApprovalRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ApprovalDecisionResponse:
        """Submit Gate 1 verdict decision (longer timeout for downstream remediation resume)."""
        extra = {"Idempotency-Key": idempotency_key.strip()} if idempotency_key else None
        data = self._request_json(
            "POST",
            f"/api/v1/investigations/{investigation_id}/approvals/verdict",
            json_body=request.model_dump(mode="json"),
            extra_headers=extra,
            timeout_sec=130.0,
        )
        return ApprovalDecisionResponse.model_validate(data)

    def submit_remediation_approval(
        self,
        investigation_id: UUID | str,
        request: RemediationApprovalRequest,
        *,
        idempotency_key: str | None = None,
    ) -> ApprovalDecisionResponse:
        """Submit Gate 2 draft remediation decision (never auto-executed)."""
        extra = {"Idempotency-Key": idempotency_key.strip()} if idempotency_key else None
        data = self._request_json(
            "POST",
            f"/api/v1/investigations/{investigation_id}/approvals/remediation",
            json_body=request.model_dump(mode="json"),
            extra_headers=extra,
            timeout_sec=60.0,
        )
        return ApprovalDecisionResponse.model_validate(data)

    # --- Audit & Events (SSE + JSON Fallback) ---

    def list_audit_events(
        self,
        investigation_id: UUID | str,
        *,
        after_seq: int = 0,
    ) -> AuditEventListResponse:
        """Fetch ordered hash-chained audit events for an investigation."""
        data = self._request_json(
            "GET",
            f"/api/v1/investigations/{investigation_id}/audit",
            params={"after_seq": after_seq},
        )
        return AuditEventListResponse.model_validate(data)

    def verify_audit_chain(self, investigation_id: UUID | str) -> AuditChainVerificationResult:
        """Verify SHA-256 hash links for an investigation (soc_lead / admin only)."""
        data = self._request_json("GET", f"/api/v1/admin/audit/verify/{investigation_id}")
        return AuditChainVerificationResult.model_validate(data)

    def fetch_events_batch(
        self,
        investigation_id: UUID | str,
        *,
        after_seq: int = 0,
    ) -> InvestigationEventsBatchResponse:
        """Fetch incremental investigation events via JSON fallback mode."""
        data = self._request_json(
            "GET",
            f"/api/v1/investigations/{investigation_id}/events",
            params={"after_seq": after_seq, "format": "json"},
            extra_headers={"Accept": "application/json"},
        )
        return InvestigationEventsBatchResponse.model_validate(data)

    def stream_investigation_events(
        self,
        investigation_id: UUID | str,
        *,
        last_event_id: int = 0,
        max_reconnects: int = 5,
        backoff_schedule: tuple[float, ...] = (0.5, 1.0, 2.0, 4.0, 5.0),
        on_reconnect: Callable[[int, int, str], None] | None = None,
    ) -> Iterator[InvestigationProgressEvent]:
        """Consume allowlisted SSE progress events with header auth and Last-Event-ID reconnect."""
        current_seq = max(0, last_event_id)
        reconnect_attempt = 0
        timeout = httpx.Timeout(
            connect=10.0,
            read=self._sse_read_timeout_sec,
            write=10.0,
            pool=10.0,
        )

        while True:
            headers = self._headers(
                include_auth=True,
                extra={"Accept": "text/event-stream"},
            )
            if current_seq > 0:
                headers["Last-Event-ID"] = str(current_seq)

            try:
                with (
                    self._new_client(timeout=timeout) as client,
                    client.stream(
                        "GET",
                        f"/api/v1/investigations/{investigation_id}/events",
                        headers=headers,
                    ) as response,
                ):
                    if response.status_code >= 400:
                        response.read()
                        _raise_for_problem(response)

                    reconnect_attempt = 0
                    for frame in iter_sse_lines(response.iter_lines()):
                        parsed = InvestigationProgressEvent.model_validate(json.loads(frame.data))
                        if parsed.seq_id <= current_seq:
                            continue
                        current_seq = parsed.seq_id
                        yield parsed
                        if parsed.event_type in _STREAM_STOP_EVENTS:
                            return

                # Server closed SSE stream cleanly — confirm authoritative DB status
                snapshot = self.get_investigation(investigation_id)
                if snapshot.status not in _ACTIVE_STATUSES:
                    batch = self.fetch_events_batch(investigation_id, after_seq=current_seq)
                    for item in batch.items:
                        if item.seq_id > current_seq:
                            current_seq = item.seq_id
                            yield item
                    return
                disconnect_reason = "Stream closed while investigation still active"
            except APIProblemError:
                raise
            except (httpx.HTTPError, APIConnectionError) as exc:
                disconnect_reason = str(exc)

            reconnect_attempt += 1
            if reconnect_attempt > max_reconnects:
                # Graceful degradation to one final JSON catch-up batch
                try:
                    batch = self.fetch_events_batch(investigation_id, after_seq=current_seq)
                    for item in batch.items:
                        if item.seq_id > current_seq:
                            current_seq = item.seq_id
                            yield item
                except (APIProblemError, APIConnectionError):
                    pass
                return

            if on_reconnect is not None:
                on_reconnect(reconnect_attempt, max_reconnects, disconnect_reason)

            delay_idx = min(reconnect_attempt - 1, len(backoff_schedule) - 1)
            if backoff_schedule:
                self._sleep(backoff_schedule[delay_idx])

            # Check authoritative status before opening a new SSE stream
            try:
                snapshot = self.get_investigation(investigation_id)
                if snapshot.status not in _ACTIVE_STATUSES:
                    batch = self.fetch_events_batch(investigation_id, after_seq=current_seq)
                    for item in batch.items:
                        if item.seq_id > current_seq:
                            current_seq = item.seq_id
                            yield item
                    return
            except APIConnectionError:
                continue
