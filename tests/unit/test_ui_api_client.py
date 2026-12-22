"""Offline unit tests for SentinelAPIClient SSE parser, reconnect, and RFC 7807 errors."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any
from uuid import uuid4

import httpx
import pytest

from sentinel_ai.api.schemas import InvestigationProgressEvent
from sentinel_ai.ui.api_client import (
    APIProblemError,
    SentinelAPIClient,
    iter_sse_lines,
)
from sentinel_ai.ui.models import derive_completed_stages, summarize_event_for_feed


def _make_progress_event(
    inv_id: Any,
    seq_id: int,
    event_type: str,
    stage_name: str,
    summary: dict[str, Any] | None = None,
) -> InvestigationProgressEvent:
    return InvestigationProgressEvent(
        investigation_id=inv_id,
        seq_id=seq_id,
        event_type=event_type,  # type: ignore[arg-type]
        stage_name=stage_name,
        created_at=datetime.now(UTC),
        summary=summary or {},
    )


@pytest.mark.unit
def test_sse_line_parser_handles_heartbeats_and_multiline_data() -> None:
    lines = [
        ": heartbeat",
        "",
        "id: 1",
        "event: stage_completed",
        'data: {"hello":',
        'data: "world"}',
        "",
        ": another comment",
        "id: 2",
        "event: investigation_completed",
        'data: {"ok": true}',
        "",
    ]
    frames = list(iter_sse_lines(lines))
    assert len(frames) == 2
    assert frames[0].event_id == 1
    assert frames[0].event_type == "stage_completed"
    assert json.loads(frames[0].data) == {"hello": "world"}
    assert frames[1].event_id == 2
    assert frames[1].event_type == "investigation_completed"


@pytest.mark.unit
def test_sse_client_reconnects_with_last_event_id_and_deduplicates() -> None:
    inv_id = uuid4()
    ev1 = _make_progress_event(inv_id, 1, "investigation_queued", "ingestion")
    ev2 = _make_progress_event(inv_id, 2, "stage_completed", "triage")
    ev3 = _make_progress_event(inv_id, 3, "approval_required", "verdict_approval")

    seen_last_event_ids: list[str | None] = []
    stream_calls = {"count": 0}
    reconnect_notices: list[tuple[int, int]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        # API key must strictly be in headers, never in query string
        assert request.headers.get("X-API-Key") == "sai_test_key"
        assert "api_key" not in str(request.url)

        if request.url.path.endswith("/events"):
            stream_calls["count"] += 1
            seen_last_event_ids.append(request.headers.get("Last-Event-ID"))
            if stream_calls["count"] == 1:
                # Emit ev1 then simulate mid-stream transport failure
                class _FailingStream(httpx.SyncByteStream):
                    def __iter__(self) -> Any:
                        frame = (
                            f"id: 1\nevent: {ev1.event_type}\n"
                            f"data: {ev1.model_dump_json()}\n\n"
                        ).encode()
                        yield frame
                        raise httpx.ReadTimeout("Simulated SSE drop")

                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    stream=_FailingStream(),
                )
            # Reconnect replays ev1 (duplicate to verify dedup) + ev2 + ev3
            body = (
                f"id: 1\nevent: {ev1.event_type}\ndata: {ev1.model_dump_json()}\n\n"
                f"id: 2\nevent: {ev2.event_type}\ndata: {ev2.model_dump_json()}\n\n"
                f"id: 3\nevent: {ev3.event_type}\ndata: {ev3.model_dump_json()}\n\n"
            )
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=body.encode("utf-8"),
            )

        if request.url.path == f"/api/v1/investigations/{inv_id}":
            return httpx.Response(
                200,
                json={
                    "investigation_id": str(inv_id),
                    "alert_id": str(uuid4()),
                    "status": "running",
                },
            )
        raise AssertionError(f"Unexpected path: {request.url.path}")

    client = SentinelAPIClient(
        base_url="http://test",
        api_key="sai_test_key",
        transport=httpx.MockTransport(handler),
        sleep_fn=lambda _s: None,
    )
    events = list(
        client.stream_investigation_events(
            inv_id,
            on_reconnect=lambda attempt, limit, _msg: reconnect_notices.append((attempt, limit)),
        )
    )
    assert [e.seq_id for e in events] == [1, 2, 3]
    assert seen_last_event_ids == [None, "1"]
    assert reconnect_notices == [(1, 5)]

    completed = derive_completed_stages(events)
    assert set(completed.keys()) == {"ingestion", "triage"}
    assert (
        summarize_event_for_feed(ev3)
        == "Paused at verdict gate (human review required)"
    )


@pytest.mark.unit
def test_api_client_parses_rfc7807_validation_and_idempotency_headers() -> None:
    captured_headers: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured_headers.update(dict(request.headers))
        return httpx.Response(
            422,
            headers={"Content-Type": "application/problem+json"},
            json={
                "type": "about:blank",
                "title": "Unprocessable Content",
                "status": 422,
                "detail": "Request validation failed",
                "error_code": "ERR_VALIDATION",
                "request_id": "req-123",
                "errors": [
                    {
                        "loc": ["body", "source_system"],
                        "msg": "Input should be valid",
                        "type": "lit",
                    }
                ],
            },
        )

    client = SentinelAPIClient(
        base_url="http://test",
        api_key="sai_test_key",
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(APIProblemError) as exc_info:
        client.submit_alert(
            {"source_system": "invalid", "external_alert_id": "X-1", "payload": {}},
            idempotency_key="idem-abc-123",
        )

    err = exc_info.value
    assert err.status_code == 422
    assert err.error_code == "ERR_VALIDATION"
    assert err.request_id == "req-123"
    assert len(err.errors) == 1
    assert captured_headers.get("x-api-key") == "sai_test_key"
    assert captured_headers.get("idempotency-key") == "idem-abc-123"
