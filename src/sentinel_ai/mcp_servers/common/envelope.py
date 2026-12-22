"""Uniform MCPToolEnvelope builders with provenance, timing, and secret scrubbing."""

from __future__ import annotations

import time
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any

from sentinel_ai.config.logging import scrub_secrets
from sentinel_ai.domain.schemas.mcp import (
    MCPToolEnvelope,
    ToolProvenance,
    ToolProvenanceMode,
)


def elapsed_ms(started_monotonic: float) -> int:
    """Compute non-negative integer elapsed milliseconds from time.perf_counter()."""
    return max(0, int((time.perf_counter() - started_monotonic) * 1000))


def _scrub_text(text: str, known_secrets: Iterable[str]) -> str:
    cleaned = scrub_secrets(text, known_secrets=known_secrets)
    return str(cleaned)


def build_success_envelope(
    *,
    server: str,
    tool: str,
    source: str,
    mode: ToolProvenanceMode,
    data: dict[str, Any],
    started_monotonic: float,
    is_mock: bool = False,
    cached: bool = False,
    providers_queried: Sequence[str] | None = None,
    providers_unconfigured: Sequence[str] | None = None,
    providers_unsupported: Sequence[str] | None = None,
    providers_mocked: Sequence[str] | None = None,
    provider_errors: Sequence[str] | None = None,
    note: str | None = None,
    known_secrets: Iterable[str] = (),
) -> dict[str, Any]:
    """Construct and serialize a validated successful MCPToolEnvelope."""
    scrubbed_errors = [_scrub_text(err, known_secrets) for err in (provider_errors or [])]
    scrubbed_note = _scrub_text(note, known_secrets)[:500] if note else None

    provenance = ToolProvenance(
        server=server,
        tool=tool,
        source=source,
        mode=mode,
        providers_queried=list(providers_queried or []),
        providers_unconfigured=list(providers_unconfigured or []),
        providers_unsupported=list(providers_unsupported or []),
        providers_mocked=list(providers_mocked or []),
        provider_errors=scrubbed_errors,
        note=scrubbed_note,
    )
    envelope = MCPToolEnvelope(
        ok=True,
        data=data,
        error_code=None,
        error_message=None,
        source=source,
        timestamp=datetime.now(UTC),
        provenance=provenance,
        is_mock=is_mock,
        cached=cached,
        latency_ms=elapsed_ms(started_monotonic),
    )
    return envelope.model_dump(mode="json")


def build_error_envelope(
    *,
    server: str,
    tool: str,
    source: str,
    mode: ToolProvenanceMode,
    error_code: str,
    error_message: str,
    started_monotonic: float,
    providers_queried: Sequence[str] | None = None,
    providers_unconfigured: Sequence[str] | None = None,
    providers_unsupported: Sequence[str] | None = None,
    provider_errors: Sequence[str] | None = None,
    note: str | None = None,
    known_secrets: Iterable[str] = (),
) -> dict[str, Any]:
    """Construct and serialize a validated error MCPToolEnvelope with secret scrubbing."""
    scrubbed_message = _scrub_text(error_message, known_secrets)[:1000]
    scrubbed_errors = [_scrub_text(err, known_secrets) for err in (provider_errors or [])]
    scrubbed_note = _scrub_text(note, known_secrets)[:500] if note else None

    provenance = ToolProvenance(
        server=server,
        tool=tool,
        source=source,
        mode=mode,
        providers_queried=list(providers_queried or []),
        providers_unconfigured=list(providers_unconfigured or []),
        providers_unsupported=list(providers_unsupported or []),
        providers_mocked=[],
        provider_errors=scrubbed_errors,
        note=scrubbed_note,
    )
    envelope = MCPToolEnvelope(
        ok=False,
        data=None,
        error_code=error_code,
        error_message=scrubbed_message,
        source=source,
        timestamp=datetime.now(UTC),
        provenance=provenance,
        is_mock=False,
        cached=False,
        latency_ms=elapsed_ms(started_monotonic),
    )
    return envelope.model_dump(mode="json")
