"""Hardened outbound HTTP client enforcing vendor host allowlisting and size/time limits."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

import httpx

from sentinel_ai.domain.exceptions import MCPToolError, SSRFViolationError
from sentinel_ai.security.ioc_validator import validate_outbound_vendor_url

DEFAULT_MAX_RESPONSE_BYTES = 262_144  # 256 KiB cap on upstream TI JSON payloads


class VendorHttpError(MCPToolError):
    """Raised when an allowlisted upstream threat-intelligence HTTP request fails."""

    error_code = "ERR_UPSTREAM_PROVIDER_FAILED"
    http_status = 502

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        provider: str = "upstream",
    ) -> None:
        super().__init__(message, details={"provider": provider, "status_code": status_code})
        self.status_code = status_code
        self.provider = provider


class HardenedVendorHttpClient:
    """Async httpx wrapper enforcing strict HTTPS vendor allowlist, timeouts, and caps."""

    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        timeout_sec: float = 8.0,
        max_response_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._allowed_hosts = allowed_hosts
        self._timeout = httpx.Timeout(
            connect=min(3.0, timeout_sec),
            read=timeout_sec,
            write=min(3.0, timeout_sec),
            pool=min(3.0, timeout_sec),
        )
        self._max_response_bytes = max_response_bytes
        self._transport = transport

    async def request_json(
        self,
        method: str,
        url: str,
        *,
        provider: str,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        form_data: Mapping[str, Any] | None = None,
        allow_404: bool = False,
    ) -> tuple[int, dict[str, Any]]:
        """Validate outbound vendor URL, execute request without redirects, and parse JSON."""
        validated_url = validate_outbound_vendor_url(
            url,
            allowed_hosts=self._allowed_hosts,
            require_https=True,
        )

        request_headers = {
            "User-Agent": "SentinelAI-MCP/0.1",
            "Accept": "application/json",
            **(dict(headers) if headers else {}),
        }

        try:
            async with httpx.AsyncClient(
                timeout=self._timeout,
                follow_redirects=False,
                transport=self._transport,
            ) as client:
                response = await client.request(
                    method=method.upper(),
                    url=validated_url,
                    headers=request_headers,
                    params=params,
                    json=json_body,
                    data=form_data,
                )
        except httpx.TimeoutException as exc:
            raise VendorHttpError(
                f"{provider} request timed out after {self._timeout.read}s",
                provider=provider,
            ) from exc
        except httpx.HTTPError as exc:
            raise VendorHttpError(
                f"{provider} network error: {type(exc).__name__}",
                provider=provider,
            ) from exc

        if 300 <= response.status_code < 400:
            raise SSRFViolationError(
                f"{provider} returned HTTP {response.status_code} redirect; redirects are forbidden"
            )

        if len(response.content) > self._max_response_bytes:
            raise VendorHttpError(
                f"{provider} response exceeded {self._max_response_bytes} byte limit",
                status_code=response.status_code,
                provider=provider,
            )

        if response.status_code == 404 and allow_404:
            return 404, {}

        if response.status_code in {401, 403}:
            raise VendorHttpError(
                f"{provider} rejected API credentials (HTTP {response.status_code})",
                status_code=response.status_code,
                provider=provider,
            )

        if response.status_code == 429:
            raise VendorHttpError(
                f"{provider} rate limit exceeded (HTTP 429)",
                status_code=429,
                provider=provider,
            )

        if response.status_code >= 400:
            raise VendorHttpError(
                f"{provider} returned HTTP {response.status_code}",
                status_code=response.status_code,
                provider=provider,
            )

        try:
            parsed = response.json()
        except (ValueError, json.JSONDecodeError) as exc:
            raise VendorHttpError(
                f"{provider} returned invalid JSON payload",
                status_code=response.status_code,
                provider=provider,
            ) from exc

        if not isinstance(parsed, dict):
            raise VendorHttpError(
                f"{provider} returned unexpected non-object JSON payload",
                status_code=response.status_code,
                provider=provider,
            )

        return response.status_code, parsed
