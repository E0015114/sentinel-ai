"""Hardened outbound HTTP client enforcing vendor host allowlisting and size/time limits."""

from __future__ import annotations

import json
from collections.abc import Mapping
from types import TracebackType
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
    """Reusable async httpx wrapper enforcing HTTPS allowlist, streaming size caps, and timeouts."""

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
        self._client: httpx.AsyncClient | None = None

    def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    async def aclose(self) -> None:
        """Close the reusable underlying httpx.AsyncClient cleanly."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def __aenter__(self) -> HardenedVendorHttpClient:
        self._get_client()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.aclose()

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
        """Validate outbound vendor URL, stream body with strict byte cap, and parse JSON."""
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

        client = self._get_client()
        status_code: int
        body_bytes = bytearray()

        try:
            async with client.stream(
                method=method.upper(),
                url=validated_url,
                headers=request_headers,
                params=params,
                json=json_body,
                data=form_data,
            ) as response:
                status_code = response.status_code

                if 300 <= status_code < 400:
                    raise SSRFViolationError(
                        f"{provider} returned HTTP {status_code} redirect; redirects are forbidden"
                    )

                if status_code == 404 and allow_404:
                    return 404, {}

                if status_code in {401, 403}:
                    raise VendorHttpError(
                        f"{provider} rejected API credentials (HTTP {status_code})",
                        status_code=status_code,
                        provider=provider,
                    )

                if status_code == 429:
                    raise VendorHttpError(
                        f"{provider} rate limit exceeded (HTTP 429)",
                        status_code=429,
                        provider=provider,
                    )

                if status_code >= 400:
                    raise VendorHttpError(
                        f"{provider} returned HTTP {status_code}",
                        status_code=status_code,
                        provider=provider,
                    )

                raw_content_length = response.headers.get("content-length")
                if raw_content_length is not None:
                    try:
                        declared_length = int(raw_content_length.strip())
                    except ValueError:
                        declared_length = -1
                    if declared_length > self._max_response_bytes:
                        raise VendorHttpError(
                            f"{provider} response exceeded {self._max_response_bytes} byte limit",
                            status_code=status_code,
                            provider=provider,
                        )

                async for chunk in response.aiter_bytes(chunk_size=16_384):
                    if len(body_bytes) + len(chunk) > self._max_response_bytes:
                        raise VendorHttpError(
                            f"{provider} response exceeded {self._max_response_bytes} byte limit",
                            status_code=status_code,
                            provider=provider,
                        )
                    body_bytes.extend(chunk)
        except (SSRFViolationError, VendorHttpError):
            raise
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

        try:
            parsed = json.loads(bytes(body_bytes))
        except (ValueError, json.JSONDecodeError) as exc:
            raise VendorHttpError(
                f"{provider} returned invalid JSON payload",
                status_code=status_code,
                provider=provider,
            ) from exc

        if not isinstance(parsed, dict):
            raise VendorHttpError(
                f"{provider} returned unexpected non-object JSON payload",
                status_code=status_code,
                provider=provider,
            )

        return status_code, parsed
