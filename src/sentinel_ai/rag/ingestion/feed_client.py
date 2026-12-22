"""Hardened HTTPS client for optional live MITRE STIX, CISA KEV, and paginated NVD sync."""

from __future__ import annotations

import json
import time
from collections.abc import Callable, Iterator, Mapping
from contextlib import suppress
from dataclasses import dataclass
from datetime import datetime
from types import TracebackType
from typing import Any

import httpx

from sentinel_ai.config.logging import get_logger
from sentinel_ai.domain.exceptions import IngestionError, SSRFViolationError
from sentinel_ai.security.ioc_validator import validate_outbound_vendor_url

logger = get_logger(__name__)

MITRE_STIX_ENTERPRISE_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
CISA_KEV_FEED_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
NVD_API_V2_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

FEED_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "raw.githubusercontent.com",
        "www.cisa.gov",
        "services.nvd.nist.gov",
    }
)

_MAX_STIX_BYTES = 64 * 1024 * 1024  # 64 MiB cap for official MITRE STIX bundle
_MAX_KEV_BYTES = 16 * 1024 * 1024  # 16 MiB cap for official CISA KEV catalog
_MAX_NVD_PAGE_BYTES = 16 * 1024 * 1024  # 16 MiB cap per NVD v2.0 response page
_NVD_PUBLIC_DELAY_SEC = 6.5  # Conservative spacing for NVD public limit (5 req / 30s)
_NVD_AUTH_DELAY_SEC = 0.7  # Conservative spacing with NVD_API_KEY (50 req / 30s)
_MAX_NVD_RETRIES = 3


@dataclass(frozen=True)
class NvdPage:
    """Single paginated response returned by the NVD CVE v2.0 API."""

    payload: dict[str, Any]
    start_index: int
    results_per_page: int
    total_results: int
    returned_count: int


def _format_nvd_timestamp(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


class FeedHttpClient:
    """Hardened synchronous HTTPS client enforcing allowlisted hosts, size caps, and NVD pacing."""

    def __init__(
        self,
        *,
        nvd_api_key: str | None = None,
        timeout_sec: float = 30.0,
        transport: httpx.BaseTransport | None = None,
        nvd_delay_sec: float | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
    ) -> None:
        self._nvd_api_key = nvd_api_key.strip() if nvd_api_key and nvd_api_key.strip() else None
        self._timeout = httpx.Timeout(connect=10.0, read=timeout_sec, write=10.0, pool=10.0)
        self._transport = transport
        self._sleep = sleep_fn
        if nvd_delay_sec is not None:
            self._nvd_delay_sec = max(0.0, nvd_delay_sec)
        else:
            self._nvd_delay_sec = (
                _NVD_AUTH_DELAY_SEC if self._nvd_api_key else _NVD_PUBLIC_DELAY_SEC
            )
        self._client: httpx.Client | None = None

    def _get_client(self) -> httpx.Client:
        if self._client is None or self._client.is_closed:
            self._client = httpx.Client(
                timeout=self._timeout,
                follow_redirects=False,
                transport=self._transport,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None and not self._client.is_closed:
            self._client.close()
        self._client = None

    def __enter__(self) -> FeedHttpClient:
        self._get_client()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        self.close()

    def _get_json(
        self,
        url: str,
        *,
        feed_name: str,
        max_bytes: int,
        headers: Mapping[str, str] | None = None,
        params: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        validated_url = validate_outbound_vendor_url(
            url,
            allowed_hosts=FEED_ALLOWED_HOSTS,
            require_https=True,
        )
        req_headers = {
            "User-Agent": "SentinelAI-RAG-Ingestor/0.1",
            "Accept": "application/json",
            **(dict(headers) if headers else {}),
        }
        client = self._get_client()
        body = bytearray()

        try:
            with client.stream("GET", validated_url, headers=req_headers, params=params) as resp:
                status = resp.status_code
                if 300 <= status < 400:
                    raise SSRFViolationError(
                        f"{feed_name} returned HTTP {status} redirect; redirects are forbidden"
                    )
                if status in {429, 503}:
                    retry_after = resp.headers.get("Retry-After")
                    raise IngestionError(
                        f"{feed_name} rate-limited or unavailable (HTTP {status})",
                        details={"status_code": status, "retry_after": retry_after},
                    )
                if status >= 400:
                    raise IngestionError(
                        f"{feed_name} request failed with HTTP {status}",
                        details={"status_code": status},
                    )

                for chunk in resp.iter_bytes(chunk_size=65_536):
                    if len(body) + len(chunk) > max_bytes:
                        raise IngestionError(
                            f"{feed_name} payload exceeded {max_bytes} byte safety cap"
                        )
                    body.extend(chunk)
        except (SSRFViolationError, IngestionError):
            raise
        except httpx.HTTPError as exc:
            raise IngestionError(
                f"{feed_name} HTTP error: {type(exc).__name__}",
                details={"feed": feed_name},
            ) from exc

        try:
            parsed = json.loads(bytes(body))
        except (ValueError, json.JSONDecodeError) as exc:
            raise IngestionError(f"{feed_name} returned invalid JSON") from exc
        if not isinstance(parsed, dict):
            raise IngestionError(f"{feed_name} returned unexpected non-object JSON payload")
        return parsed

    def fetch_mitre_stix(self, url: str = MITRE_STIX_ENTERPRISE_URL) -> dict[str, Any]:
        """Download the official MITRE ATT&CK Enterprise STIX 2.1 JSON bundle."""
        return self._get_json(url, feed_name="mitre_stix", max_bytes=_MAX_STIX_BYTES)

    def fetch_cisa_kev(self, url: str = CISA_KEV_FEED_URL) -> dict[str, Any]:
        """Download the official CISA Known Exploited Vulnerabilities JSON feed."""
        return self._get_json(url, feed_name="cisa_kev", max_bytes=_MAX_KEV_BYTES)

    def _fetch_nvd_page_with_retry(self, params: dict[str, Any]) -> NvdPage:
        headers: dict[str, str] = {}
        if self._nvd_api_key:
            headers["apiKey"] = self._nvd_api_key

        last_exc: Exception | None = None
        for attempt in range(1, _MAX_NVD_RETRIES + 1):
            try:
                payload = self._get_json(
                    NVD_API_V2_URL,
                    feed_name="nvd_cve",
                    max_bytes=_MAX_NVD_PAGE_BYTES,
                    headers=headers,
                    params=params,
                )
                vulns = payload.get("vulnerabilities")
                returned = len(vulns) if isinstance(vulns, list) else 0
                return NvdPage(
                    payload=payload,
                    start_index=int(payload.get("startIndex", params.get("startIndex", 0))),
                    results_per_page=int(
                        payload.get("resultsPerPage", params.get("resultsPerPage", 200))
                    ),
                    total_results=int(payload.get("totalResults", returned)),
                    returned_count=returned,
                )
            except IngestionError as exc:
                last_exc = exc
                status_code = exc.details.get("status_code")
                if status_code not in {429, 503} or attempt >= _MAX_NVD_RETRIES:
                    raise
                retry_after_raw = exc.details.get("retry_after")
                backoff = min(30.0, float(2**attempt) * max(1.0, self._nvd_delay_sec))
                if isinstance(retry_after_raw, str):
                    with suppress(ValueError):
                        backoff = max(0.0, min(60.0, float(retry_after_raw.strip())))
                logger.warning(
                    "nvd_rate_limit_retry",
                    attempt=attempt,
                    status_code=status_code,
                    backoff_sec=backoff,
                )
                if backoff > 0:
                    self._sleep(backoff)

        raise IngestionError(f"NVD API v2.0 request failed after retries: {last_exc}")

    def iter_nvd_pages(
        self,
        *,
        mod_start: datetime | None = None,
        mod_end: datetime | None = None,
        cve_ids: list[str] | None = None,
        results_per_page: int = 200,
        max_results: int | None = None,
    ) -> Iterator[NvdPage]:
        """Yield paginated NVD CVE v2.0 pages with conservative rate-limit pacing."""
        if cve_ids:
            for idx, cve_id in enumerate(cve_ids):
                if idx > 0 and self._nvd_delay_sec > 0:
                    self._sleep(self._nvd_delay_sec)
                yield self._fetch_nvd_page_with_retry({"cveId": cve_id.strip().upper()})
            return

        if mod_start is None or mod_end is None:
            raise IngestionError("NVD sync requires either cve_ids or (mod_start, mod_end).")

        start_index = 0
        page_size = max(1, min(results_per_page, 2000))
        fetched_so_far = 0
        page_num = 0

        while True:
            if page_num > 0 and self._nvd_delay_sec > 0:
                self._sleep(self._nvd_delay_sec)

            effective_page_size = page_size
            if max_results is not None:
                remaining = max_results - fetched_so_far
                if remaining <= 0:
                    break
                effective_page_size = min(page_size, remaining)

            params: dict[str, Any] = {
                "lastModStartDate": _format_nvd_timestamp(mod_start),
                "lastModEndDate": _format_nvd_timestamp(mod_end),
                "startIndex": start_index,
                "resultsPerPage": effective_page_size,
            }
            page = self._fetch_nvd_page_with_retry(params)
            page_num += 1
            fetched_so_far += page.returned_count
            yield page

            if page.returned_count <= 0:
                break
            start_index += page.returned_count
            if start_index >= page.total_results:
                break
            if max_results is not None and fetched_so_far >= max_results:
                break
