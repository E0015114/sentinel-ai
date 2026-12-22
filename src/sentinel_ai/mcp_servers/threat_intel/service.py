"""Threat Intelligence MCP domain service: validation, capability routing, and caching."""

from __future__ import annotations

import asyncio
import ipaddress
import time
from collections import OrderedDict
from datetime import UTC, datetime
from types import TracebackType
from typing import Any, Literal

import httpx

from sentinel_ai.config.logging import get_logger
from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import (
    DomainValidationError,
    PrivateIOCBlockedError,
    SSRFViolationError,
)
from sentinel_ai.domain.schemas.alert import IOCType
from sentinel_ai.domain.schemas.mcp import IOCEnrichmentResult, IOCVerdict
from sentinel_ai.mcp_servers.common.envelope import build_error_envelope, build_success_envelope
from sentinel_ai.mcp_servers.common.http_client import HardenedVendorHttpClient, VendorHttpError
from sentinel_ai.mcp_servers.threat_intel.mock_provider import build_mock_enrichment
from sentinel_ai.mcp_servers.threat_intel.providers import (
    PROVIDER_ENV_VARS,
    VENDOR_ALLOWED_HOSTS,
    AbuseIPDBProvider,
    ProviderLookupResult,
    ProviderName,
    ThreatFoxProvider,
    URLhausProvider,
    VirusTotalProvider,
    get_provider_api_key,
    provider_supports_ioc,
)
from sentinel_ai.orchestration.normalizers.ioc_extractor import make_ioc_id
from sentinel_ai.security.ioc_validator import (
    classify_ip,
    classify_url,
    defang_ioc,
    refang_text,
    validate_public_ioc,
)

logger = get_logger(__name__)

SERVER_NAME = "sentinel-threat-intel"
HashTypeInput = Literal["auto", "md5", "sha1", "sha256"]
IndicatorTypeInput = Literal["auto", "ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"]
URLhausLookupType = Literal["url", "host", "hash"]

_VERDICT_PRIORITY: dict[IOCVerdict, int] = {
    "malicious": 4,
    "suspicious": 3,
    "benign": 2,
    "unknown": 1,
}

_MAX_CACHE_ENTRIES = 256
_DEFAULT_CACHE_TTL_SEC = 300.0


class _BoundedTTLCache:
    """Small in-memory FIFO/LRU TTL cache for live-only threat-intel results."""

    def __init__(self, *, max_entries: int = _MAX_CACHE_ENTRIES, ttl_sec: float = 300.0) -> None:
        self._max_entries = max_entries
        self._ttl_sec = ttl_sec
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()

    def get(self, key: str) -> dict[str, Any] | None:
        entry = self._store.get(key)
        if entry is None:
            return None
        expires_at, payload = entry
        if time.monotonic() >= expires_at:
            self._store.pop(key, None)
            return None
        self._store.move_to_end(key)
        return dict(payload)

    def set(self, key: str, payload: dict[str, Any]) -> None:
        self._store[key] = (time.monotonic() + self._ttl_sec, dict(payload))
        self._store.move_to_end(key)
        while len(self._store) > self._max_entries:
            self._store.popitem(last=False)


def _detect_ip_type(value: str) -> Literal["ipv4", "ipv6"]:
    cleaned = refang_text(value.strip()).strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise DomainValidationError("Invalid IP address format") from exc
    return "ipv4" if isinstance(addr, ipaddress.IPv4Address) else "ipv6"


def _detect_hash_type(value: str) -> Literal["md5", "sha1", "sha256"]:
    cleaned = value.strip()
    if len(cleaned) == 32:
        return "md5"
    if len(cleaned) == 40:
        return "sha1"
    if len(cleaned) == 64:
        return "sha256"
    raise DomainValidationError(
        "File hash must be a valid 32-char MD5, 40-char SHA-1, or 64-char SHA-256 hex digest"
    )


def _detect_indicator_type(value: str) -> IOCType:
    cleaned = refang_text(value.strip())
    if not cleaned:
        raise DomainValidationError("Indicator value must not be empty")
    if "://" in cleaned or classify_url(cleaned) != "invalid":
        return "url"
    if classify_ip(cleaned) != "invalid":
        return _detect_ip_type(cleaned)
    if all(ch in "0123456789abcdefABCDEF" for ch in cleaned) and len(cleaned) in {32, 40, 64}:
        return _detect_hash_type(cleaned)
    return "domain"


def _aggregate_live_results(
    *,
    ioc_type: IOCType,
    canonical_value: str,
    results: list[ProviderLookupResult],
) -> IOCEnrichmentResult:
    verdict: IOCVerdict = "unknown"
    for item in results:
        if _VERDICT_PRIORITY[item.hit.verdict] > _VERDICT_PRIORITY[verdict]:
            verdict = item.hit.verdict

    risk_score = max((item.risk_score for item in results), default=0)
    return IOCEnrichmentResult(
        ioc_id=make_ioc_id(ioc_type, canonical_value),
        ioc_type=ioc_type,
        defanged_value=defang_ioc(ioc_type, canonical_value),
        verdict=verdict,
        risk_score=max(0, min(100, risk_score)),
        provider_hits=[item.hit for item in results],
        is_mock=False,
        cached=False,
        fetched_at=datetime.now(UTC),
    )


class ThreatIntelService:
    """Stateless external threat-intelligence enrichment service for sentinel-threat-intel."""

    def __init__(
        self,
        settings: Settings,
        *,
        http_transport: httpx.AsyncBaseTransport | None = None,
        cache_ttl_sec: float = _DEFAULT_CACHE_TTL_SEC,
    ) -> None:
        self._settings = settings
        self._known_secrets = settings.iter_secret_values()
        self._http_client = HardenedVendorHttpClient(
            allowed_hosts=VENDOR_ALLOWED_HOSTS,
            timeout_sec=settings.sentinel_mcp_http_timeout_sec,
            transport=http_transport,
        )
        self._cache = _BoundedTTLCache(ttl_sec=cache_ttl_sec)

    async def close(self) -> None:
        """Close the reusable outbound HTTP client cleanly."""
        await self._http_client.aclose()

    async def __aenter__(self) -> ThreatIntelService:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def lookup_ip(self, ip: str) -> dict[str, Any]:
        """Validate a public IP address and query IP-capable providers."""
        started = time.perf_counter()
        try:
            ioc_type = _detect_ip_type(ip)
            canonical = validate_public_ioc(
                ioc_type,
                ip,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_ip", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_ip",
            ioc_type=ioc_type,
            canonical_value=canonical,
            candidate_providers=("abuseipdb", "virustotal", "threatfox"),
            started=started,
        )

    async def lookup_domain(self, domain: str) -> dict[str, Any]:
        """Validate a public domain and query domain-capable providers."""
        started = time.perf_counter()
        try:
            canonical = validate_public_ioc(
                "domain",
                domain,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_domain", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_domain",
            ioc_type="domain",
            canonical_value=canonical,
            candidate_providers=("virustotal", "threatfox", "urlhaus"),
            started=started,
        )

    async def lookup_url(self, url: str) -> dict[str, Any]:
        """Validate a public HTTP(S) URL (never fetching it) and query URL-capable providers."""
        started = time.perf_counter()
        try:
            canonical = validate_public_ioc(
                "url",
                url,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_url", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_url",
            ioc_type="url",
            canonical_value=canonical,
            candidate_providers=("urlhaus", "virustotal", "threatfox"),
            started=started,
        )

    async def lookup_hash(
        self,
        file_hash: str,
        hash_type: HashTypeInput = "auto",
    ) -> dict[str, Any]:
        """Validate a file hash and query only providers supporting that hash algorithm."""
        started = time.perf_counter()
        try:
            resolved_type: IOCType = (
                _detect_hash_type(file_hash) if hash_type == "auto" else hash_type
            )
            canonical = validate_public_ioc(
                resolved_type,
                file_hash,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_hash", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_hash",
            ioc_type=resolved_type,
            canonical_value=canonical,
            candidate_providers=("virustotal", "threatfox", "urlhaus"),
            started=started,
        )

    async def lookup_threatfox(
        self,
        indicator: str,
        indicator_type: IndicatorTypeInput = "auto",
    ) -> dict[str, Any]:
        """Targeted Abuse.ch ThreatFox IOC lookup with capability validation."""
        started = time.perf_counter()
        try:
            resolved_type: IOCType = (
                _detect_indicator_type(indicator) if indicator_type == "auto" else indicator_type
            )
            canonical = validate_public_ioc(
                resolved_type,
                indicator,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_threatfox", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_threatfox",
            ioc_type=resolved_type,
            canonical_value=canonical,
            candidate_providers=("threatfox",),
            started=started,
            mock_source="mock:threatfox",
        )

    async def lookup_urlhaus(
        self,
        indicator: str,
        lookup_type: URLhausLookupType = "url",
    ) -> dict[str, Any]:
        """Targeted Abuse.ch URLhaus lookup (url, host, or md5/sha256 hash)."""
        started = time.perf_counter()
        try:
            if lookup_type == "url":
                resolved_type: IOCType = "url"
            elif lookup_type == "host":
                cleaned = refang_text(indicator.strip())
                resolved_type = (
                    _detect_ip_type(cleaned) if classify_ip(cleaned) != "invalid" else "domain"
                )
            elif lookup_type == "hash":
                resolved_type = _detect_hash_type(indicator)
            else:
                raise DomainValidationError(f"Unsupported URLhaus lookup_type: {lookup_type}")

            canonical = validate_public_ioc(
                resolved_type,
                indicator,
                internal_domains=self._settings.get_internal_domains(),
            )
        except (PrivateIOCBlockedError, DomainValidationError) as exc:
            return self._validation_error("ti_lookup_urlhaus", exc, started)

        return await self._execute_lookup(
            tool="ti_lookup_urlhaus",
            ioc_type=resolved_type,
            canonical_value=canonical,
            candidate_providers=("urlhaus",),
            started=started,
            mock_source="mock:urlhaus",
        )

    def _validation_error(
        self,
        tool: str,
        exc: PrivateIOCBlockedError | DomainValidationError,
        started: float,
    ) -> dict[str, Any]:
        logger.warning(
            "threat_intel_ioc_blocked",
            tool=tool,
            error_code=exc.error_code,
            reason=exc.message,
        )
        return build_error_envelope(
            server=SERVER_NAME,
            tool=tool,
            source=SERVER_NAME,
            mode="validation_blocked",
            error_code=exc.error_code,
            error_message=exc.message,
            started_monotonic=started,
            note="Blocked before any outbound threat-intelligence request.",
            known_secrets=self._known_secrets,
        )

    async def _execute_lookup(
        self,
        *,
        tool: str,
        ioc_type: IOCType,
        canonical_value: str,
        candidate_providers: tuple[ProviderName, ...],
        started: float,
        mock_source: str = "mock:threat-intel",
    ) -> dict[str, Any]:
        # 1. Explicit capability filtering: never query unsupported providers
        supported: list[ProviderName] = []
        unsupported: list[ProviderName] = []
        for provider in candidate_providers:
            if provider_supports_ioc(provider, ioc_type):
                supported.append(provider)
            else:
                unsupported.append(provider)

        if not supported:
            return build_error_envelope(
                server=SERVER_NAME,
                tool=tool,
                source=SERVER_NAME,
                mode="validation_blocked",
                error_code="ERR_UNSUPPORTED_IOC_TYPE",
                error_message=(
                    f"None of the target provider(s) ({', '.join(candidate_providers)}) "
                    f"support IOC type '{ioc_type}'."
                ),
                started_monotonic=started,
                providers_unsupported=list(unsupported),
                note="Unsupported IOC types are rejected and never treated as clean intelligence.",
                known_secrets=self._known_secrets,
            )

        # 2. Separate configured live providers from unconfigured ones (NEVER mix mock + live)
        configured: list[tuple[ProviderName, str]] = []
        unconfigured: list[ProviderName] = []
        for provider in supported:
            key = get_provider_api_key(self._settings, provider)
            if key:
                configured.append((provider, key))
            else:
                unconfigured.append(provider)

        if not configured:
            if not self._settings.sentinel_ti_mock_fallback:
                env_hints = sorted({PROVIDER_ENV_VARS[p] for p in supported})
                return build_error_envelope(
                    server=SERVER_NAME,
                    tool=tool,
                    source=SERVER_NAME,
                    mode="error",
                    error_code="ERR_PROVIDER_UNCONFIGURED",
                    error_message=(
                        f"No live API credentials configured for supported provider(s) "
                        f"({', '.join(supported)}). Set one of {', '.join(env_hints)} or "
                        f"explicitly set SENTINEL_TI_MOCK_FALLBACK=true for offline mock demos."
                    ),
                    started_monotonic=started,
                    providers_unconfigured=list(unconfigured),
                    providers_unsupported=list(unsupported),
                    note="Mock fallback is disabled by default (SENTINEL_TI_MOCK_FALLBACK=false).",
                    known_secrets=self._known_secrets,
                )

            mock_result = build_mock_enrichment(
                ioc_type=ioc_type,
                canonical_value=canonical_value,
                mocked_providers=supported,
            )
            return build_success_envelope(
                server=SERVER_NAME,
                tool=tool,
                source=mock_source,
                mode="mock",
                data=mock_result.model_dump(mode="json"),
                started_monotonic=started,
                is_mock=True,
                cached=False,
                providers_queried=[],
                providers_unconfigured=list(unconfigured),
                providers_unsupported=list(unsupported),
                providers_mocked=list(supported),
                note=(
                    "MOCK MODE: No live provider credentials configured and "
                    "SENTINEL_TI_MOCK_FALLBACK=true. Verdict is forced to 'unknown' "
                    "(risk_score=0) and is not genuine threat intelligence."
                ),
                known_secrets=self._known_secrets,
            )

        # 3. Live-only cache check (keyed by tool, IOC, and exact configured provider set)
        configured_names = [name for name, _ in configured]
        cache_key = f"{tool}:{ioc_type}:{canonical_value}:{','.join(configured_names)}"
        cached_payload = self._cache.get(cache_key)
        if cached_payload is not None:
            cached_data = dict(cached_payload["data"])
            cached_data["cached"] = True
            return build_success_envelope(
                server=SERVER_NAME,
                tool=tool,
                source=str(cached_payload["source"]),
                mode="live",
                data=cached_data,
                started_monotonic=started,
                is_mock=False,
                cached=True,
                providers_queried=list(cached_payload["providers_queried"]),
                providers_unconfigured=list(unconfigured),
                providers_unsupported=list(unsupported),
                provider_errors=list(cached_payload["provider_errors"]),
                note="Returned from in-memory live TTL cache.",
                known_secrets=self._known_secrets,
            )

        # 4. Bounded parallel live queries across configured supported providers ONLY
        tasks = [
            self._query_single_provider(provider_name, api_key, ioc_type, canonical_value)
            for provider_name, api_key in configured
        ]
        outcomes = await asyncio.gather(*tasks)

        live_results: list[ProviderLookupResult] = []
        queried_ok: list[str] = []
        provider_errors: list[str] = []
        for provider_name, result, error_text in outcomes:
            if result is not None:
                live_results.append(result)
                queried_ok.append(provider_name)
            elif error_text is not None:
                provider_errors.append(error_text)

        if not live_results:
            return build_error_envelope(
                server=SERVER_NAME,
                tool=tool,
                source=",".join(configured_names),
                mode="error",
                error_code="ERR_UPSTREAM_PROVIDER_FAILED",
                error_message=(
                    "All configured live threat-intelligence providers failed for this lookup."
                ),
                started_monotonic=started,
                providers_queried=configured_names,
                providers_unconfigured=list(unconfigured),
                providers_unsupported=list(unsupported),
                provider_errors=provider_errors,
                note="Failed upstream queries are never interpreted as clean or mock results.",
                known_secrets=self._known_secrets,
            )

        enrichment = _aggregate_live_results(
            ioc_type=ioc_type,
            canonical_value=canonical_value,
            results=live_results,
        )
        source_label = ",".join(queried_ok)
        data_dict = enrichment.model_dump(mode="json")

        self._cache.set(
            cache_key,
            {
                "source": source_label,
                "data": data_dict,
                "providers_queried": queried_ok,
                "provider_errors": provider_errors,
            },
        )

        note: str | None = None
        if provider_errors:
            note = "Partial live results returned; one or more providers failed."
        elif unsupported:
            note = (
                f"Skipped unsupported provider(s) for {ioc_type}: {', '.join(unsupported)}."
            )

        return build_success_envelope(
            server=SERVER_NAME,
            tool=tool,
            source=source_label,
            mode="live",
            data=data_dict,
            started_monotonic=started,
            is_mock=False,
            cached=False,
            providers_queried=queried_ok,
            providers_unconfigured=list(unconfigured),
            providers_unsupported=list(unsupported),
            provider_errors=provider_errors,
            note=note,
            known_secrets=self._known_secrets,
        )

    async def _query_single_provider(
        self,
        provider_name: ProviderName,
        api_key: str,
        ioc_type: IOCType,
        canonical_value: str,
    ) -> tuple[ProviderName, ProviderLookupResult | None, str | None]:
        adapter: ThreatFoxProvider | URLhausProvider | VirusTotalProvider | AbuseIPDBProvider
        if provider_name == "threatfox":
            adapter = ThreatFoxProvider(self._http_client, api_key)
        elif provider_name == "urlhaus":
            adapter = URLhausProvider(self._http_client, api_key)
        elif provider_name == "virustotal":
            adapter = VirusTotalProvider(self._http_client, api_key)
        else:
            adapter = AbuseIPDBProvider(self._http_client, api_key)

        try:
            result = await adapter.lookup(ioc_type, canonical_value)
            return provider_name, result, None
        except (VendorHttpError, SSRFViolationError, DomainValidationError) as exc:
            logger.warning(
                "threat_intel_provider_error",
                provider=provider_name,
                ioc_type=ioc_type,
                error_code=exc.error_code,
                error=exc.message,
            )
            return provider_name, None, f"{provider_name}: {exc.message}"
        except Exception as exc:
            logger.warning(
                "threat_intel_provider_unexpected_error",
                provider=provider_name,
                ioc_type=ioc_type,
                error_type=type(exc).__name__,
            )
            return provider_name, None, f"{provider_name}: unexpected error ({type(exc).__name__})"
