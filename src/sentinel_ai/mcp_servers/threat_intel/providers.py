"""External threat-intelligence provider adapters with explicit capability mapping.

Every provider declares its exact supported IOCType capabilities. Unsupported
combinations are never queried and never misinterpreted as clean/benign evidence.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any, Literal
from urllib.parse import quote

from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import DomainValidationError
from sentinel_ai.domain.schemas.alert import IOCType
from sentinel_ai.domain.schemas.mcp import IOCVerdict, ProviderHit
from sentinel_ai.mcp_servers.common.http_client import HardenedVendorHttpClient, VendorHttpError

ProviderName = Literal["abuseipdb", "virustotal", "threatfox", "urlhaus"]

VENDOR_ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "threatfox-api.abuse.ch",
        "urlhaus-api.abuse.ch",
        "www.virustotal.com",
        "api.abuseipdb.com",
    }
)

# Explicit IOC-type-to-provider capability table (never query unsupported pairs)
PROVIDER_CAPABILITIES: dict[ProviderName, frozenset[IOCType]] = {
    "abuseipdb": frozenset({"ipv4", "ipv6"}),
    "virustotal": frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha1", "sha256"}),
    "threatfox": frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha256"}),
    "urlhaus": frozenset({"ipv4", "ipv6", "domain", "url", "md5", "sha256"}),
}

PROVIDER_ENV_VARS: dict[ProviderName, str] = {
    "abuseipdb": "ABUSEIPDB_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
    "threatfox": "ABUSECH_AUTH_KEY",
    "urlhaus": "ABUSECH_AUTH_KEY",
}

MAX_TAGS_PER_HIT = 15
MAX_SUMMARY_CHARS = 500


@dataclass(frozen=True)
class ProviderLookupResult:
    """Normalized live provider output carrying a ProviderHit and provider risk contribution."""

    hit: ProviderHit
    risk_score: int


def provider_supports_ioc(provider: ProviderName, ioc_type: IOCType) -> bool:
    """Return True iff the provider explicitly supports the validated IOC type."""
    return ioc_type in PROVIDER_CAPABILITIES[provider]


def get_provider_api_key(settings: Settings, provider: ProviderName) -> str | None:
    """Return configured raw API key for a provider, or None if unconfigured."""
    secret = {
        "abuseipdb": settings.abuseipdb_api_key,
        "virustotal": settings.virustotal_api_key,
        "threatfox": settings.abusech_auth_key,
        "urlhaus": settings.abusech_auth_key,
    }[provider]
    if secret is None:
        return None
    raw = secret.get_secret_value().strip()
    return raw if raw else None


def _clean_tags(raw_tags: Any) -> list[str]:
    if not isinstance(raw_tags, list):
        return []
    cleaned: list[str] = []
    seen: set[str] = set()
    for item in raw_tags:
        tag = str(item).strip()
        if tag and tag not in seen:
            seen.add(tag)
            cleaned.append(tag[:64])
            if len(cleaned) >= MAX_TAGS_PER_HIT:
                break
    return cleaned


def _truncate(text: str, limit: int = MAX_SUMMARY_CHARS) -> str:
    return text if len(text) <= limit else f"{text[: limit - 3]}..."


def _assert_supported(provider: ProviderName, ioc_type: IOCType) -> None:
    if not provider_supports_ioc(provider, ioc_type):
        raise DomainValidationError(
            f"Provider '{provider}' does not support IOC type '{ioc_type}'",
            error_code="ERR_UNSUPPORTED_IOC_TYPE",
            details={"provider": provider, "ioc_type": ioc_type},
        )


class ThreatFoxProvider:
    """Abuse.ch ThreatFox API v1 adapter (requires ABUSECH_AUTH_KEY)."""

    name: ProviderName = "threatfox"
    endpoint: str = "https://threatfox-api.abuse.ch/api/v1/"

    def __init__(self, http_client: HardenedVendorHttpClient, api_key: str) -> None:
        self._http = http_client
        self._api_key = api_key

    async def lookup(self, ioc_type: IOCType, canonical_value: str) -> ProviderLookupResult:
        _assert_supported(self.name, ioc_type)

        if ioc_type in {"md5", "sha256"}:
            payload: dict[str, Any] = {"query": "search_hash", "hash": canonical_value}
        else:
            payload = {"query": "search_ioc", "search_term": canonical_value}

        _, body = await self._http.request_json(
            "POST",
            self.endpoint,
            provider=self.name,
            headers={"Auth-Key": self._api_key},
            json_body=payload,
        )

        status = str(body.get("query_status", "")).lower()
        if status == "no_result":
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict="unknown",
                    confidence=0.0,
                    summary="No matching IOC found in Abuse.ch ThreatFox.",
                    tags=[],
                    is_mock=False,
                ),
                risk_score=0,
            )
        if status != "ok":
            raise VendorHttpError(
                f"threatfox returned query_status='{status or 'unknown'}'",
                provider=self.name,
            )

        entries = body.get("data", [])
        if not isinstance(entries, list) or not entries:
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict="unknown",
                    confidence=0.0,
                    summary="ThreatFox returned ok with no IOC records.",
                    tags=[],
                    is_mock=False,
                ),
                risk_score=0,
            )

        bounded_entries = [item for item in entries[:10] if isinstance(item, dict)]
        max_conf = max(
            (int(item.get("confidence_level", 50) or 50) for item in bounded_entries),
            default=50,
        )
        max_conf = max(0, min(100, max_conf))
        malware_families = sorted(
            {
                str(item.get("malware_printable") or item.get("malware") or "").strip()
                for item in bounded_entries
                if item.get("malware_printable") or item.get("malware")
            }
        )
        all_tags: list[str] = []
        for item in bounded_entries:
            raw_item_tags = item.get("tags")
            if isinstance(raw_item_tags, list):
                all_tags.extend(str(t) for t in raw_item_tags)
        all_tags.extend(malware_families)

        verdict: IOCVerdict = "malicious" if max_conf >= 75 else "suspicious"
        family_desc = ", ".join(malware_families[:3]) if malware_families else "unspecified malware"
        summary = _truncate(
            f"ThreatFox matched {len(entries)} record(s) (malware: {family_desc}; "
            f"max confidence {max_conf}/100)."
        )
        return ProviderLookupResult(
            hit=ProviderHit(
                provider=self.name,
                verdict=verdict,
                confidence=round(max_conf / 100.0, 2),
                summary=summary,
                tags=_clean_tags(all_tags),
                is_mock=False,
            ),
            risk_score=max_conf,
        )


class URLhausProvider:
    """Abuse.ch URLhaus API v1 adapter (requires ABUSECH_AUTH_KEY; never fetches target URL)."""

    name: ProviderName = "urlhaus"
    base_url: str = "https://urlhaus-api.abuse.ch/v1"

    def __init__(self, http_client: HardenedVendorHttpClient, api_key: str) -> None:
        self._http = http_client
        self._api_key = api_key

    async def lookup(self, ioc_type: IOCType, canonical_value: str) -> ProviderLookupResult:
        _assert_supported(self.name, ioc_type)

        if ioc_type == "url":
            endpoint = f"{self.base_url}/url/"
            form_data = {"url": canonical_value}
        elif ioc_type in {"domain", "ipv4", "ipv6"}:
            endpoint = f"{self.base_url}/host/"
            form_data = {"host": canonical_value}
        elif ioc_type == "md5":
            endpoint = f"{self.base_url}/payload/"
            form_data = {"md5_hash": canonical_value}
        else:  # sha256
            endpoint = f"{self.base_url}/payload/"
            form_data = {"sha256_hash": canonical_value}

        _, body = await self._http.request_json(
            "POST",
            endpoint,
            provider=self.name,
            headers={"Auth-Key": self._api_key},
            form_data=form_data,
        )

        status = str(body.get("query_status", "")).lower()
        if status == "no_results":
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict="unknown",
                    confidence=0.0,
                    summary="No matching record found in Abuse.ch URLhaus.",
                    tags=[],
                    is_mock=False,
                ),
                risk_score=0,
            )
        if status != "ok":
            raise VendorHttpError(
                f"urlhaus returned query_status='{status or 'unknown'}'",
                provider=self.name,
            )

        if ioc_type == "url":
            url_status = str(body.get("url_status", "unknown"))
            threat = str(body.get("threat", "malware_download"))
            tags = _clean_tags(body.get("tags"))
            is_online = url_status.lower() == "online"
            verdict: IOCVerdict = "malicious" if is_online else "suspicious"
            risk = 90 if is_online else 70
            summary = _truncate(
                f"URLhaus matched URL (status={url_status}, threat={threat})."
            )
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict=verdict,
                    confidence=round(risk / 100.0, 2),
                    summary=summary,
                    tags=tags,
                    is_mock=False,
                ),
                risk_score=risk,
            )

        if ioc_type in {"domain", "ipv4", "ipv6"}:
            url_count = int(body.get("url_count", 0) or 0)
            urls = body.get("urls", [])
            online_count = 0
            raw_tags: list[str] = []
            if isinstance(urls, list):
                for entry in urls[:20]:
                    if isinstance(entry, dict):
                        if str(entry.get("url_status", "")).lower() == "online":
                            online_count += 1
                        if isinstance(entry.get("tags"), list):
                            raw_tags.extend(str(t) for t in entry["tags"])
            if url_count <= 0:
                return ProviderLookupResult(
                    hit=ProviderHit(
                        provider=self.name,
                        verdict="unknown",
                        confidence=0.0,
                        summary="URLhaus host lookup returned zero associated malicious URLs.",
                        tags=[],
                        is_mock=False,
                    ),
                    risk_score=0,
                )
            verdict = "malicious" if (online_count > 0 or url_count >= 3) else "suspicious"
            risk = 85 if verdict == "malicious" else 60
            summary = _truncate(
                f"URLhaus host matched {url_count} malicious URL(s) ({online_count} online)."
            )
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict=verdict,
                    confidence=round(risk / 100.0, 2),
                    summary=summary,
                    tags=_clean_tags(raw_tags),
                    is_mock=False,
                ),
                risk_score=risk,
            )

        # Payload hash match (md5 / sha256)
        signature = str(body.get("signature") or "unspecified")
        file_type = str(body.get("file_type") or "unknown")
        url_count = int(body.get("url_count", 0) or 0)
        summary = _truncate(
            f"URLhaus payload matched malware sample (signature={signature}, "
            f"file_type={file_type}, seen in {url_count} URL(s))."
        )
        return ProviderLookupResult(
            hit=ProviderHit(
                provider=self.name,
                verdict="malicious",
                confidence=0.9,
                summary=summary,
                tags=_clean_tags([signature, file_type]),
                is_mock=False,
            ),
            risk_score=90,
        )


class VirusTotalProvider:
    """VirusTotal API v3 adapter (requires VIRUSTOTAL_API_KEY)."""

    name: ProviderName = "virustotal"
    base_url: str = "https://www.virustotal.com/api/v3"

    def __init__(self, http_client: HardenedVendorHttpClient, api_key: str) -> None:
        self._http = http_client
        self._api_key = api_key

    async def lookup(self, ioc_type: IOCType, canonical_value: str) -> ProviderLookupResult:
        _assert_supported(self.name, ioc_type)

        if ioc_type in {"ipv4", "ipv6"}:
            endpoint = f"{self.base_url}/ip_addresses/{quote(canonical_value, safe='')}"
        elif ioc_type == "domain":
            endpoint = f"{self.base_url}/domains/{quote(canonical_value, safe='')}"
        elif ioc_type == "url":
            url_id = base64.urlsafe_b64encode(canonical_value.encode("utf-8")).decode("ascii")
            url_id = url_id.rstrip("=")
            endpoint = f"{self.base_url}/urls/{url_id}"
        else:  # md5, sha1, sha256
            endpoint = f"{self.base_url}/files/{quote(canonical_value, safe='')}"

        status_code, body = await self._http.request_json(
            "GET",
            endpoint,
            provider=self.name,
            headers={"x-apikey": self._api_key},
            allow_404=True,
        )

        if status_code == 404:
            return ProviderLookupResult(
                hit=ProviderHit(
                    provider=self.name,
                    verdict="unknown",
                    confidence=0.0,
                    summary="Indicator not found in VirusTotal dataset.",
                    tags=[],
                    is_mock=False,
                ),
                risk_score=0,
            )

        attributes = body.get("data", {}).get("attributes", {})
        if not isinstance(attributes, dict):
            raise VendorHttpError("virustotal response missing data.attributes", provider=self.name)

        stats = attributes.get("last_analysis_stats", {})
        if not isinstance(stats, dict):
            stats = {}

        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total_engines = malicious + suspicious + harmless + undetected

        if malicious >= 3:
            verdict: IOCVerdict = "malicious"
            risk = min(100, 65 + malicious * 5)
            confidence = min(0.99, round(0.65 + (malicious / max(total_engines, 1)), 2))
        elif malicious >= 1 or suspicious >= 1:
            verdict = "suspicious"
            risk = min(75, 35 + malicious * 15 + suspicious * 10)
            confidence = 0.6
        elif harmless > 0:
            verdict = "benign"
            risk = 5
            confidence = 0.7
        else:
            verdict = "unknown"
            risk = 0
            confidence = 0.0

        tags = _clean_tags(attributes.get("tags"))
        summary = _truncate(
            f"VirusTotal analysis: {malicious} malicious, {suspicious} suspicious, "
            f"{harmless} harmless, {undetected} undetected."
        )
        return ProviderLookupResult(
            hit=ProviderHit(
                provider=self.name,
                verdict=verdict,
                confidence=confidence,
                summary=summary,
                tags=tags,
                is_mock=False,
            ),
            risk_score=risk,
        )


class AbuseIPDBProvider:
    """AbuseIPDB API v2 adapter (IP addresses only; requires ABUSEIPDB_API_KEY)."""

    name: ProviderName = "abuseipdb"
    endpoint: str = "https://api.abuseipdb.com/api/v2/check"

    def __init__(self, http_client: HardenedVendorHttpClient, api_key: str) -> None:
        self._http = http_client
        self._api_key = api_key

    async def lookup(self, ioc_type: IOCType, canonical_value: str) -> ProviderLookupResult:
        _assert_supported(self.name, ioc_type)

        _, body = await self._http.request_json(
            "GET",
            self.endpoint,
            provider=self.name,
            headers={"Key": self._api_key},
            params={"ipAddress": canonical_value, "maxAgeInDays": 90},
        )

        data = body.get("data")
        if not isinstance(data, dict):
            raise VendorHttpError("abuseipdb response missing data object", provider=self.name)

        score = max(0, min(100, int(data.get("abuseConfidenceScore", 0) or 0)))
        total_reports = int(data.get("totalReports", 0) or 0)
        is_whitelisted = bool(data.get("isWhitelisted", False))
        isp = str(data.get("isp") or "unknown ISP")
        country = str(data.get("countryCode") or "unknown")
        usage_type = str(data.get("usageType") or "").strip()

        if is_whitelisted and score == 0:
            verdict: IOCVerdict = "benign"
            confidence = 0.8
        elif score >= 75:
            verdict = "malicious"
            confidence = round(score / 100.0, 2)
        elif score >= 25 or total_reports >= 5:
            verdict = "suspicious"
            confidence = max(0.4, round(score / 100.0, 2))
        elif total_reports > 0:
            verdict = "benign"
            confidence = 0.5
        else:
            verdict = "unknown"
            confidence = 0.0

        tags = _clean_tags([country, usage_type] if usage_type else [country])
        summary = _truncate(
            f"AbuseIPDB confidence {score}/100 across {total_reports} report(s) "
            f"(ISP: {isp}, country: {country})."
        )
        return ProviderLookupResult(
            hit=ProviderHit(
                provider=self.name,
                verdict=verdict,
                confidence=confidence,
                summary=summary,
                tags=tags,
                is_mock=False,
            ),
            risk_score=score,
        )
