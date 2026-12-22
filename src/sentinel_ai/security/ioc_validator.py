"""IOC classification, defanging/refanging, and SSRF/internal-leakage guards."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

import tldextract

from sentinel_ai.domain.exceptions import (
    DomainValidationError,
    PrivateIOCBlockedError,
    SSRFViolationError,
)
from sentinel_ai.domain.schemas.alert import IOCScope, IOCType

# Offline-only TLD extractor (zero outbound network requests)
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

DEFAULT_INTERNAL_DOMAINS: tuple[str, ...] = (
    "corp.local",
    "internal",
    "local",
    "lan",
    "home.arpa",
    "arpa",
    "localhost",
)

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_METADATA_NET = ipaddress.ip_network("169.254.0.0/16")

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?$")
_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
_HASH_LENGTHS: dict[str, int] = {"md5": 32, "sha1": 40, "sha256": 64}


def refang_text(text: str) -> str:
    """Convert common SOC defanged notation back into canonical form for validation."""
    result = text
    result = re.sub(r"(?i)\bhxxps://", "https://", result)
    result = re.sub(r"(?i)\bhxxp://", "http://", result)
    result = re.sub(r"(?i)\bhxxps\[:\]//", "https://", result)
    result = re.sub(r"(?i)\bhxxp\[:\]//", "http://", result)
    result = result.replace("[:]", ":")
    result = result.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    return result


def defang_ioc(ioc_type: IOCType, value: str) -> str:
    """Produce a non-clickable defanged representation safe for SOC reports and UI."""
    canonical = refang_text(value.strip())
    if ioc_type in {"md5", "sha1", "sha256"}:
        return canonical.lower()
    if ioc_type == "url":
        defanged = re.sub(r"(?i)^https://", "hxxps://", canonical)
        defanged = re.sub(r"(?i)^http://", "hxxp://", defanged)
        parts = urlsplit(canonical)
        if parts.hostname:
            safe_host = parts.hostname.replace(".", "[.]")
            defanged = defanged.replace(parts.hostname, safe_host, 1)
        return defanged
    if ioc_type in {"ipv4", "domain"}:
        return canonical.replace(".", "[.]")
    if ioc_type == "ipv6":
        return canonical.replace(":", "[:]")
    return canonical


def classify_ip(ip_str: str) -> IOCScope:
    """Classify an IPv4 or IPv6 address as public, internal, or invalid.

    Unwraps IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1) to prevent SSRF bypasses.
    """
    cleaned = refang_text(ip_str.strip()).strip("[]")
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return "invalid"

    # Unwrap IPv4-mapped IPv6 addresses (::ffff:169.254.169.254, ::ffff:10.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address) and (addr in _CGNAT_NET or addr in _METADATA_NET):
        return "internal"

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        return "internal"

    return "public"


def classify_domain(
    domain: str,
    internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
) -> IOCScope:
    """Classify a domain name as public, internal, or invalid."""
    cleaned = refang_text(domain.strip()).rstrip(".").lower()
    if not cleaned or len(cleaned) > 253 or any(c.isspace() for c in cleaned):
        return "invalid"

    # If the caller passed an IP literal as a domain, classify via IP rules
    if classify_ip(cleaned) != "invalid":
        return "invalid"

    if cleaned == "localhost":
        return "internal"

    labels = cleaned.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        return "invalid"

    # Single-label hostnames (e.g. "dc01", "intranet") are internal corporate hosts
    if len(labels) < 2:
        return "internal"

    normalized_internal = tuple(
        {d.strip().lower().lstrip(".") for d in (*DEFAULT_INTERNAL_DOMAINS, *internal_domains) if d}
    )
    for suffix in normalized_internal:
        if cleaned == suffix or cleaned.endswith(f".{suffix}"):
            return "internal"

    extracted = _TLD_EXTRACTOR(cleaned)
    if not extracted.suffix or not extracted.domain:
        return "invalid"

    return "public"


def classify_url(
    url: str,
    internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
) -> IOCScope:
    """Classify a URL as public, internal, or invalid while rejecting dangerous schemes."""
    cleaned = refang_text(url.strip())
    if not cleaned or any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        return "invalid"

    try:
        parsed = urlsplit(cleaned)
    except ValueError:
        return "invalid"

    if parsed.scheme.lower() not in {"http", "https"}:
        return "invalid"

    # Reject userinfo credentials (http://user:pass@host) to avoid parser confusion / SSRF
    if parsed.username is not None or parsed.password is not None:
        return "invalid"

    hostname = parsed.hostname
    if not hostname:
        return "invalid"

    ip_scope = classify_ip(hostname)
    if ip_scope != "invalid":
        return ip_scope

    return classify_domain(hostname, internal_domains=internal_domains)


def validate_public_ioc(
    ioc_type: IOCType,
    value: str,
    *,
    internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
) -> str:
    """Validate that an IOC is well-formed and globally public before external TI lookup.

    Raises PrivateIOCBlockedError for internal/private IOCs and DomainValidationError
    for malformed IOCs.
    """
    canonical = refang_text(value.strip())
    if ioc_type in {"ipv4", "ipv6"}:
        scope = classify_ip(canonical)
        if scope == "internal":
            raise PrivateIOCBlockedError(
                "Blocked private/non-global IP from external lookup: "
                f"{defang_ioc(ioc_type, canonical)}",
                details={"ioc_type": ioc_type},
            )
        if scope == "invalid":
            raise DomainValidationError(f"Invalid IP address for type {ioc_type}")
        addr = ipaddress.ip_address(canonical.strip("[]"))
        if ioc_type == "ipv4" and not isinstance(addr, ipaddress.IPv4Address):
            raise DomainValidationError("Expected IPv4 address")
        if ioc_type == "ipv6" and not isinstance(addr, ipaddress.IPv6Address):
            raise DomainValidationError("Expected IPv6 address")
        return str(addr)

    if ioc_type == "domain":
        scope = classify_domain(canonical, internal_domains=internal_domains)
        if scope == "internal":
            raise PrivateIOCBlockedError(
                "Blocked internal/corporate domain from external lookup",
                details={"ioc_type": ioc_type},
            )
        if scope == "invalid":
            raise DomainValidationError("Invalid public domain name")
        return canonical.rstrip(".").lower()

    if ioc_type == "url":
        scope = classify_url(canonical, internal_domains=internal_domains)
        if scope == "internal":
            raise PrivateIOCBlockedError(
                "Blocked URL pointing to private/internal host from external lookup",
                details={"ioc_type": ioc_type},
            )
        if scope == "invalid":
            raise DomainValidationError("Invalid or unsupported URL")
        return canonical

    if ioc_type in _HASH_LENGTHS:
        expected_len = _HASH_LENGTHS[ioc_type]
        if len(canonical) != expected_len or not _HEX_RE.match(canonical):
            raise DomainValidationError(f"Invalid {ioc_type} hash format")
        return canonical.lower()

    raise DomainValidationError(f"Unsupported IOC type: {ioc_type}")


def validate_outbound_vendor_url(
    url: str,
    *,
    allowed_hosts: frozenset[str],
    require_https: bool = True,
) -> str:
    """Strict SSRF egress guard for outbound HTTP calls to allowlisted TI/NVD APIs.

    Rejects non-HTTPS (by default), embedded credentials, IP literals, localhost,
    private networks, and any host not explicitly present in allowed_hosts.
    """
    cleaned = url.strip()
    if not cleaned or any(ord(ch) < 32 or ch.isspace() for ch in cleaned):
        raise SSRFViolationError("Outbound URL contains invalid control or whitespace characters")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise SSRFViolationError("Malformed outbound URL") from exc

    scheme = parsed.scheme.lower()
    if require_https and scheme != "https":
        raise SSRFViolationError(
            f"Outbound vendor requests must use HTTPS, got: {scheme or 'none'}"
        )
    if scheme not in {"http", "https"}:
        raise SSRFViolationError(f"Disallowed outbound URL scheme: {scheme}")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFViolationError("Outbound URL must not contain embedded user credentials")

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        raise SSRFViolationError("Outbound URL is missing a hostname")

    # Never allow raw IP literals (prevents 169.254.169.254, 127.0.0.1, decimal/IPv6 tricks)
    if classify_ip(hostname) != "invalid":
        raise SSRFViolationError("Raw IP literals are forbidden in outbound vendor URLs")

    normalized_allowlist = {
        host.strip().rstrip(".").lower() for host in allowed_hosts if host.strip()
    }
    if hostname not in normalized_allowlist:
        raise SSRFViolationError(
            f"Outbound host '{hostname}' is not in the permitted vendor allowlist",
            details={"host": hostname},
        )

    return cleaned
