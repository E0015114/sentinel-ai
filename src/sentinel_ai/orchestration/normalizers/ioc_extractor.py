"""Deterministic IOC and CVE extraction, defanging, deduplication, and capping."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from sentinel_ai.domain.schemas.alert import ExtractedIOC, IOCScope, IOCType
from sentinel_ai.security.ioc_validator import (
    DEFAULT_INTERNAL_DOMAINS,
    classify_domain,
    classify_ip,
    classify_url,
    defang_ioc,
    refang_text,
)

# Priority order when enforcing max_public_iocs cap (higher value = higher priority)
_IOC_TYPE_PRIORITY: dict[IOCType, int] = {
    "sha256": 70,
    "sha1": 60,
    "md5": 50,
    "url": 40,
    "domain": 30,
    "ipv4": 20,
    "ipv6": 10,
}

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_URL_RE = re.compile(r"(?i)\b(?:https?|hxxps?)(?:\[:\]|:)//[^\s\"'<>)\]]+")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\{\.\}|\.)){3}\d{1,3}\b")
_IPV6_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])"
)
# Matches normal and defanged hostnames; validated strictly by classify_domain()
_DOMAIN_RE = re.compile(
    r"(?<![/@\w\-])(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(?:\[\.\]|\(\.\)|\{\.\}|\.))+[a-zA-Z]{2,24}\b"
)

# Common executable/document file extensions that occasionally overlap with ICANN TLDs
_FILE_EXTENSION_EXCLUSIONS = frozenset(
    {
        "zip",
        "mov",
        "py",
        "sh",
        "pl",
        "ps",
        "rs",
        "go",
        "so",
        "md",
        "bin",
        "exe",
        "dll",
        "txt",
        "log",
        "json",
        "yml",
        "yaml",
        "xml",
        "csv",
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "bat",
        "cmd",
        "vbs",
        "js",
        "jar",
        "msi",
        "iso",
        "img",
        "tar",
        "gz",
    }
)


@dataclass(frozen=True)
class IOCExtractionOutput:
    """Result of deterministic IOC and CVE extraction over a raw alert."""

    iocs: list[ExtractedIOC]
    cves: list[str]
    ioc_overflow_count: int


def make_ioc_id(ioc_type: IOCType, canonical_value: str) -> str:
    """Compute a deterministic short identifier for evidence citation verification."""
    digest = hashlib.sha256(f"{ioc_type}:{canonical_value}".encode()).hexdigest()[:12]
    return f"ioc_{ioc_type}_{digest}"


def _iter_string_leaves(data: Any, prefix: str = "payload") -> list[tuple[str, str]]:
    leaves: list[tuple[str, str]] = []
    if isinstance(data, str):
        if data.strip():
            leaves.append((prefix, data))
    elif isinstance(data, dict):
        for key, value in data.items():
            leaves.extend(_iter_string_leaves(value, f"{prefix}.{key}"))
    elif isinstance(data, list):
        for idx, item in enumerate(data):
            leaves.extend(_iter_string_leaves(item, f"{prefix}[{idx}]"))
    return leaves


def _extract_from_text(
    field_path: str,
    raw_text: str,
    *,
    internal_domains: tuple[str, ...],
    seen: dict[tuple[IOCType, str], ExtractedIOC],
    cves: set[str],
) -> None:
    # 1. CVEs
    for cve_match in _CVE_RE.findall(raw_text):
        cves.add(cve_match.upper())

    def _record(ioc_type: IOCType, canonical: str, scope: IOCScope) -> None:
        if scope == "invalid":
            return
        key = (ioc_type, canonical)
        if key in seen:
            return
        seen[key] = ExtractedIOC(
            ioc_id=make_ioc_id(ioc_type, canonical),
            ioc_type=ioc_type,
            value=canonical,
            defanged_value=defang_ioc(ioc_type, canonical),
            scope=scope,
            field_source=field_path,
        )

    # 2. URLs (extract before domains/IPs, and also record host inside URL)
    for url_match in _URL_RE.findall(raw_text):
        trimmed = url_match.rstrip(".,;:!?")
        canonical_url = refang_text(trimmed)
        url_scope = classify_url(canonical_url, internal_domains=internal_domains)
        if url_scope != "invalid":
            _record("url", canonical_url, url_scope)
            parsed = urlsplit(canonical_url)
            if parsed.hostname:
                ip_scope = classify_ip(parsed.hostname)
                if ip_scope != "invalid":
                    ip_type: IOCType = "ipv6" if ":" in parsed.hostname else "ipv4"
                    _record(ip_type, parsed.hostname.lower(), ip_scope)
                else:
                    dom_scope = classify_domain(parsed.hostname, internal_domains=internal_domains)
                    _record("domain", parsed.hostname.rstrip(".").lower(), dom_scope)

    # 3. File hashes (longest-first to avoid substring collisions)
    hash_spans: list[tuple[int, int]] = []
    for hash_type, pattern in (
        ("sha256", _SHA256_RE),
        ("sha1", _SHA1_RE),
        ("md5", _MD5_RE),
    ):
        for m in pattern.finditer(raw_text):
            start, end = m.span()
            if any(start >= s and end <= e for s, e in hash_spans):
                continue
            hash_spans.append((start, end))
            _record(hash_type, m.group(0).lower(), "public")  # type: ignore[arg-type]

    # 4. IPv4 addresses
    for ip_match in _IPV4_RE.findall(raw_text):
        canonical_ip = refang_text(ip_match)
        scope = classify_ip(canonical_ip)
        if scope != "invalid":
            _record("ipv4", canonical_ip, scope)

    # 5. IPv6 addresses (avoid matching timestamps like 14:22:10)
    for ip6_match in _IPV6_RE.findall(raw_text):
        if re.fullmatch(r"\d{2}:\d{2}:\d{2}", ip6_match):
            continue
        scope = classify_ip(ip6_match)
        if scope != "invalid":
            _record("ipv6", ip6_match.lower(), scope)

    # 6. Domains (skip email domains and obvious file names)
    scrubbed_no_emails = re.sub(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", " ", raw_text
    )
    scrubbed_no_urls = _URL_RE.sub(" ", scrubbed_no_emails)
    for dom_match in _DOMAIN_RE.findall(scrubbed_no_urls):
        canonical_dom = refang_text(dom_match).rstrip(".").lower()
        tld = canonical_dom.rsplit(".", 1)[-1]
        is_explicit_domain_field = field_path.lower().endswith(("domain", "hostname", "host.name"))
        if tld in _FILE_EXTENSION_EXCLUSIONS and not is_explicit_domain_field:
            continue
        dom_scope = classify_domain(canonical_dom, internal_domains=internal_domains)
        if dom_scope != "invalid":
            _record("domain", canonical_dom, dom_scope)


def extract_iocs_and_cves(
    payload: dict[str, Any],
    *,
    internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
    max_public_iocs: int = 25,
) -> IOCExtractionOutput:
    """Deterministically extract, classify, defang, deduplicate, and cap IOCs + CVEs."""
    seen: dict[tuple[IOCType, str], ExtractedIOC] = {}
    cves: set[str] = set()

    for field_path, text in _iter_string_leaves(payload):
        _extract_from_text(
            field_path,
            text,
            internal_domains=internal_domains,
            seen=seen,
            cves=cves,
        )

    all_iocs = list(seen.values())
    public_iocs = [ioc for ioc in all_iocs if ioc.scope == "public"]
    internal_iocs = [ioc for ioc in all_iocs if ioc.scope == "internal"]

    # Deterministic priority ordering before capping public IOCs
    public_iocs.sort(key=lambda i: (-_IOC_TYPE_PRIORITY[i.ioc_type], i.value))
    overflow_count = max(0, len(public_iocs) - max_public_iocs)
    capped_public = public_iocs[:max_public_iocs]

    internal_iocs.sort(key=lambda i: (-_IOC_TYPE_PRIORITY[i.ioc_type], i.value))
    return IOCExtractionOutput(
        iocs=capped_public + internal_iocs,
        cves=sorted(cves),
        ioc_overflow_count=overflow_count,
    )
