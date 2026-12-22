"""Unit tests for v1 SIEM normalizer adapters and deterministic IOC/CVE extraction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sentinel_ai.domain.exceptions import DomainValidationError, PayloadTooLargeError
from sentinel_ai.domain.schemas import CanonicalAlert, RawAlertEnvelope
from sentinel_ai.orchestration.normalizers import (
    default_normalizer_registry,
    extract_iocs_and_cves,
    normalize_alert,
)

SAMPLES_DIR = Path("knowledge/sample_alerts")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("filename", "expected_source", "expected_public_ip", "expected_cve"),
    [
        ("canonical_c2.json", "canonical", "185.220.101.45", "CVE-2024-3094"),
        ("elastic_ecs_powershell.json", "elastic_ecs", "185.220.101.77", None),
        ("ms_sentinel_brute_force.json", "ms_sentinel", "91.214.124.99", "CVE-2023-23397"),
    ],
)
def test_all_v1_siem_adapters_produce_uniform_canonical_alert(
    filename: str,
    expected_source: str,
    expected_public_ip: str,
    expected_cve: str | None,
) -> None:
    raw_data = json.loads((SAMPLES_DIR / filename).read_text(encoding="utf-8"))
    envelope = RawAlertEnvelope.model_validate(raw_data)

    canonical = normalize_alert(envelope)
    assert isinstance(canonical, CanonicalAlert)
    assert canonical.source_system == expected_source
    assert canonical.title != ""
    assert len(canonical.raw_payload_hash) == 64
    assert canonical.host is not None and canonical.host.hostname is not None
    assert canonical.user is not None and canonical.user.username is not None
    assert canonical.process is not None and canonical.process.name is not None

    public_iocs = [ioc for ioc in canonical.extracted_iocs if ioc.scope == "public"]
    internal_iocs = [ioc for ioc in canonical.extracted_iocs if ioc.scope == "internal"]
    assert any(ioc.value == expected_public_ip for ioc in public_iocs)
    assert len(internal_iocs) >= 1  # RFC1918 / corp.local separated from public scope

    # Defanging check on extracted IPs/URLs
    for ioc in public_iocs:
        if ioc.ioc_type == "ipv4":
            assert "[.]" in ioc.defanged_value
        if ioc.ioc_type == "url":
            assert ioc.defanged_value.startswith(("hxxp://", "hxxps://"))

    # Executable filenames must NOT be misclassified as public domains
    public_domains = {ioc.value for ioc in public_iocs if ioc.ioc_type == "domain"}
    for exe_name in ("powershell.exe", "winword.exe", "rubeus.exe", "stage2.bin", "hashes.txt"):
        assert exe_name not in public_domains

    if expected_cve is not None:
        assert expected_cve in canonical.extracted_cves


@pytest.mark.unit
def test_ioc_extractor_enforces_25_ioc_cap_and_hash_deduplication() -> None:
    sha256_hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    # Generate 35 unique public IPs + 1 SHA256 hash
    many_ips = [f"185.220.101.{i}" for i in range(1, 36)]
    payload = {
        "title": "Port scan + malware hash",
        "ips": many_ips,
        "hash": sha256_hash,
        "internal": "10.0.0.5",
    }

    extracted = extract_iocs_and_cves(payload, max_public_iocs=25)
    public_iocs = [ioc for ioc in extracted.iocs if ioc.scope == "public"]
    internal_iocs = [ioc for ioc in extracted.iocs if ioc.scope == "internal"]

    assert len(public_iocs) == 25
    assert extracted.ioc_overflow_count == 11  # 36 total public - 25 cap
    # Priority check: SHA256 must be preserved ahead of IPs and never double-counted as MD5/SHA1
    assert public_iocs[0].ioc_type == "sha256"
    assert public_iocs[0].value == sha256_hash
    assert not any(ioc.ioc_type in {"md5", "sha1"} for ioc in public_iocs)
    assert any(ioc.value == "10.0.0.5" for ioc in internal_iocs)


@pytest.mark.unit
def test_normalizer_rejects_oversized_payload_and_truncates_long_description() -> None:
    big_envelope = RawAlertEnvelope(
        source_system="canonical",
        external_alert_id="BIG-1",
        payload={"title": "Huge Alert", "blob": "X" * 300_000},
    )
    with pytest.raises(PayloadTooLargeError):
        normalize_alert(big_envelope, max_payload_bytes=262_144)

    long_desc_env = RawAlertEnvelope(
        source_system="canonical",
        external_alert_id="LONG-1",
        payload={"title": "Long Description", "description": "A" * 10_000},
    )
    normalized = normalize_alert(long_desc_env)
    assert len(normalized.description) == 8000
    assert normalized.description_truncated is True

    missing_title = RawAlertEnvelope(
        source_system="canonical",
        external_alert_id="BAD-1",
        payload={"description": "Missing title"},
    )
    with pytest.raises(DomainValidationError):
        normalize_alert(missing_title)

    registry = default_normalizer_registry()
    assert registry.supported_sources == ("canonical", "elastic_ecs", "ms_sentinel")
