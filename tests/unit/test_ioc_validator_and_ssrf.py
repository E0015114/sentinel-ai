"""Positive and negative security tests for IOC validation, defanging, and SSRF guards."""

from __future__ import annotations

import pytest

from sentinel_ai.domain.exceptions import (
    DomainValidationError,
    PrivateIOCBlockedError,
    SSRFViolationError,
)
from sentinel_ai.security.ioc_validator import (
    classify_domain,
    classify_ip,
    classify_url,
    defang_ioc,
    refang_text,
    validate_outbound_vendor_url,
    validate_public_ioc,
)


@pytest.mark.security
@pytest.mark.parametrize(
    "ip_val",
    [
        "185.220.101.45",
        "8.8.8.8",
        "1.1.1.1",
        "91.214.124.99",
        "2606:4700:4700::1111",
    ],
)
def test_classify_ip_allows_global_public_ips(ip_val: str) -> None:
    assert classify_ip(ip_val) == "public"


@pytest.mark.security
@pytest.mark.parametrize(
    "private_ip",
    [
        "10.0.0.1",
        "10.30.12.104",
        "172.16.0.5",
        "172.31.255.254",
        "192.168.1.10",
        "127.0.0.1",
        "127.0.1.1",
        "169.254.169.254",  # AWS/GCP/Azure IMDS metadata endpoint
        "100.64.0.1",  # CGNAT
        "0.0.0.0",
        "224.0.0.1",  # Multicast
        "::1",
        "fe80::1",
        "fc00::1",
        "::ffff:127.0.0.1",  # IPv4-mapped IPv6 loopback SSRF bypass
        "::ffff:169.254.169.254",  # IPv4-mapped IPv6 metadata SSRF bypass
        "::ffff:10.0.0.5",  # IPv4-mapped IPv6 RFC1918
    ],
)
def test_classify_ip_blocks_private_loopback_metadata_and_mapped_ipv6(private_ip: str) -> None:
    assert classify_ip(private_ip) == "internal"
    ioc_type = "ipv6" if ":" in private_ip else "ipv4"
    with pytest.raises(PrivateIOCBlockedError):
        validate_public_ioc(ioc_type, private_ip)  # type: ignore[arg-type]


@pytest.mark.security
def test_domain_classification_positive_and_negative() -> None:
    assert classify_domain("evil-c2.example.com") == "public"
    assert classify_domain("dropper-host[.]net") == "public"

    # Internal / corporate / localhost domains must be blocked
    for internal in (
        "dc01.corp.local",
        "api.internal",
        "printer.lan",
        "localhost",
        "intranet",
        "db.custom.corp",
    ):
        assert (
            classify_domain(internal, internal_domains=("corp.local", "custom.corp")) == "internal"
        )
        with pytest.raises(PrivateIOCBlockedError):
            validate_public_ioc("domain", internal, internal_domains=("corp.local", "custom.corp"))

    # Invalid / filename / malformed domains
    for invalid in ("powershell.exe", "not a domain", "185.220.101.45", "", "bad..domain.com"):
        assert classify_domain(invalid) == "invalid"
        with pytest.raises(DomainValidationError):
            validate_public_ioc("domain", invalid)


@pytest.mark.security
def test_url_classification_and_dangerous_schemes() -> None:
    assert classify_url("https://evil-c2.example.com/beacon") == "public"
    assert classify_url("hxxps://evil-c2[.]example[.]com/stage") == "public"

    # Private/metadata targets blocked as internal
    for internal_url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8000/admin",
        "https://10.10.1.10/login",
        "https://dc01.corp.local/secret",
        "http://[::ffff:127.0.0.1]/",
    ):
        assert classify_url(internal_url) == "internal"
        with pytest.raises(PrivateIOCBlockedError):
            validate_public_ioc("url", internal_url)

    # Disallowed schemes & credential smuggling rejected as invalid
    for bad_url in (
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "ftp://evil.example.com/file",
        "https://user:pass@evil.example.com/path",
        "https://evil.example.com/\r\nX-Injected: true",
    ):
        assert classify_url(bad_url) == "invalid"
        with pytest.raises(DomainValidationError):
            validate_public_ioc("url", bad_url)


@pytest.mark.security
def test_hash_validation_positive_and_negative() -> None:
    md5 = "44d88612fea8a8f36de82e1278abb02f"
    sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert validate_public_ioc("md5", md5.upper()) == md5
    assert validate_public_ioc("sha256", sha256) == sha256

    with pytest.raises(DomainValidationError):
        validate_public_ioc("md5", "not-a-valid-md5")
    with pytest.raises(DomainValidationError):
        validate_public_ioc("sha256", md5)


@pytest.mark.security
def test_ssrf_outbound_vendor_url_guard() -> None:
    allowed = frozenset({"www.virustotal.com", "services.nvd.nist.gov"})

    valid = validate_outbound_vendor_url(
        "https://www.virustotal.com/api/v3/ip_addresses/185.220.101.45",
        allowed_hosts=allowed,
    )
    assert valid.startswith("https://www.virustotal.com/")

    for blocked in (
        "http://www.virustotal.com/api/v3/ip_addresses/1.1.1.1",  # HTTP downgrade
        "https://169.254.169.254/latest/meta-data/",  # Cloud IMDS IP literal
        "https://127.0.0.1:8001/mcp",  # Loopback IP literal
        "https://attacker.com/api",  # Unallowlisted domain
        "https://www.virustotal.com.attacker.com/api",  # Subdomain suffix spoof
        "https://user:pass@www.virustotal.com/api",  # Embedded credentials
        "file:///C:/Windows/win.ini",  # Non-HTTP scheme
        "https://www.virustotal.com/\nHost: evil.com",  # Control character injection
    ):
        with pytest.raises(SSRFViolationError):
            validate_outbound_vendor_url(blocked, allowed_hosts=allowed)


@pytest.mark.unit
def test_defang_and_refang_round_trip() -> None:
    assert defang_ioc("ipv4", "185.220.101.45") == "185[.]220[.]101[.]45"
    assert (
        defang_ioc("url", "https://evil.example.com/a.bin") == "hxxps://evil[.]example[.]com/a.bin"
    )
    assert refang_text("hxxps://evil[.]example[.]com/a.bin") == "https://evil.example.com/a.bin"
