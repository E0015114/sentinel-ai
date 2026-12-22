"""Positive and negative security tests for deterministic PII & secret redaction."""

from __future__ import annotations

import pytest

from sentinel_ai.security.redactor import SECRET_PLACEHOLDER, SSN_PLACEHOLDER, Redactor


@pytest.mark.security
def test_redactor_scrubs_secrets_irreversibly_and_masks_internal_pii_reversibly() -> None:
    redactor = Redactor(internal_domains=("corp.local",))
    raw_text = (
        "Host dc01.corp.local (10.10.1.10) user jdoe@corp.local connected to 185.220.101.45 "
        "and evil-c2.example.com with aws=AKIAIOSFODNN7EXAMPLE "
        "gemini=AIzaSyD1234567890abcdefghijklmnopqrstuv "
        "bearer=Bearer secretTokenValue9988 "
        "password=SuperSecretPass! "
        "ssn=123-45-6789 "
        "hash=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )

    result = redactor.redact_text(raw_text)
    redacted = result.redacted

    # Secrets and SSN must be permanently scrubbed
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "AIzaSyD1234567890abcdefghijklmnopqrstuv" not in redacted
    assert "secretTokenValue9988" not in redacted
    assert "SuperSecretPass!" not in redacted
    assert "123-45-6789" not in redacted
    assert SECRET_PLACEHOLDER in redacted
    assert SSN_PLACEHOLDER in redacted
    assert result.secrets_scrubbed_count >= 5

    # Internal PII / assets must be masked
    assert "dc01.corp.local" not in redacted
    assert "10.10.1.10" not in redacted
    assert "jdoe@corp.local" not in redacted
    assert "[INTERNAL_HOST_1]" in redacted
    assert "[INTERNAL_IP_1]" in redacted
    assert "[EMAIL_1]" in redacted
    assert result.pii_masked_count == 3

    # Public attacker IOCs & hashes MUST remain intact for threat correlation
    assert "185.220.101.45" in redacted
    assert "evil-c2.example.com" in redacted
    assert "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in redacted

    # Restoration recovers internal entities ONLY — NEVER scrubbed secrets!
    restored = result.redaction_map.restore(redacted)
    assert "dc01.corp.local" in restored
    assert "10.10.1.10" in restored
    assert "jdoe@corp.local" in restored
    assert "AKIAIOSFODNN7EXAMPLE" not in restored
    assert "SuperSecretPass!" not in restored
    assert "123-45-6789" not in restored
    assert not Redactor.contains_unmasked_secret(redacted)


@pytest.mark.security
def test_redactor_structure_shares_consistent_placeholders_across_fields() -> None:
    redactor = Redactor(internal_domains=("corp.local",))
    alert_dict = {
        "host": {"hostname": "wks-104.corp.local", "ip": "192.168.50.12"},
        "description": "Traffic from 192.168.50.12 on wks-104.corp.local to 1.1.1.1",
        "notes": ["Repeat contact from 192.168.50.12"],
    }

    result = redactor.redact_structure(alert_dict)
    redacted = result.redacted
    assert redacted["host"]["ip"] == "[INTERNAL_IP_1]"
    assert "[INTERNAL_IP_1]" in redacted["description"]
    assert "[INTERNAL_IP_1]" in redacted["notes"][0]
    assert "1.1.1.1" in redacted["description"]


@pytest.mark.security
def test_contains_unmasked_secret_positive_and_negative() -> None:
    assert Redactor.contains_unmasked_secret("Found AKIAIOSFODNN7EXAMPLE in cmdline") is True
    assert Redactor.contains_unmasked_secret("password=my_plain_password") is True
    assert Redactor.contains_unmasked_secret("password=[SECRET_REDACTED]") is False
    assert Redactor.contains_unmasked_secret("Confirmed C2 IP 185.220.101.45 T1059.001") is False
