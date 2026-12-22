"""Positive and negative tests for safe Sigma YAML validation."""

from __future__ import annotations

import pytest

from sentinel_ai.domain.exceptions import SigmaValidationError
from sentinel_ai.security.sigma_validator import (
    MAX_SIGMA_RULE_BYTES,
    validate_sigma_rule,
    validate_sigma_rule_or_raise,
)

VALID_SIGMA_RULE = """
title: Suspicious Encoded PowerShell Execution
id: 12345678-1234-1234-1234-1234567890ab
status: experimental
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains:
      - ' -enc '
      - ' -EncodedCommand '
  condition: selection
tags:
  - attack.execution
  - attack.t1059.001
"""


@pytest.mark.security
def test_validate_sigma_rule_accepts_valid_rule() -> None:
    result = validate_sigma_rule_or_raise(VALID_SIGMA_RULE)
    assert result.valid is True
    assert result.errors == ()
    assert result.parsed_title == "Suspicious Encoded PowerShell Execution"
    assert "attack.t1059.001" in result.mitre_tags


@pytest.mark.security
def test_validate_sigma_rule_rejects_unsafe_yaml_constructor_tags() -> None:
    exploit_yaml = """
title: !!python/object/apply:os.system ['calc.exe']
logsource:
  product: windows
detection:
  selection:
    EventID: 4688
  condition: selection
"""
    result = validate_sigma_rule(exploit_yaml)
    assert result.valid is False
    assert any("Unsafe YAML" in err for err in result.errors)

    with pytest.raises(SigmaValidationError):
        validate_sigma_rule_or_raise(exploit_yaml)


@pytest.mark.security
def test_validate_sigma_rule_rejects_oversized_and_malformed_rules() -> None:
    oversized = VALID_SIGMA_RULE + "\n# " + ("A" * MAX_SIGMA_RULE_BYTES)
    res_size = validate_sigma_rule(oversized)
    assert res_size.valid is False
    assert any("maximum size" in err for err in res_size.errors)

    missing_fields = """
title: Incomplete Rule
detection:
  condition: selection
"""
    res_missing = validate_sigma_rule(missing_fields)
    assert res_missing.valid is False
    assert any("logsource" in err for err in res_missing.errors)
    assert any("selection" in err for err in res_missing.errors)

    bad_level = """
title: Bad Level Rule
level: super_ultra_extreme
logsource:
  product: linux
detection:
  selection:
    CommandLine|contains: 'curl'
  condition: selection
tags:
  - attack.INVALID TAG!
"""
    res_bad = validate_sigma_rule(bad_level)
    assert res_bad.valid is False
    assert any("level" in err for err in res_bad.errors)
    assert any("ATT&CK tag" in err for err in res_bad.errors)

    assert validate_sigma_rule("- just\n- a\n- list").valid is False
    assert validate_sigma_rule("").valid is False
