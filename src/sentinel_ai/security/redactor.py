"""Deterministic PII and secret redaction middleware (outbound cloud LLM hygiene)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sentinel_ai.security.ioc_validator import DEFAULT_INTERNAL_DOMAINS, classify_ip

SECRET_PLACEHOLDER = "[SECRET_REDACTED]"  # noqa: S105
SSN_PLACEHOLDER = "[SSN_REDACTED]"

# Permanent scrub patterns: NEVER reversible
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b")),
    ("sk_api_key", re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    ),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")),
    (
        "inline_credential",
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api_key|access_token|auth_token)\s*[:=]\s*['\"]?([^\s,'\";]+)['\"]?"
        ),
    ),
)

_SSN_PATTERN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_PATTERN = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IPV4_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class RedactionMap:
    """Investigation-scoped ephemeral map for reversible internal entities ONLY.

    Never stores scrubbed secrets or SSNs, and must never be exported to external LLMs.
    """

    placeholder_to_value: dict[str, str] = field(default_factory=dict)
    value_to_placeholder: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)

    def register(self, category: str, original_value: str) -> str:
        """Return an existing placeholder or allocate a stable deterministic placeholder."""
        key = f"{category}:{original_value}"
        existing = self.value_to_placeholder.get(key)
        if existing is not None:
            return existing
        next_idx = self.counters.get(category, 0) + 1
        self.counters[category] = next_idx
        placeholder = f"[{category}_{next_idx}]"
        self.value_to_placeholder[key] = placeholder
        self.placeholder_to_value[placeholder] = original_value
        return placeholder

    def restore(self, text: str) -> str:
        """Restore reversible internal placeholders locally for analyst report display."""
        restored = text
        for placeholder, original in self.placeholder_to_value.items():
            restored = restored.replace(placeholder, original)
        return restored


@dataclass(frozen=True)
class RedactionResult:
    """Outcome of redacting text or a structured mapping."""

    redacted: Any
    redaction_map: RedactionMap
    secrets_scrubbed_count: int
    pii_masked_count: int


class Redactor:
    """Scrubs secrets permanently (always enabled) and masks internal PII/assets reversibly.

    Secret & SSN scrubbing is ALWAYS enforced even when PII masking (`mask_pii`) is disabled.
    Public attacker IOCs (globally routable IPs, external domains, hashes) are preserved
    so downstream LLM correlation retains full threat context.
    """

    def __init__(
        self,
        *,
        internal_domains: tuple[str, ...] = DEFAULT_INTERNAL_DOMAINS,
        enabled: bool = True,
        mask_pii: bool | None = None,
    ) -> None:
        self._mask_pii = enabled if mask_pii is None else mask_pii
        suffixes = sorted(
            {d.strip().lower().lstrip(".") for d in internal_domains if d.strip()},
            key=len,
            reverse=True,
        )
        if suffixes:
            escaped = "|".join(re.escape(s) for s in suffixes)
            self._internal_host_pattern: re.Pattern[str] | None = re.compile(
                rf"(?i)\b[a-z0-9](?:[a-z0-9\-]{{0,61}}[a-z0-9])?(?:\.[a-z0-9\-]+)*\.(?:{escaped})\b"
            )
        else:
            self._internal_host_pattern = None

    @property
    def mask_pii_enabled(self) -> bool:
        """Whether reversible PII / internal hostname / internal IP masking is enabled."""
        return self._mask_pii

    @staticmethod
    def scrub_secrets_only(text: str) -> tuple[str, int]:
        """Permanently scrub secrets and SSNs from text (always irreversible)."""
        if not text:
            return text, 0

        secrets_count = 0
        current = text

        for name, pattern in _SECRET_PATTERNS:
            if name == "inline_credential":

                def _replace_kv(match: re.Match[str]) -> str:
                    nonlocal secrets_count
                    secrets_count += 1
                    return f"{match.group(1)}={SECRET_PLACEHOLDER}"

                current = pattern.sub(_replace_kv, current)
            else:

                def _replace_secret(_match: re.Match[str]) -> str:
                    nonlocal secrets_count
                    secrets_count += 1
                    return SECRET_PLACEHOLDER

                current = pattern.sub(_replace_secret, current)

        def _replace_ssn(_match: re.Match[str]) -> str:
            nonlocal secrets_count
            secrets_count += 1
            return SSN_PLACEHOLDER

        current = _SSN_PATTERN.sub(_replace_ssn, current)
        return current, secrets_count

    def redact_text(
        self,
        text: str,
        *,
        redaction_map: RedactionMap | None = None,
    ) -> RedactionResult:
        """Always scrub secrets permanently; mask internal PII reversibly when enabled."""
        rmap = redaction_map if redaction_map is not None else RedactionMap()
        if not text:
            return RedactionResult(
                redacted=text,
                redaction_map=rmap,
                secrets_scrubbed_count=0,
                pii_masked_count=0,
            )

        # 1 & 2. Mandatory permanent secret and SSN scrubbing (NEVER disabled)
        current, secrets_count = self.scrub_secrets_only(text)

        if not self._mask_pii:
            return RedactionResult(
                redacted=current,
                redaction_map=rmap,
                secrets_scrubbed_count=secrets_count,
                pii_masked_count=0,
            )

        pii_count = 0

        # 3. Reversible email masking
        def _replace_email(match: re.Match[str]) -> str:
            nonlocal pii_count
            pii_count += 1
            return rmap.register("EMAIL", match.group(0))

        current = _EMAIL_PATTERN.sub(_replace_email, current)

        # 4. Reversible internal hostname masking (preserves external attacker domains)
        if self._internal_host_pattern is not None:

            def _replace_internal_host(match: re.Match[str]) -> str:
                nonlocal pii_count
                pii_count += 1
                return rmap.register("INTERNAL_HOST", match.group(0))

            current = self._internal_host_pattern.sub(_replace_internal_host, current)

        # 5. Reversible internal/RFC1918 IP masking (preserves public attacker IPs)
        def _replace_internal_ip(match: re.Match[str]) -> str:
            nonlocal pii_count
            candidate = match.group(0)
            if classify_ip(candidate) == "internal":
                pii_count += 1
                return rmap.register("INTERNAL_IP", candidate)
            return candidate

        current = _IPV4_PATTERN.sub(_replace_internal_ip, current)

        return RedactionResult(
            redacted=current,
            redaction_map=rmap,
            secrets_scrubbed_count=secrets_count,
            pii_masked_count=pii_count,
        )

    def redact_structure(
        self,
        data: Any,
        *,
        redaction_map: RedactionMap | None = None,
    ) -> RedactionResult:
        """Recursively scrub secrets (always) and mask internal PII (when enabled)."""
        rmap = redaction_map if redaction_map is not None else RedactionMap()

        total_secrets = 0
        total_pii = 0

        def _walk(node: Any) -> Any:
            nonlocal total_secrets, total_pii
            if isinstance(node, str):
                res = self.redact_text(node, redaction_map=rmap)
                total_secrets += res.secrets_scrubbed_count
                total_pii += res.pii_masked_count
                return res.redacted
            if isinstance(node, dict):
                return {k: _walk(v) for k, v in node.items()}
            if isinstance(node, list):
                return [_walk(item) for item in node]
            if isinstance(node, tuple):
                return tuple(_walk(item) for item in node)
            return node

        redacted = _walk(data)
        return RedactionResult(
            redacted=redacted,
            redaction_map=rmap,
            secrets_scrubbed_count=total_secrets,
            pii_masked_count=total_pii,
        )

    @staticmethod
    def contains_unmasked_secret(text: str) -> bool:
        """Return True if any high-confidence secret pattern appears unmasked in output."""
        if _SSN_PATTERN.search(text):
            return True
        for name, pattern in _SECRET_PATTERNS:
            for match in pattern.finditer(text):
                if name == "inline_credential" and match.group(2) == SECRET_PLACEHOLDER:
                    continue
                return True
        return False
