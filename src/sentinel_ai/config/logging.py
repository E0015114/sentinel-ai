"""Structured logging setup with deterministic secret scrubbing."""

from __future__ import annotations

import logging
import re
import sys
from collections.abc import Iterable, MutableMapping
from typing import Any, Literal, TextIO

import structlog
from pydantic import SecretStr

REDACTED_MARKER = "[REDACTED]"

_SENSITIVE_KEY_FRAGMENTS: tuple[str, ...] = (
    "api_key",
    "apikey",
    "x-api-key",
    "x_api_key",
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "credential",
    "private_key",
)

# High-confidence credential patterns scrubbed even if logged under benign keys
_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    # AWS access keys
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # Google / Gemini API keys
    re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"),
    # OpenAI / Anthropic / generic sk- keys
    re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}\b"),
    # GitHub personal/fine-grained tokens
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
    # JWT tokens (3 base64url segments)
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    # Authorization Bearer values
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"),
    # PEM private key blocks
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"),
    # Inline key=value secret assignments
    re.compile(
        r"(?i)\b(password|passwd|secret|api_key|access_token|auth_token)\s*[:=]\s*['\"]?([^\s,'\";]+)['\"]?"
    ),
)


def _is_sensitive_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return any(fragment in normalized for fragment in _SENSITIVE_KEY_FRAGMENTS)


def _scrub_string(text: str, known_secrets: tuple[str, ...]) -> str:
    result = text
    for secret in known_secrets:
        if secret and secret in result:
            result = result.replace(secret, REDACTED_MARKER)
    for idx, pattern in enumerate(_SECRET_PATTERNS):
        if idx == len(_SECRET_PATTERNS) - 1:
            result = pattern.sub(lambda m: f"{m.group(1)}={REDACTED_MARKER}", result)
        else:
            result = pattern.sub(REDACTED_MARKER, result)
    return result


def scrub_secrets(value: Any, known_secrets: Iterable[str] = ()) -> Any:
    """Recursively scrub SecretStr objects, sensitive keys, and credential patterns."""
    secrets_tuple = tuple(sorted({s for s in known_secrets if len(s) >= 6}, key=len, reverse=True))
    return _scrub_recursive(value, secrets_tuple)


def _scrub_recursive(value: Any, known_secrets: tuple[str, ...]) -> Any:
    if isinstance(value, SecretStr):
        return REDACTED_MARKER
    if isinstance(value, str):
        return _scrub_string(value, known_secrets)
    if isinstance(value, dict):
        sanitized: dict[Any, Any] = {}
        for k, v in value.items():
            if isinstance(k, str) and _is_sensitive_key(k):
                sanitized[k] = REDACTED_MARKER
            else:
                sanitized[k] = _scrub_recursive(v, known_secrets)
        return sanitized
    if isinstance(value, list):
        return [_scrub_recursive(item, known_secrets) for item in value]
    if isinstance(value, tuple):
        return tuple(_scrub_recursive(item, known_secrets) for item in value)
    return value


class SecretRedactionProcessor:
    """Structlog processor ensuring configured secrets and patterns never enter logs."""

    def __init__(self, known_secrets: Iterable[str] = ()) -> None:
        self._known_secrets: tuple[str, ...] = tuple(
            sorted({s for s in known_secrets if len(s) >= 6}, key=len, reverse=True)
        )

    def __call__(
        self,
        logger: Any,
        method_name: str,
        event_dict: MutableMapping[str, Any],
    ) -> MutableMapping[str, Any]:
        for key in list(event_dict.keys()):
            if _is_sensitive_key(key):
                event_dict[key] = REDACTED_MARKER
            else:
                event_dict[key] = _scrub_recursive(event_dict[key], self._known_secrets)
        return event_dict


def configure_logging(
    *,
    log_level: str = "INFO",
    log_format: Literal["json", "console"] = "json",
    known_secrets: Iterable[str] = (),
    stream: TextIO | None = None,
) -> None:
    """Configure structlog + stdlib logging with UTC ISO timestamps and secret scrubbing."""
    level_int = getattr(logging, log_level.upper(), logging.INFO)
    target_stream: TextIO = stream if stream is not None else sys.stdout
    logging.basicConfig(level=level_int, format="%(message)s", stream=target_stream, force=True)

    renderer: structlog.types.Processor = (
        structlog.processors.JSONRenderer()
        if log_format == "json"
        else structlog.dev.ConsoleRenderer(colors=False)
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            SecretRedactionProcessor(known_secrets=known_secrets),
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            renderer,
        ],
        wrapper_class=structlog.make_filtering_bound_logger(level_int),
        context_class=dict,
        logger_factory=structlog.PrintLoggerFactory(file=target_stream),
        cache_logger_on_first_use=False,
    )


def get_logger(name: str = "sentinel_ai") -> structlog.stdlib.BoundLogger:
    """Return a bound structlog logger."""
    logger: structlog.stdlib.BoundLogger = structlog.get_logger(name)
    return logger
