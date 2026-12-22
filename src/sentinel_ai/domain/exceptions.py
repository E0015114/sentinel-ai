"""Typed domain exception hierarchy for SentinelAI."""

from __future__ import annotations

from typing import Any


class SentinelError(Exception):
    """Base exception for all SentinelAI domain and operational errors."""

    error_code: str = "ERR_SENTINEL_INTERNAL"
    http_status: int = 500

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        http_status: int | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if http_status is not None:
            self.http_status = http_status
        self.details: dict[str, Any] = details or {}


class DomainValidationError(SentinelError):
    """Raised when inbound data violates domain validation rules."""

    error_code = "ERR_VALIDATION"
    http_status = 422


class UnsupportedSourceSystemError(DomainValidationError):
    """Raised when an alert specifies an unsupported SIEM source_system."""

    error_code = "ERR_UNSUPPORTED_SOURCE_SYSTEM"
    http_status = 422


class PayloadTooLargeError(DomainValidationError):
    """Raised when a raw alert payload exceeds the configured byte limit."""

    error_code = "ERR_PAYLOAD_TOO_LARGE"
    http_status = 413


class AuthenticationError(SentinelError):
    """Raised when X-API-Key or MCP authentication fails."""

    error_code = "ERR_AUTHENTICATION"
    http_status = 401


class AuthorizationError(SentinelError):
    """Raised when an authenticated principal lacks required RBAC permissions."""

    error_code = "ERR_AUTHORIZATION"
    http_status = 403


class ResourceNotFoundError(SentinelError):
    """Raised when an alert, investigation, or asset cannot be found."""

    error_code = "ERR_NOT_FOUND"
    http_status = 404


class InvalidStateTransitionError(SentinelError):
    """Raised when an action violates the investigation state machine."""

    error_code = "ERR_INVALID_STATE_TRANSITION"
    http_status = 409


class IdempotencyConflictError(SentinelError):
    """Raised when an Idempotency-Key is reused for a different resource or payload."""

    error_code = "ERR_IDEMPOTENCY_CONFLICT"
    http_status = 409


class ApprovalAlreadyDecidedError(InvalidStateTransitionError):
    """Raised when a duplicate decision targets an already-resolved approval."""

    error_code = "ERR_APPROVAL_ALREADY_DECIDED"
    http_status = 409


class ApprovalInProgressError(InvalidStateTransitionError):
    """Raised when an approval is currently being resumed by an in-flight request."""

    error_code = "ERR_APPROVAL_IN_PROGRESS"
    http_status = 409


class ApprovalGateMismatchError(InvalidStateTransitionError):
    """Raised when a decision endpoint does not match the active approval gate type."""

    error_code = "ERR_APPROVAL_GATE_MISMATCH"
    http_status = 409


class InvestigationTimeoutError(SentinelError):
    """Raised when a request-scoped investigation run or resume exceeds its timeout."""

    error_code = "ERR_INVESTIGATION_TIMEOUT"
    http_status = 504


class SecurityControlError(SentinelError):
    """Base exception for deterministic security guardrail violations."""

    error_code = "ERR_SECURITY_CONTROL"
    http_status = 400


class PrivateIOCBlockedError(SecurityControlError):
    """Raised when an internal/private IOC is blocked from outbound TI lookup."""

    error_code = "ERR_PRIVATE_IOC"
    http_status = 400


class SSRFViolationError(SecurityControlError):
    """Raised when an outbound URL or target violates SSRF egress protections."""

    error_code = "ERR_SSRF_VIOLATION"
    http_status = 400


class SigmaValidationError(DomainValidationError):
    """Raised when a generated or ingested Sigma YAML rule fails safe validation."""

    error_code = "ERR_SIGMA_VALIDATION"
    http_status = 422


class AuditIntegrityError(SecurityControlError):
    """Raised when SHA-256 audit hash-chain verification detects tampering."""

    error_code = "ERR_AUDIT_INTEGRITY"
    http_status = 500


class MCPToolError(SentinelError):
    """Raised when a remote FastMCP tool invocation fails."""

    error_code = "ERR_MCP_TOOL"
    http_status = 502


class CircuitBreakerOpenError(MCPToolError):
    """Raised when an upstream threat-intel provider circuit breaker is open."""

    error_code = "ERR_CIRCUIT_BREAKER_OPEN"
    http_status = 503


class LLMBudgetExceededError(SentinelError):
    """Raised when an investigation exceeds its token or wall-clock compute budget."""

    error_code = "ERR_LLM_BUDGET_EXCEEDED"
    http_status = 429


class LLMProviderUnavailableError(SentinelError):
    """Raised when both primary and fallback LLM providers fail."""

    error_code = "ERR_LLM_UNAVAILABLE"
    http_status = 503


class KnowledgeStoreError(SentinelError):
    """Raised when Qdrant RAG storage, manifest validation, or hybrid search fails."""

    error_code = "ERR_KNOWLEDGE_STORE"
    http_status = 503


class KnowledgeStoreLockError(KnowledgeStoreError):
    """Raised when embedded Qdrant local storage is locked by another process."""

    error_code = "ERR_KNOWLEDGE_STORE_LOCKED"
    http_status = 503


class IngestionError(SentinelError):
    """Raised when knowledge feed fetching, parsing, or ingestion fails."""

    error_code = "ERR_KNOWLEDGE_INGESTION"
    http_status = 500
