"""Environment-driven X-API-Key authentication and RBAC provider."""

from __future__ import annotations

import hmac

from sentinel_ai.config.settings import Settings
from sentinel_ai.domain.exceptions import AuthenticationError, AuthorizationError
from sentinel_ai.domain.ports.auth import AuthContext, Role


class ApiKeyAuthProvider:
    """Implements AuthProvider using constant-time comparison against env API keys."""

    def __init__(self, settings: Settings) -> None:
        raw_registry = settings.get_api_key_registry()
        self._entries: tuple[tuple[str, AuthContext], ...] = tuple(
            (
                key,
                AuthContext(
                    principal_id=meta.principal_id,
                    role=Role(meta.role),
                ),
            )
            for key, meta in raw_registry.items()
        )

    async def authenticate(self, api_key: str | None) -> AuthContext:
        """Validate X-API-Key and return AuthContext or raise AuthenticationError."""
        if not api_key or not api_key.strip():
            raise AuthenticationError("Missing X-API-Key header")

        candidate = api_key.strip()
        matched_context: AuthContext | None = None
        for configured_key, context in self._entries:
            if hmac.compare_digest(candidate, configured_key):
                matched_context = context

        if matched_context is None:
            raise AuthenticationError("Invalid API key")

        return matched_context

    def authorize(self, context: AuthContext, allowed_roles: frozenset[Role]) -> None:
        """Verify principal role is permitted or raise AuthorizationError."""
        if context.role not in allowed_roles:
            raise AuthorizationError(
                f"Role '{context.role.value}' is not authorized for this endpoint",
                details={
                    "role": context.role.value,
                    "allowed_roles": sorted(role.value for role in allowed_roles),
                },
            )
