"""Authentication and RBAC port contracts."""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field


class Role(StrEnum):
    """SentinelAI RBAC roles enforced identically in Local Lite and Scale-Out."""

    SIEM_INGESTOR = "siem_ingestor"
    SOC_ANALYST = "soc_analyst"
    SOC_LEAD = "soc_lead"
    ADMIN = "admin"


class AuthContext(BaseModel):
    """Authenticated principal identity attached to an API request."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    principal_id: str = Field(min_length=1, max_length=128)
    role: Role


@runtime_checkable
class AuthProvider(Protocol):
    """Port for validating X-API-Key credentials and enforcing RBAC."""

    async def authenticate(self, api_key: str | None) -> AuthContext:
        """Validate credentials and return AuthContext or raise AuthenticationError."""
        ...

    def authorize(self, context: AuthContext, allowed_roles: frozenset[Role]) -> None:
        """Verify principal holds an allowed role or raise AuthorizationError."""
        ...
