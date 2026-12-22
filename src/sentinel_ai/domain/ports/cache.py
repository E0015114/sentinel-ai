"""Swappable TTL cache protocol (SQLite in Local Lite, Redis in Scale-Out)."""

from __future__ import annotations

from typing import Any, Protocol, runtime_checkable


@runtime_checkable
class CacheBackend(Protocol):
    """Async key-value TTL cache contract for IOC and CVE enrichment lookups."""

    async def get(self, key: str) -> dict[str, Any] | None:
        """Retrieve a cached JSON-serializable payload if present and unexpired."""
        ...

    async def set(
        self,
        key: str,
        value: dict[str, Any],
        *,
        ttl_seconds: int,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        """Store a JSON-serializable payload with an explicit TTL in seconds."""
        ...

    async def delete(self, key: str) -> None:
        """Delete a cached entry if present."""
        ...

    async def purge_expired(self) -> int:
        """Remove expired entries and return the count purged."""
        ...
