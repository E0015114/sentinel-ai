"""Single-worker in-process event bus for live investigation SSE fan-out.

Scope & Limitation (Phase 6):
- This event bus operates strictly in-process using bounded `asyncio.Queue` instances
  within a single FastAPI / Uvicorn worker (`--workers 1`).
- Multi-worker (`--workers > 1`) or multi-replica deployments cannot share in-process
  queues across processes; Redis Pub/Sub or an external broker is intentionally out of
  scope for Phase 6 (reserved for Scale-Out).
- The persisted SQLite/PostgreSQL `audit_events` table remains strictly authoritative:
  every event published here is already committed with a monotonic `seq_id`, and slow
  consumers recover missed events via `seq_id` gap backfill from the database.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from uuid import UUID

from sentinel_ai.domain.schemas.audit import AuditEventRecord

DEFAULT_SUBSCRIBER_QUEUE_SIZE = 256


class InvestigationEventBus:
    """In-process pub/sub fan-out keyed by investigation UUID (single FastAPI worker)."""

    def __init__(self, *, max_queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE) -> None:
        self._max_queue_size = max(16, max_queue_size)
        self._subscribers: dict[UUID, set[asyncio.Queue[AuditEventRecord | None]]] = {}
        self._closed = False

    @property
    def is_closed(self) -> bool:
        """Return True after shutdown() has been invoked."""
        return self._closed

    @asynccontextmanager
    async def subscribe(
        self,
        investigation_id: UUID,
    ) -> AsyncIterator[asyncio.Queue[AuditEventRecord | None]]:
        """Register a bounded queue for an investigation and guarantee cleanup on exit."""
        queue: asyncio.Queue[AuditEventRecord | None] = asyncio.Queue(
            maxsize=self._max_queue_size
        )
        if self._closed:
            queue.put_nowait(None)
            yield queue
            return

        bucket = self._subscribers.setdefault(investigation_id, set())
        bucket.add(queue)
        try:
            yield queue
        finally:
            bucket.discard(queue)
            if not bucket:
                self._subscribers.pop(investigation_id, None)

    def publish(self, event: AuditEventRecord) -> None:
        """Broadcast a committed AuditEventRecord to all live subscribers for its investigation."""
        if self._closed:
            return
        subscribers = list(self._subscribers.get(event.investigation_id, ()))
        for queue in subscribers:
            if queue.full():
                with suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            with suppress(asyncio.QueueFull):
                queue.put_nowait(event)

    def shutdown(self) -> None:
        """Signal all active SSE subscribers to close cleanly during application shutdown."""
        if self._closed:
            return
        self._closed = True
        for bucket in list(self._subscribers.values()):
            for queue in list(bucket):
                if queue.full():
                    with suppress(asyncio.QueueEmpty):
                        queue.get_nowait()
                with suppress(asyncio.QueueFull):
                    queue.put_nowait(None)

    def subscriber_count(self, investigation_id: UUID | None = None) -> int:
        """Return active subscriber count (overall or for a specific investigation)."""
        if investigation_id is not None:
            return len(self._subscribers.get(investigation_id, ()))
        return sum(len(bucket) for bucket in self._subscribers.values())
