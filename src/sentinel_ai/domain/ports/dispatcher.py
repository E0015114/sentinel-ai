"""Background task dispatcher protocol (Asyncio pool locally, Redis ARQ at scale)."""

from __future__ import annotations

from typing import Protocol, runtime_checkable
from uuid import UUID

from sentinel_ai.domain.schemas.approval import AnalystDecision


@runtime_checkable
class TaskDispatcher(Protocol):
    """Contract for scheduling and resuming asynchronous investigation runs."""

    async def enqueue_investigation(self, investigation_id: UUID) -> None:
        """Schedule a newly queued investigation for graph execution."""
        ...

    async def enqueue_resume(
        self,
        investigation_id: UUID,
        decision: AnalystDecision,
    ) -> None:
        """Schedule resumption of a paused HITL investigation with analyst input."""
        ...

    async def recover_stale_jobs(self) -> int:
        """Re-dispatch or reconcile stale running investigations after a crash."""
        ...
