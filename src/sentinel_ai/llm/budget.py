"""Per-investigation token and wall-clock budget tracker."""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from sentinel_ai.domain.exceptions import LLMBudgetExceededError
from sentinel_ai.domain.schemas.investigation import BudgetUsage


@dataclass
class BudgetTracker:
    """Enforces cumulative token and wall-clock ceilings for one investigation run.

    This tracker is kept strictly inside InvestigationRuntime for pre-call guardrails.
    Individual graph nodes emit ONLY single-call incremental BudgetUsage deltas to
    InvestigationState so the state reducer accumulates each delta exactly once.
    """

    max_tokens: int = 30_000
    max_wall_clock_sec: int = 120
    _started_monotonic: float = field(default_factory=time.monotonic)
    _prompt_tokens: int = 0
    _completion_tokens: int = 0
    _elapsed_ms: int = 0
    _llm_calls: int = 0

    @property
    def total_tokens(self) -> int:
        """Cumulative prompt + completion tokens recorded so far."""
        return self._prompt_tokens + self._completion_tokens

    @property
    def remaining_tokens(self) -> int:
        """Remaining token headroom before the hard ceiling."""
        return max(0, self.max_tokens - self.total_tokens)

    @property
    def wall_clock_elapsed_sec(self) -> float:
        """Seconds elapsed since the investigation started."""
        return max(0.0, time.monotonic() - self._started_monotonic)

    @property
    def remaining_wall_clock_sec(self) -> float:
        """Remaining wall-clock seconds before the investigation timeout."""
        return max(0.0, self.max_wall_clock_sec - self.wall_clock_elapsed_sec)

    def has_headroom(self, *, min_tokens: int = 500, min_seconds: float = 2.0) -> bool:
        """Return True if enough token and wall-clock budget remains for another LLM call."""
        return (
            self.remaining_tokens >= min_tokens
            and self.remaining_wall_clock_sec >= min_seconds
        )

    def check_available(self, *, stage: str) -> None:
        """Raise LLMBudgetExceededError if token or wall-clock limits have been exceeded."""
        if self.total_tokens >= self.max_tokens:
            raise LLMBudgetExceededError(
                f"Investigation token budget exhausted before stage '{stage}' "
                f"({self.total_tokens}/{self.max_tokens} tokens).",
                details={
                    "stage": stage,
                    "total_tokens": self.total_tokens,
                    "max_tokens": self.max_tokens,
                },
            )
        if self.wall_clock_elapsed_sec >= self.max_wall_clock_sec:
            raise LLMBudgetExceededError(
                f"Investigation wall-clock timeout reached before stage '{stage}' "
                f"({self.wall_clock_elapsed_sec:.1f}s/{self.max_wall_clock_sec}s).",
                details={
                    "stage": stage,
                    "elapsed_sec": round(self.wall_clock_elapsed_sec, 2),
                    "max_wall_clock_sec": self.max_wall_clock_sec,
                },
            )

    def record_delta(self, delta: BudgetUsage) -> None:
        """Record a single-call incremental BudgetUsage delta."""
        self._prompt_tokens += delta.prompt_tokens
        self._completion_tokens += delta.completion_tokens
        self._elapsed_ms += delta.elapsed_ms
        self._llm_calls += delta.llm_calls

    def snapshot(self) -> BudgetUsage:
        """Return the current cumulative BudgetUsage tracked for diagnostics."""
        return BudgetUsage(
            prompt_tokens=self._prompt_tokens,
            completion_tokens=self._completion_tokens,
            elapsed_ms=self._elapsed_ms,
            llm_calls=self._llm_calls,
        )
