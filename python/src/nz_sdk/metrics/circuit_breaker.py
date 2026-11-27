"""3-attempt consecutive failure circuit breaker for flaky device probes."""

from __future__ import annotations

from collections import defaultdict


class ProbeCircuitBreaker:
    """Short-circuits probes after ``max_attempts`` consecutive failures."""

    def __init__(self, max_attempts: int = 3) -> None:
        self.max_attempts = max_attempts
        self._failures: dict[str, int] = defaultdict(int)

    def is_tripped(self, key: str) -> bool:
        """Return True if probe *key* has reached max consecutive failures."""
        return self._failures[key] >= self.max_attempts

    def record_success(self, key: str) -> None:
        """Reset failure counter for probe *key*."""
        self._failures[key] = 0

    def record_failure(self, key: str) -> int:
        """Increment and return consecutive failure count for probe *key*."""
        self._failures[key] += 1
        return self._failures[key]

    def failure_count(self, key: str) -> int:
        """Return current consecutive failure count for probe *key*."""
        return self._failures[key]

    def reset(self, key: str | None = None) -> None:
        """Reset one key or all keys."""
        if key is None:
            self._failures.clear()
        else:
            self._failures.pop(key, None)
