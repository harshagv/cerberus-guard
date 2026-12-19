"""Rate, concurrency, and total-budget limits so testing never becomes a DoS."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .errors import BudgetExceeded


@dataclass
class _Bucket:
    tokens: float
    updated: float


class RateLimiter:
    def __init__(
        self,
        rate_per_second: float,
        max_concurrency: int,
        total_budget: int,
        max_wait_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.rate = rate_per_second
        self.capacity = max(1.0, rate_per_second)  # burst of at most one second's worth
        self.max_wait = max_wait_seconds
        self.remaining = total_budget
        self._clock, self._sleep = clock, sleep
        self._buckets: dict[str, _Bucket] = {}
        self._lock = threading.Lock()
        self._slots = threading.BoundedSemaphore(max_concurrency)

    def _reserve(self, key: str) -> float:
        """Take a token (possibly going negative) and return how long to wait."""
        with self._lock:
            if self.remaining <= 0:
                raise BudgetExceeded("total request budget for this engagement is exhausted")
            now = self._clock()
            b = self._buckets.setdefault(key, _Bucket(self.capacity, now))
            b.tokens = min(self.capacity, b.tokens + (now - b.updated) * self.rate)
            b.updated = now
            wait = 0.0 if b.tokens >= 1 else (1 - b.tokens) / self.rate
            if wait > self.max_wait:
                raise BudgetExceeded(f"rate limit for {key!r} would require waiting {wait:.1f}s")
            b.tokens -= 1
            self.remaining -= 1
            return wait

    @contextmanager
    def slot(self, key: str) -> Iterator[None]:
        if not self._slots.acquire(timeout=self.max_wait):
            raise BudgetExceeded("concurrency limit reached")
        try:
            wait = self._reserve(key)
            if wait > 0:
                self._sleep(wait)
            yield
        finally:
            self._slots.release()
