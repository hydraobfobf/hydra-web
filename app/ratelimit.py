"""Small in-memory sliding-window rate limiter.

Limits are per process. The service is designed to run as a single
instance (SQLite on a persistent disk), so that is sufficient.
"""

from __future__ import annotations

import threading
import time
from collections import deque


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float):
        if limit < 1 or window_seconds <= 0:
            raise ValueError("limit and window must be positive")
        self._limit = limit
        self._window = window_seconds
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Record an event for ``key`` if it is under the limit."""
        now = time.monotonic()
        with self._lock:
            events = self._events.get(key)
            if events is None:
                events = self._events[key] = deque()

            cutoff = now - self._window
            while events and events[0] <= cutoff:
                events.popleft()

            if len(events) >= self._limit:
                return False

            events.append(now)
            if len(self._events) > 4096:
                self._prune(cutoff)
            return True

    def _prune(self, cutoff: float) -> None:
        stale = [key for key, events in self._events.items() if not events or events[-1] <= cutoff]
        for key in stale:
            del self._events[key]
