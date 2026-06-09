"""Sliding window rate limiter implementation."""
from __future__ import annotations

import time
from collections import deque
from threading import Lock


class SlidingWindowRateLimiter:
    """Token bucket rate limiter using sliding window algorithm."""

    def __init__(self):
        self._buckets: dict[str, deque[float]] = {}
        self._lock = Lock()

    def check(self, key: str, max_calls: int, window_minutes: int) -> bool:
        """Check if a call is allowed under rate limits.

        Uses sliding window: counts calls within the time window,
        removes expired entries (O(1) amortized).
        """
        window_seconds = window_minutes * 60
        now = time.time()
        cutoff = now - window_seconds

        with self._lock:
            if key not in self._buckets:
                self._buckets[key] = deque()

            bucket = self._buckets[key]

            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            if len(bucket) < max_calls:
                bucket.append(now)
                return True
            return False

    def reset(self, key: str) -> None:
        """Reset rate limit for a key."""
        with self._lock:
            if key in self._buckets:
                del self._buckets[key]

    def get_remaining(self, key: str, max_calls: int, window_minutes: int) -> int:
        """Get remaining calls allowed in current window."""
        window_seconds = window_minutes * 60
        now = time.time()
        cutoff = now - window_seconds

        with self._lock:
            if key not in self._buckets:
                return max_calls

            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()

            return max(0, max_calls - len(bucket))
