"""Unit tests for SlidingWindowRateLimiter."""
from __future__ import annotations

import time

import pytest

from agentpkg.enforcer.rate_limiter import SlidingWindowRateLimiter


class TestSlidingWindowRateLimiterCheck:
    """Tests for SlidingWindowRateLimiter.check()."""

    def test_first_call_allowed(self) -> None:
        """Test that first call is always allowed."""
        limiter = SlidingWindowRateLimiter()
        result = limiter.check("key1", max_calls=10, window_minutes=60)
        assert result is True

    def test_within_limit_allowed(self) -> None:
        """Test that calls within limit are allowed."""
        limiter = SlidingWindowRateLimiter()
        for _ in range(5):
            result = limiter.check("key2", max_calls=10, window_minutes=60)
            assert result is True

    def test_at_limit_rejected(self) -> None:
        """Test that calls at limit are rejected."""
        limiter = SlidingWindowRateLimiter()
        key = "key3"
        max_calls = 3
        for _ in range(max_calls):
            limiter.check(key, max_calls=max_calls, window_minutes=60)
        result = limiter.check(key, max_calls=max_calls, window_minutes=60)
        assert result is False

    def test_exceeds_limit_rejected(self) -> None:
        """Test that calls exceeding limit are rejected."""
        limiter = SlidingWindowRateLimiter()
        key = "key4"
        max_calls = 2
        limiter.check(key, max_calls=max_calls, window_minutes=60)
        limiter.check(key, max_calls=max_calls, window_minutes=60)
        for _ in range(5):
            result = limiter.check(key, max_calls=max_calls, window_minutes=60)
            assert result is False

    def test_different_keys_independent(self) -> None:
        """Test that different keys have independent limits."""
        limiter = SlidingWindowRateLimiter()
        for i in range(3):
            result = limiter.check(f"key-a-{i}", max_calls=1, window_minutes=60)
            assert result is True
        result = limiter.check("key-b", max_calls=1, window_minutes=60)
        assert result is True

    def test_zero_max_calls(self) -> None:
        """Test that zero max_calls rejects all."""
        limiter = SlidingWindowRateLimiter()
        result = limiter.check("key-zero", max_calls=0, window_minutes=60)
        assert result is False


class TestSlidingWindowRateLimiterReset:
    """Tests for SlidingWindowRateLimiter.reset()."""

    def test_reset_clears_bucket(self) -> None:
        """Test that reset clears the rate limit bucket."""
        limiter = SlidingWindowRateLimiter()
        key = "reset-key"
        limiter.check(key, max_calls=2, window_minutes=60)
        limiter.check(key, max_calls=2, window_minutes=60)
        limiter.reset(key)
        result = limiter.check(key, max_calls=2, window_minutes=60)
        assert result is True

    def test_reset_nonexistent_key(self) -> None:
        """Test that resetting a nonexistent key doesn't raise."""
        limiter = SlidingWindowRateLimiter()
        limiter.reset("nonexistent-key")


class TestSlidingWindowRateLimiterGetRemaining:
    """Tests for SlidingWindowRateLimiter.get_remaining()."""

    def test_get_remaining_full_bucket(self) -> None:
        """Test getting remaining calls with full bucket."""
        limiter = SlidingWindowRateLimiter()
        remaining = limiter.get_remaining("full-key", max_calls=10, window_minutes=60)
        assert remaining == 10

    def test_get_remaining_partial(self) -> None:
        """Test getting remaining calls after some calls."""
        limiter = SlidingWindowRateLimiter()
        key = "partial-key"
        limiter.check(key, max_calls=10, window_minutes=60)
        limiter.check(key, max_calls=10, window_minutes=60)
        remaining = limiter.get_remaining(key, max_calls=10, window_minutes=60)
        assert remaining == 8

    def test_get_remaining_empty(self) -> None:
        """Test getting remaining calls when exhausted."""
        limiter = SlidingWindowRateLimiter()
        key = "empty-key"
        limiter.check(key, max_calls=1, window_minutes=60)
        remaining = limiter.get_remaining(key, max_calls=1, window_minutes=60)
        assert remaining == 0

    def test_get_remaining_nonexistent_key(self) -> None:
        """Test getting remaining for nonexistent key."""
        limiter = SlidingWindowRateLimiter()
        remaining = limiter.get_remaining("new-key", max_calls=5, window_minutes=60)
        assert remaining == 5


class TestSlidingWindowRateLimiterConcurrency:
    """Tests for thread safety."""

    def test_concurrent_access(self) -> None:
        """Test that concurrent access works correctly."""
        import threading
        limiter = SlidingWindowRateLimiter()
        results = []
        errors = []

        def worker():
            try:
                for _ in range(100):
                    result = limiter.check("concurrent-key", max_calls=50, window_minutes=60)
                    results.append(result)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        assert len(errors) == 0
        true_count = sum(1 for r in results if r is True)
        assert true_count <= 50


class TestSlidingWindowRateLimiterEdgeCases:
    """Edge case tests."""

    def test_very_small_window(self) -> None:
        """Test with very small time window."""
        limiter = SlidingWindowRateLimiter()
        key = "tiny-window"
        result1 = limiter.check(key, max_calls=1, window_minutes=1)
        result2 = limiter.check(key, max_calls=1, window_minutes=1)
        assert result1 is True
        assert result2 is False

    def test_large_max_calls(self) -> None:
        """Test with very large max_calls."""
        limiter = SlidingWindowRateLimiter()
        for _ in range(1000):
            result = limiter.check("large-key", max_calls=10000, window_minutes=60)
        assert result is True
        remaining = limiter.get_remaining("large-key", max_calls=10000, window_minutes=60)
        assert remaining >= 0

    def test_many_different_keys(self) -> None:
        """Test with many different keys."""
        limiter = SlidingWindowRateLimiter()
        for i in range(100):
            result = limiter.check(f"many-keys-{i}", max_calls=1, window_minutes=60)
            assert result is True
