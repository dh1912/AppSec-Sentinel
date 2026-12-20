"""Stress tests for BoundedTTLCache under high-cardinality key floods."""

from __future__ import annotations

import pathlib
import sys
import time
import unittest

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.core.throttle import BoundedTTLCache  # noqa: E402


class ThrottleStressTests(unittest.TestCase):
    def test_high_cardinality_flood_bounds_size_preserves_fresh_keys_and_latency(self) -> None:
        maxsize = 2048
        ttl = 30.0
        total_keys = 25_000
        cache = BoundedTTLCache(maxsize=maxsize, ttl_seconds=ttl)

        now = 100.0
        t0 = time.perf_counter()
        for i in range(total_keys):
            allowed = cache.allow(f"evt:198.51.100.{i % 256}:k{i}", now=now)
            self.assertTrue(allowed)
            if (i + 1) % 2500 == 0:
                self.assertLessEqual(len(cache), maxsize)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        # Size never exceeds maxsize after 25,000 unique keys.
        self.assertEqual(len(cache), maxsize)

        # Average per-op latency stays tightly bounded (well under 1ms/op in Python).
        avg_op_ms = elapsed_ms / total_keys
        self.assertLess(avg_op_ms, 1.0, f"Average BoundedTTLCache.allow latency too high: {avg_op_ms:.4f}ms")

        # Fresh keys from the latest window remain throttled (proves no dict.clear() reset attack).
        for i in range(total_keys - 500, total_keys):
            self.assertFalse(
                cache.allow(f"evt:198.51.100.{i % 256}:k{i}", now=now + 1.0),
                f"Fresh key k{i} was unexpectedly evicted/reset under flood",
            )

        # Once TTL elapses, expired entries are evicted and keys are permitted again.
        self.assertTrue(cache.allow(f"evt:198.51.100.{(total_keys - 1) % 256}:k{total_keys - 1}", now=now + ttl + 0.1))
        self.assertEqual(len(cache), 1)

    def test_small_monotonic_startup_values_allow_first_event(self) -> None:
        cache = BoundedTTLCache(maxsize=64, ttl_seconds=30.0)
        self.assertTrue(cache.allow("first-event", now=0.5))
        self.assertFalse(cache.allow("first-event", now=10.0))
        self.assertTrue(cache.allow("first-event", now=30.6))


if __name__ == "__main__":
    unittest.main()
