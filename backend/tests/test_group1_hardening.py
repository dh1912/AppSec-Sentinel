"""Tests for Group 1 hardening fixes: BoundedTTLCache monotonic throttle, private dev-secrets fallback, vuln_scanner helpers, and state cleanup."""

import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import AsyncMock, MagicMock, patch

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

# Ensure stub modules are registered when running in stdlib-only environment.
import test_security_regressions  # noqa: F401,E402

from app.core.config import _get_or_create_dev_secret, _resolve_private_fallback_secrets_path  # noqa: E402
from app.core.throttle import BoundedTTLCache  # noqa: E402
from app.engine.vuln_scanner import VulnScanError, _build_pip_audit_cmd, _finalize_pip_audit_result  # noqa: E402
from conftest import reset_global_test_state  # noqa: E402


class Group1HardeningTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        reset_global_test_state()

    def tearDown(self) -> None:
        reset_global_test_state()

    def test_bounded_ttl_cache_small_monotonic_and_overflow_lru(self) -> None:
        cache = BoundedTTLCache(maxsize=2048, ttl_seconds=30.0)

        # First event shortly after boot (monotonic < 30s) MUST be allowed
        self.assertTrue(cache.allow("198.51.100.1:/login", now=1.25))
        # Repeat inside 30s MUST be throttled
        self.assertFalse(cache.allow("198.51.100.1:/login", now=15.0))
        self.assertFalse(cache.allow("198.51.100.1:/login", now=31.24))
        # After 30s MUST be allowed again
        self.assertTrue(cache.allow("198.51.100.1:/login", now=31.26))

        # Flooding > 2048 unique spoofed keys MUST NOT wipe out a recently recorded key
        fresh_key = "203.0.113.99:/admin"
        self.assertTrue(cache.allow(fresh_key, now=40.0))
        for idx in range(2500):
            # Advance slightly inside the same 30s window
            self.assertTrue(cache.allow(f"192.0.2.{idx % 254}:/probe/{idx}", now=40.001 + idx * 0.0001))

        # Keep fresh_key within the newest 2048 entries by checking a very recent key
        recent_key = "203.0.113.100:/recent"
        self.assertTrue(cache.allow(recent_key, now=41.0))
        for idx in range(100):
            self.assertTrue(cache.allow(f"192.0.2.{idx}:/flood/{idx}", now=41.01 + idx * 0.0001))
        self.assertLessEqual(len(cache), 2048)
        self.assertFalse(cache.allow(recent_key, now=41.5))

    def test_private_dev_secrets_fallback_and_production_fail_closed(self) -> None:
        # Defense-in-depth: _get_or_create_dev_secret refuses to run in production
        with self.assertRaises(RuntimeError):
            _get_or_create_dev_secret("soc_token_secret", app_env="production")

        with tempfile.TemporaryDirectory() as tmpdir:
            xdg_cache = os.path.join(tmpdir, "cache")
            with patch.dict(os.environ, {"XDG_CACHE_HOME": xdg_cache, "SENTINEL_DEV_SECRETS_FILE": ""}, clear=False):
                fallback_path = _resolve_private_fallback_secrets_path()
                self.assertNotEqual(str(fallback_path), "/tmp/sentinel-dev-secrets.json")
                self.assertTrue(str(fallback_path).startswith(xdg_cache))
                dir_mode = os.stat(fallback_path.parent).st_mode & 0o777
                self.assertEqual(dir_mode, 0o700)

                s1 = _get_or_create_dev_secret("soc_token_secret", app_env="development")
                s2 = _get_or_create_dev_secret("soc_token_secret", app_env="development")
                self.assertEqual(s1, s2)

    async def test_security_event_throttle_small_monotonic(self) -> None:
        import app.main as app_main

        added: list[object] = []
        db_mock = MagicMock()
        db_mock.add = added.append
        db_mock.commit = AsyncMock()
        db_ctx = MagicMock(__aenter__=AsyncMock(return_value=db_mock), __aexit__=AsyncMock(return_value=False))

        with (
            patch("app.runtime.AsyncSessionLocal", return_value=db_ctx),
            patch("app.deps.security_events.time.monotonic", side_effect=[0.5, 10.0, 31.0]),
        ):
            for _ in range(3):
                await app_main._record_throttled_security_event(
                    attack_type="BFF-SIGNATURE-FAIL",
                    rule_id="BFF-SIGNATURE-FAIL",
                    rule_name="Chữ ký BFF lỗi",
                    source_ip="172.28.0.14",
                    method="GET",
                    endpoint="/api/v1/snapshot",
                    matched_pattern="bad_sig",
                )
        # Recorded at 0.5s, throttled at 10.0s, recorded again at 31.0s
        self.assertEqual(len(added), 2)

    def test_vuln_scanner_shared_helpers(self) -> None:
        cmd_local = _build_pip_audit_cmd("/tmp/cache", requirements_path=None)
        self.assertIn("--local", cmd_local)
        self.assertNotIn("-r", cmd_local)

        cmd_default_req = _build_pip_audit_cmd("/tmp/cache", requirements_path="requirements.txt")
        self.assertIn("--local", cmd_default_req)

        cmd_custom = _build_pip_audit_cmd("/tmp/cache", requirements_path="/app/custom-req.txt")
        self.assertIn("-r", cmd_custom)
        self.assertIn("/app/custom-req.txt", cmd_custom)

        payload = json.dumps(
            {
                "dependencies": [
                    {
                        "name": "demo",
                        "version": "1.0.0",
                        "vulns": [
                            {
                                "id": "PYSEC-1",
                                "aliases": ["CVE-2026-0001"],
                                "description": "Demo vuln",
                                "fix_versions": ["1.0.1"],
                                "severity": [{"score": 7.5}],
                            }
                        ],
                    }
                ]
            }
        )
        items = _finalize_pip_audit_result(1, payload, "", "2026-12-18T00:00:00+00:00")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0].cve_id, "CVE-2026-0001")

        with self.assertRaises(VulnScanError):
            _finalize_pip_audit_result(2, "", "network error", "2026-12-18T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
