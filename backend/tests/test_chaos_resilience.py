"""Chaos/resilience tests verifying intermittent Redis and DB failures recover cleanly without NameError or hangs."""

from __future__ import annotations

import hashlib
import time
import types
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi import HTTPException  # noqa: E402
import redis.asyncio as redis  # noqa: E402
from security_harness import BaseSecurityTestCase  # noqa: E402
import app.runtime as app_runtime  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.security import sign_bff_request  # noqa: E402
from app.deps import auth as deps_auth  # noqa: E402
from app.deps import bff as deps_bff  # noqa: E402
from app.deps import security_events as deps_events  # noqa: E402
from app.routers import auth as router_auth  # noqa: E402
from app.routers import ws as router_ws  # noqa: E402


class _FlakyRedis:
    """In-memory fake Redis that toggles between raising RedisError and operating normally."""

    def __init__(self) -> None:
        self.down = False
        self.kv: dict[str, str] = {}

    def _check(self) -> None:
        if self.down:
            raise redis.RedisError("simulated transient redis outage")

    async def set(self, key: str, value: str, nx: bool = False, ex: int | None = None):
        self._check()
        if nx and key in self.kv:
            return None
        self.kv[key] = value
        return True

    async def setex(self, key: str, ttl: int, value: str):
        self._check()
        self.kv[key] = value
        return True

    async def exists(self, key: str) -> int:
        self._check()
        return 1 if key in self.kv else 0

    async def eval(self, script: str, numkeys: int, key: str, *args):
        self._check()
        return self.kv.pop(key, None)


def _sign_bff_headers(method: str, path: str, query: str, body: bytes, user: str, role: str, nonce: str, ver: int = 1) -> dict[str, str]:
    ts = int(time.time())
    body_sha = hashlib.sha256(body).hexdigest()
    key_id = settings.bff_key_id
    path_with_query = f"{path}?{query}" if query else path
    sig = sign_bff_request(
        service_token=settings.bff_service_token,
        method=method,
        path_with_query=path_with_query,
        body_sha256_hex=body_sha,
        timestamp=ts,
        nonce=nonce,
        acting_user=user,
        acting_role=role,
        key_id=key_id,
        acting_ver=ver,
    )
    return {
        "key_id": key_id,
        "timestamp": str(ts),
        "nonce": nonce,
        "signature": sig,
        "user": user,
        "role": role,
        "ver": str(ver),
        "body_sha": body_sha,
    }


class _FakeChaosDB:
    def __init__(self, users: dict):
        self.users = users

    async def get(self, _model, key):
        return self.users.get(key)


class ChaosResilienceTests(BaseSecurityTestCase):
    async def test_redis_flapping_bff_nonce_fails_closed_then_recovers(self) -> None:
        flaky = _FlakyRedis()
        old_redis = app_runtime.redis_client
        old_bff_token = settings.bff_service_token
        settings.bff_service_token = "chaos_bff_service_token_at_least_32_characters_long"
        app_runtime.redis_client = flaky
        fake_db = _FakeChaosDB({"alice": types.SimpleNamespace(username="alice", role="viewer", token_version=1)})
        try:
            body = b""
            method = "GET"
            path = "/api/v1/snapshot"
            req = MagicMock()
            req.state = types.SimpleNamespace(raw_body_sha256=hashlib.sha256(body).hexdigest())
            req.body = AsyncMock(return_value=body)

            # Outage -> fail-closed HTTP 503
            flaky.down = True
            h1 = _sign_bff_headers(method, path, "", body, "alice", "viewer", "a" * 32)
            with self.assertRaises(HTTPException) as ctx:
                await deps_bff.verify_bff_headers_and_nonce(
                    request=req,
                    req_method=method,
                    req_path=path,
                    req_query="",
                    peer_ip="127.0.0.1",
                    x_bff_key_id=h1["key_id"],
                    x_bff_timestamp=h1["timestamp"],
                    x_bff_nonce=h1["nonce"],
                    x_bff_signature=h1["signature"],
                    x_acting_user=h1["user"],
                    x_acting_role=h1["role"],
                    x_acting_ver=h1["ver"],
                    allowed_roles=("viewer", "analyst", "admin"),
                    db=fake_db,
                )
            self.assertEqual(ctx.exception.status_code, 503)

            # Recovery -> fresh nonce succeeds; replay is rejected 401
            flaky.down = False
            h2 = _sign_bff_headers(method, path, "", body, "alice", "viewer", "b" * 32)
            claims = await deps_bff.verify_bff_headers_and_nonce(
                request=req,
                req_method=method,
                req_path=path,
                req_query="",
                peer_ip="127.0.0.1",
                x_bff_key_id=h2["key_id"],
                x_bff_timestamp=h2["timestamp"],
                x_bff_nonce=h2["nonce"],
                x_bff_signature=h2["signature"],
                x_acting_user=h2["user"],
                x_acting_role=h2["role"],
                x_acting_ver=h2["ver"],
                allowed_roles=("viewer", "analyst", "admin"),
                db=fake_db,
            )
            self.assertEqual(claims["sub"], "alice")
            with self.assertRaises(HTTPException) as replay_ctx:
                await deps_bff.verify_bff_headers_and_nonce(
                    request=req,
                    req_method=method,
                    req_path=path,
                    req_query="",
                    peer_ip="127.0.0.1",
                    x_bff_key_id=h2["key_id"],
                    x_bff_timestamp=h2["timestamp"],
                    x_bff_nonce=h2["nonce"],
                    x_bff_signature=h2["signature"],
                    x_acting_user=h2["user"],
                    x_acting_role=h2["role"],
                    x_acting_ver=h2["ver"],
                    allowed_roles=("viewer", "analyst", "admin"),
                    db=fake_db,
                )
            self.assertEqual(replay_ctx.exception.status_code, 401)
        finally:
            app_runtime.redis_client = old_redis
            settings.bff_service_token = old_bff_token

    async def test_redis_flapping_ws_ticket_and_blocklist_recover(self) -> None:
        flaky = _FlakyRedis()
        old_redis = app_runtime.redis_client
        old_fail_closed = settings.fail_closed_on_redis_error
        settings.fail_closed_on_redis_error = True
        app_runtime.redis_client = flaky
        admin = {"sub": "admin", "role": "admin"}
        try:
            # 1. WS ticket outage -> memory fallback works one-time
            flaky.down = True
            t_out = await router_auth.create_ws_ticket(_user=admin)
            self.assertTrue(await router_ws._consume_ws_ticket(t_out["ticket"]))
            self.assertFalse(await router_ws._consume_ws_ticket(t_out["ticket"]))

            # 2. Blocklist outage -> fail-closed 503
            with self.assertRaises(HTTPException) as ctx:
                await deps_auth._reject_if_ip_blocked("203.0.113.99")
            self.assertEqual(ctx.exception.status_code, 503)

            # 3. Recovery -> WS ticket uses Redis; blocklist enforces blocked key and lets clean IP through
            flaky.down = False
            t_ok = await router_auth.create_ws_ticket(_user=admin)
            self.assertIn(f"sentinel:wsticket:{t_ok['ticket']}", flaky.kv)
            self.assertTrue(await router_ws._consume_ws_ticket(t_ok["ticket"]))
            self.assertFalse(await router_ws._consume_ws_ticket(t_ok["ticket"]))

            await deps_auth._reject_if_ip_blocked("203.0.113.99")
            flaky.kv["sentinel:blocked:203.0.113.99"] = "1"
            with self.assertRaises(HTTPException) as blk_ctx:
                await deps_auth._reject_if_ip_blocked("203.0.113.99")
            self.assertEqual(blk_ctx.exception.status_code, 403)
        finally:
            app_runtime.redis_client = old_redis
            settings.fail_closed_on_redis_error = old_fail_closed

    async def test_db_flapping_security_event_writer_does_not_crash_then_recovers(self) -> None:
        calls = {"count": 0, "committed": 0}

        class _FlakySession:
            async def __aenter__(self):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise RuntimeError("transient postgres disconnect")
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

            def add(self, obj):
                self._obj = obj

            async def commit(self):
                calls["committed"] += 1

        with patch.object(app_runtime, "AsyncSessionLocal", _FlakySession):
            # First call hits DB failure -> caught and logged without raising
            await deps_events._record_throttled_security_event(
                attack_type="CHAOS-DB",
                rule_id="CHAOS-1",
                rule_name="Chaos DB outage",
                source_ip="198.51.100.1",
                method="POST",
                endpoint="/api/v1/login",
                matched_pattern="test",
            )
            self.assertEqual(calls["count"], 1)
            self.assertEqual(calls["committed"], 0)

            # Second call with distinct endpoint recovers and commits cleanly
            await deps_events._record_throttled_security_event(
                attack_type="CHAOS-DB",
                rule_id="CHAOS-1",
                rule_name="Chaos DB recovery",
                source_ip="198.51.100.2",
                method="POST",
                endpoint="/api/v1/snapshot",
                matched_pattern="test",
            )
            self.assertEqual(calls["count"], 2)
            self.assertEqual(calls["committed"], 1)

    async def test_item9_ttl_reaper_loop_fail_closed_on_redis_error(self) -> None:
        """Item 9: When fail_closed_on_redis_error=True, RedisError skips reap cycle instead of assuming leader."""
        import app.main as app_main

        flaky = _FlakyRedis()
        old_redis = app_runtime.redis_client
        old_fail_closed = settings.fail_closed_on_redis_error
        app_runtime.redis_client = flaky

        reap_mock = AsyncMock(return_value=0)
        retention_mock = AsyncMock(return_value=0)

        class _DummySessionCtx:
            async def __aenter__(self):
                return MagicMock()

            async def __aexit__(self, exc_type, exc, tb):
                return False

        class _DummyEnforcer:
            def __init__(self, _r):
                pass

            reap_expired_blocks = reap_mock

        try:
            with (
                patch.object(app_main, "AsyncSessionLocal", _DummySessionCtx),
                patch.object(app_main, "FirewallEnforcer", _DummyEnforcer),
                patch.object(app_main, "enforce_db_retention", retention_mock),
            ):
                # 1. Production fail-closed: Redis down -> skip reap + log warning
                flaky.down = True
                settings.fail_closed_on_redis_error = True
                with self.assertLogs("appsec.api", level="WARNING") as log_cm:
                    await app_main.ttl_reaper_loop(max_cycles=1, sleep_seconds=0.0)
                self.assertEqual(reap_mock.await_count, 0)
                self.assertEqual(retention_mock.await_count, 0)
                self.assertTrue(any("fail-closed" in msg for msg in log_cm.output))

                # 2. Dev fail-open: Redis down -> local fallback runs reap
                settings.fail_closed_on_redis_error = False
                await app_main.ttl_reaper_loop(max_cycles=1, sleep_seconds=0.0)
                self.assertEqual(reap_mock.await_count, 1)
                self.assertEqual(retention_mock.await_count, 1)

                # 3. Production recovery: Redis up -> leader lock acquired, reaped, and released
                flaky.down = False
                settings.fail_closed_on_redis_error = True
                await app_main.ttl_reaper_loop(max_cycles=1, sleep_seconds=0.0)
                self.assertEqual(reap_mock.await_count, 2)
                self.assertNotIn(app_main.REAPER_LEADER_KEY, flaky.kv)
        finally:
            app_runtime.redis_client = old_redis
            settings.fail_closed_on_redis_error = old_fail_closed
