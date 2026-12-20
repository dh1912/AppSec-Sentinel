"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    AuditLogModel,
    BaseSecurityTestCase,
    BlockedIpModel,
    DetectionRuleModel,
    FirewallEnforcer,
    HTTPException,
    HttpSecurityCollectorMiddleware,
    MagicMock,
    _ScalarList,
    app_main,
    asyncio,
    contextlib,
    datetime,
    invalidate_rules_cache,
    json,
    logging,
    patch,
    redis,
    settings,
    time,
    timedelta,
    timezone,
)
import app.runtime as app_runtime  # noqa: E402


class FirewallEnforcerRegressionTests(BaseSecurityTestCase):
    async def test_concurrent_atomic_rate_limit_and_bounded_fallback(self):
        state = {"count": 0}

        async def fake_eval(_script, _numkeys, _key, _now, _cutoff, limit, _member, _ttl):
            if state["count"] >= int(limit):
                return 0
            state["count"] += 1
            return 1

        old_limit = settings.auth_rate_limit_per_min
        old_redis = app_runtime.redis_client
        try:
            settings.auth_rate_limit_per_min = 5
            fake_redis = MagicMock()
            fake_redis.eval = fake_eval
            app_runtime.redis_client = fake_redis

            async def _attempt():
                try:
                    await app_main._enforce_auth_rate_limit("198.51.100.42")
                    return "ok"
                except HTTPException as exc:
                    return f"err:{exc.status_code}"

            results = await asyncio.gather(*[_attempt() for _ in range(9)])
            self.assertEqual(results.count("ok"), 5)
            self.assertEqual(results.count("err:429"), 4)

            # Fallback khi Redis lỗi phải bị giới hạn kích thước map
            app_main.auth_attempts_fallback.clear()
            fake_redis_down = MagicMock()
            fake_redis_down.eval = AsyncMock(side_effect=redis.RedisError("down"))
            app_runtime.redis_client = fake_redis_down
            with patch.object(app_runtime, "MAX_FALLBACK_RATE_BUCKETS", 10):
                for i in range(15):
                    await app_main._enforce_auth_rate_limit(f"203.0.113.{i}")
                self.assertLessEqual(len(app_main.auth_attempts_fallback), 10)
        finally:
            settings.auth_rate_limit_per_min = old_limit
            app_runtime.redis_client = old_redis
            app_main.auth_attempts_fallback.clear()


    async def test_firewall_enforcer_unblock_redis_failure_and_reaper_logging(self):
        redis_mock = MagicMock()
        redis_mock.sismember = AsyncMock(return_value=False)
        redis_mock.exists = AsyncMock(return_value=0)
        redis_mock.sadd = AsyncMock()
        redis_mock.setex = AsyncMock(side_effect=redis.RedisError("Redis down"))
        redis_mock.delete = AsyncMock(side_effect=redis.RedisError("Redis delete failure"))

        existing_block = BlockedIpModel(
            ip="198.51.100.88",
            reason="Test",
            enforcement_status="nginx_conf_synced",
            expires_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        )

        db = MagicMock()
        db.get = AsyncMock(side_effect=lambda model, _key: existing_block if model is BlockedIpModel else None)
        db.add = MagicMock()
        db.delete = AsyncMock()
        db.commit = AsyncMock()
        db.execute = AsyncMock(side_effect=lambda *_args, **_kwargs: _ScalarList([existing_block]))

        enforcer = FirewallEnforcer(redis_mock)
        old_blocklist_path = settings.nginx_blocklist_path
        old_iptables = settings.enable_iptables
        try:
            settings.nginx_blocklist_path = "/dev/null/cannot_write/blocked_ips.conf"
            settings.enable_iptables = False
            blocked, note, status = await enforcer.block_ip(
                db=db,
                ip="198.51.100.88",
                reason="Test failure rollback",
                layer="Firewall iptables",
                ttl_seconds=600,
            )
            self.assertFalse(blocked)
            self.assertEqual(status, "block_failed")
            self.assertIsNotNone(note)
            db.add.assert_not_called()

            # Khi Redis delete lỗi trong unblock_ip, không được trả về ok=True
            unblock_ok, unblock_status, unblock_note = await enforcer.unblock_ip(db=db, ip="198.51.100.88")
            self.assertFalse(unblock_ok)
            self.assertEqual(unblock_status, "unblock_redis_failed")
            self.assertIsNotNone(unblock_note)
            self.assertEqual(existing_block.enforcement_status, "unblock_redis_failed")

            # Khi Redis delete lỗi trong reap_expired_blocks, phải ghi log và giữ lại DB row để retry
            with self.assertLogs("appsec.enforcer", level=logging.ERROR) as cm:
                reaped = await enforcer.reap_expired_blocks(db)
            self.assertEqual(reaped, 0)
            self.assertTrue(any("Redis delete failed" in line for line in cm.output))
            db.delete.assert_not_called()
        finally:
            settings.nginx_blocklist_path = old_blocklist_path
            settings.enable_iptables = old_iptables


    async def test_stage4_whitelist_neg_cache_detect_only_rate_fim_failover_audit_throttle_and_body_413(self):
        # 1. Negative whitelist cache: 100 lượt kiểm tra cùng 1 IP không whitelist chỉ query DB đúng 1 lần
        wl_set: set[str] = set()
        neg_cache: dict[str, float] = {}
        db_wl_queries = 0

        class StatefulWhitelistRedis:
            async def sismember(self, _key, member):
                return member in wl_set

            async def exists(self, key):
                exp = neg_cache.get(key)
                if exp is not None and exp > time.time():
                    return 1
                neg_cache.pop(key, None)
                return 0

            async def sadd(self, _key, member):
                wl_set.add(member)

            async def delete(self, *keys):
                for k in keys:
                    neg_cache.pop(k, None)

            async def setex(self, key, ttl, _val):
                neg_cache[key] = time.time() + ttl

        async def fake_db_get(_model, _ip):
            nonlocal db_wl_queries
            db_wl_queries += 1
            return None

        db_wl = MagicMock()
        db_wl.get = fake_db_get
        enforcer = FirewallEnforcer(StatefulWhitelistRedis())
        for _ in range(100):
            self.assertFalse(await enforcer.is_whitelisted(db_wl, "203.0.113.88"))
        self.assertEqual(db_wl_queries, 1)
        self.assertIn("sentinel:wl_neg:203.0.113.88", neg_cache)

        # 2. detect_only signature ở Pha 1 vẫn chạy Pha 2 rate rules và chỉ kiểm tra whitelist 1 lần/request
        rule_sqli = DetectionRuleModel(
            id="RULE-SQLI-01",
            name="SQLi",
            attack_type="SQLi",
            mechanism="Regex",
            threshold_value=1,
            window_seconds=1,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="detect_only",
        )
        rule_ddos = DetectionRuleModel(
            id="RULE-DDOS-01",
            name="DDoS",
            attack_type="DDoS",
            mechanism="ZSET",
            threshold_value=5,
            window_seconds=10,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        )
        db_mw = MagicMock()
        db_mw.execute = AsyncMock(return_value=_ScalarList([rule_sqli, rule_ddos]))
        db_mw.add = MagicMock()
        db_mw.commit = AsyncMock()
        db_mw_ctx = MagicMock()
        db_mw_ctx.__aenter__ = AsyncMock(return_value=db_mw)
        db_mw_ctx.__aexit__ = AsyncMock(return_value=False)

        pipe_mw = MagicMock()
        pipe_mw.zremrangebyscore = MagicMock()
        pipe_mw.zadd = MagicMock()
        pipe_mw.zcard = MagicMock()
        pipe_mw.expire = MagicMock()
        pipe_mw.execute = AsyncMock(return_value=[0, 1, 9, True])

        redis_mw = MagicMock()
        redis_mw.exists = AsyncMock(return_value=0)
        redis_mw.publish = AsyncMock()
        redis_mw.pipeline = MagicMock(return_value=pipe_mw)

        async def ok_app(_scope, receive, send):
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = HttpSecurityCollectorMiddleware(app=ok_app, redis_client=redis_mw)
        invalidate_rules_cache()
        wl_spy = AsyncMock(return_value=False)
        rate_spy = AsyncMock(return_value=None)
        detect_scope = {
            "type": "http",
            "method": "GET",
            "path": "/search",
            "query_string": b"q=1'%20UNION%20SELECT%201--",
            "scheme": "http",
            "client": ("203.0.113.199", 9001),
            "headers": [],
        }
        with (
            patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_mw_ctx),
            patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", wl_spy),
            patch("app.middleware.http_collector.DetectionEngine.inspect_rate_rules", rate_spy),
        ):
            st, _ = await self._call_asgi(mw, detect_scope, [b""])
        self.assertEqual(st, 200)
        self.assertEqual(wl_spy.await_count, 1)
        rate_spy.assert_awaited_once()

        # 3. _BodyTooLargeError khi GET đọc chunk vượt max_body_bytes trong downstream app phải trả 413 sạch (không 500)
        async def greedy_get_app(_scope, receive, send):
            while True:
                msg = await receive()
                if not msg.get("more_body", False):
                    break
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"done", "more_body": False})

        mw_large = HttpSecurityCollectorMiddleware(app=greedy_get_app, redis_client=redis_mw)
        old_max_b = settings.max_body_bytes
        try:
            settings.max_body_bytes = 8
            get_large_scope = {
                "type": "http",
                "method": "GET",
                "path": "/api/v1/health",
                "query_string": b"",
                "scheme": "http",
                "client": ("198.51.100.3", 1234),
                "headers": [],
            }
            st_413, body_413 = await self._call_asgi(mw_large, get_large_scope, [b"0123456789ABCDEF"])
            self.assertEqual(st_413, 413)
            self.assertIn("giới hạn", json.loads(body_413.decode("utf-8"))["detail"])
        finally:
            settings.max_body_bytes = old_max_b

        # 4. FIM leader failover: worker-1 mất lock -> dừng observer -> worker-2 tiếp quản
        leader_holder: dict[str, str | None] = {"val": None}
        events_log: list[str] = []

        class FakeFailoverRedis:
            async def set(self, _key, value, nx=False, ex=None):
                if nx and leader_holder["val"] is not None:
                    return False
                leader_holder["val"] = value
                return True

            async def eval(self, script, _numkeys, _key, wid, _ttl=None):
                if "DEL" in script:
                    if leader_holder["val"] == wid:
                        leader_holder["val"] = None
                        return 1
                    return 0
                if leader_holder["val"] == wid:
                    # Simulate lock loss after worker-1 loses leadership externally
                    if wid == "w1":
                        leader_holder["val"] = None
                        return 0
                    return 1
                return 0

        class FakeObserver:
            def __init__(self, wid):
                self.wid = wid

            def stop(self):
                events_log.append(f"stop:{self.wid}")

            def join(self, timeout=None):
                pass

        old_redis_fim = app_runtime.redis_client
        app_runtime.redis_client = FakeFailoverRedis()
        try:
            def fake_start(_paths, _url, baselines=None, fim_token=""):
                wid = leader_holder["val"] or "unknown"
                events_log.append(f"start:{wid}")
                return FakeObserver(wid)

            with patch("app.runtime.start_fim_observer", fake_start):
                t1 = asyncio.create_task(
                    app_main._fim_leader_acquire_loop(
                        "w1", {}, "http://127.0.0.1:8000/api/v1/fim-alert", acquire_interval=0.02, renew_interval=0.01, max_cycles=1
                    )
                )
                await asyncio.sleep(0.03)
                # Once w1's renew returns 0 and releases lock, w2 acquires leadership
                t2 = asyncio.create_task(
                    app_main._fim_leader_acquire_loop(
                        "w2", {}, "http://127.0.0.1:8000/api/v1/fim-alert", acquire_interval=0.01, renew_interval=0.02, max_cycles=2
                    )
                )
                await t1
                await asyncio.sleep(0.04)
                t2.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await t2
            self.assertIn("start:w1", events_log)
            self.assertIn("stop:w1", events_log)
            self.assertIn("start:w2", events_log)
        finally:
            app_runtime.redis_client = old_redis_fim

        # 5. Audit login failure throttling: 5 lần sai trong <10s chỉ ghi 1 row; lần sau hết cửa sổ ghi kèm suppressed_count
        kv: dict[str, str] = {}
        audit_added: list[AuditLogModel] = []

        class ThrottleRedis:
            async def set(self, key, val, nx=False, ex=None):
                if nx and key in kv:
                    return False
                kv[key] = str(val)
                return True

            async def incr(self, key):
                kv[key] = str(int(kv.get(key, "0")) + 1)
                return int(kv[key])

            async def expire(self, _key, _ttl):
                return True

            async def getdel(self, key):
                return kv.pop(key, None)

        db_thr = MagicMock()
        db_thr.add = lambda obj: audit_added.append(obj)
        db_thr.commit = AsyncMock()
        old_r_thr = app_runtime.redis_client
        app_runtime.redis_client = ThrottleRedis()
        try:
            for _ in range(5):
                await app_main._write_throttled_login_failure_audit(
                    db_thr,
                    username="admin",
                    actor_role="admin",
                    action="auth_login",
                    ip_address="203.0.113.7",
                )
            self.assertEqual(len(audit_added), 1)
            # Simulate 10s TTL expiry of throttle key
            kv.pop("sentinel:audit_throttle:login_fail:203.0.113.7:admin", None)
            await app_main._write_throttled_login_failure_audit(
                db_thr,
                username="admin",
                actor_role="admin",
                action="auth_login",
                ip_address="203.0.113.7",
            )
            self.assertEqual(len(audit_added), 2)
            self.assertEqual(json.loads(audit_added[1].details_json)["suppressed_count"], 4)
        finally:
            app_runtime.redis_client = old_r_thr




if __name__ == "__main__":
    unittest.main()
