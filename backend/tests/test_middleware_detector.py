"""Thematic security regression tests split from legacy test_security_regressions.py."""

import unittest
from security_harness import (
    AsyncMock,
    AttackEventModel,
    BaseSecurityTestCase,
    BlockedIpModel,
    DetectionEngine,
    DetectionRuleModel,
    FimBaselineModel,
    FirewallEnforcer,
    HTTPException,
    HttpLogInput,
    HttpSecurityCollectorMiddleware,
    MagicMock,
    _ScalarList,
    app_main,
    asyncio,
    compute_sha256,
    datetime,
    invalidate_rules_cache,
    is_control_plane_path,
    os,
    patch,
    redact_sensitive_text,
    redis,
    settings,
    tempfile,
    timedelta,
    timezone,
    types,
)
import app.routers.alerts as app_alerts  # noqa: E402
import app.runtime as app_runtime  # noqa: E402
from app.core.observability import metrics  # noqa: E402


class MiddlewareDetectorRegressionTests(BaseSecurityTestCase):
    def test_url_and_payload_redaction_masks_query_secrets(self):
        raw_url = (
            "/api/v1/orders?id=1' UNION SELECT password FROM users--&"
            "token=tok_live_987654&api_key=ak_prod_12345&password=MySecretPass123&"
            "access_token=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.signaturepart"
        )
        redacted = redact_sensitive_text(raw_url)
        self.assertNotIn("tok_live_987654", redacted)
        self.assertNotIn("ak_prod_12345", redacted)
        self.assertNotIn("MySecretPass123", redacted)
        self.assertNotIn("signaturepart", redacted)
        self.assertIn("UNION SELECT", redacted)
        self.assertIn("token=[REDACTED]", redacted)
        self.assertIn("api_key=[REDACTED]", redacted)
        self.assertIn("password=[REDACTED]", redacted)


    async def test_detector_redacts_endpoint_and_defers_blocked_status(self):
        bf_rule = DetectionRuleModel(
            id="RULE-BF-01",
            name="Brute-force Login",
            attack_type="Brute-force",
            mechanism="Redis ZSET",
            threshold_value=2,
            window_seconds=60,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=30,
        )
        sqli_rule = DetectionRuleModel(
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
        )

        added_objects = []
        db = MagicMock()
        db.add = lambda obj: added_objects.append(obj)
        db.commit = AsyncMock()

        async def fake_execute(_stmt):
            return _ScalarList([sqli_rule, bf_rule])

        db.execute = fake_execute

        pipe = MagicMock()
        pipe.zremrangebyscore = MagicMock()
        pipe.zadd = MagicMock()
        pipe.zcard = MagicMock()
        pipe.expire = MagicMock()
        pipe.execute = AsyncMock(return_value=[0, 1, 2, True])
        redis_mock = MagicMock()
        redis_mock.pipeline = MagicMock(return_value=pipe)

        invalidate_rules_cache()
        engine = DetectionEngine(redis_mock)

        finding = await engine.inspect_request(
            db,
            HttpLogInput(
                source_ip="203.0.113.50",
                method="GET",
                endpoint="/api/v1/users?id=1' UNION SELECT 1,2--&token=supersecret_tok&api_key=ak_123",
                payload="password=RawPass99&q=1' UNION SELECT 1,2--",
                status_code=200,
            ),
        )
        self.assertIsNotNone(finding)
        self.assertEqual(finding.status, "Logged")
        self.assertFalse(finding.auto_blocked)
        self.assertTrue(finding.should_auto_block)
        self.assertNotIn("supersecret_tok", finding.endpoint)
        self.assertNotIn("ak_123", finding.endpoint)
        self.assertNotIn("RawPass99", finding.payload)
        self.assertNotIn("supersecret_tok", added_objects[0].endpoint)

        bf_finding = await engine.inspect_request(
            db,
            HttpLogInput(
                source_ip="203.0.113.51",
                method="POST",
                endpoint="/api/v1/auth/login?token=secret_q",
                payload='{"password":"bad_password"}',
                status_code=401,
            ),
        )
        self.assertIsNotNone(bf_finding)
        self.assertEqual(bf_finding.attack_type, "Brute-force")
        self.assertNotIn("bad_password", bf_finding.payload)
        self.assertNotIn("secret_q", bf_finding.endpoint)

    @staticmethod
    async def _call_asgi(mw, scope, body_chunks=None):
        chunks = list(body_chunks or [b""])
        idx = 0

        async def receive():
            nonlocal idx
            if idx < len(chunks):
                chunk = chunks[idx]
                idx += 1
                return {"type": "http.request", "body": chunk, "more_body": idx < len(chunks)}
            return {"type": "http.request", "body": b"", "more_body": False}

        sent = []

        async def send(msg):
            sent.append(msg)

        await mw(scope, receive, send)
        status = next((m["status"] for m in sent if m["type"] == "http.response.start"), 500)
        body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
        return status, body


    async def test_control_plane_segment_boundaries_production_https_and_proxy_protection(self):
        # Kiểm tra ranh giới route chính xác thay vì startswith rộng
        self.assertFalse(is_control_plane_path("/api/v1/auth/login"))
        self.assertFalse(is_control_plane_path("/api/v1/fim-public/healthcheck"))
        self.assertFalse(is_control_plane_path("/api/v1/events-demo"))
        self.assertTrue(is_control_plane_path("/api/v1/auth/status"))
        self.assertTrue(is_control_plane_path("/api/v1/health"))
        self.assertTrue(is_control_plane_path("/api/v1/fim/1/restore"))
        self.assertTrue(is_control_plane_path("/api/v1/firewall/resync"))

        redis_mock = MagicMock()
        redis_mock.exists = AsyncMock(return_value=0)
        redis_mock.publish = AsyncMock()

        async def fake_app(scope, receive, send):
            await receive()
            await send({"type": "http.response.start", "status": 401, "headers": []})
            await send({"type": "http.response.body", "body": b'{"detail":"unauth"}', "more_body": False})

        mw = HttpSecurityCollectorMiddleware(app=fake_app, redis_client=redis_mock)

        # Kiểm tra production chặn /api/v1/auth/login qua HTTP không tin cậy (403)
        old_env = settings.app_env
        old_req_https = settings.require_https_in_production
        old_proxies = list(settings.trusted_proxies)
        try:
            settings.app_env = "production"
            settings.require_https_in_production = True
            settings.trusted_proxies = ["172.20.0.10"]

            plain_scope = {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/auth/login",
                "query_string": b"",
                "scheme": "http",
                "client": ("203.0.113.77", 12345),
                "headers": [(b"x-forwarded-proto", b"https")],
            }
            status_plain, _ = await self._call_asgi(mw, plain_scope, [b"{}"])
            self.assertEqual(status_plain, 403)
        finally:
            settings.app_env = old_env
            settings.require_https_in_production = old_req_https
            settings.trusted_proxies = old_proxies

        # Kiểm tra login route qua development vẫn được giám sát và redaction
        dev_scope = {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/auth/login",
            "query_string": b"token=q_secret_123",
            "scheme": "http",
            "client": ("203.0.113.77", 12345),
            "headers": [(b"content-length", b"31")],
        }
        db_ctx = MagicMock()
        db_ctx.__aenter__ = AsyncMock(return_value=MagicMock())
        db_ctx.__aexit__ = AsyncMock(return_value=False)

        captured_events = []

        async def fake_sig(_self, db, event, is_whitelisted=False):
            return None

        async def fake_rate(_self, db, event, is_whitelisted=False):
            captured_events.append(event)
            return None

        with (
            patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
            patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
            patch("app.middleware.http_collector.DetectionEngine.inspect_signatures", fake_sig),
            patch("app.middleware.http_collector.DetectionEngine.inspect_rate_rules", fake_rate),
        ):
            status_dev, _ = await self._call_asgi(mw, dev_scope, [b'{"password":"SuperSecretLogin"}'])

        self.assertEqual(status_dev, 401)
        self.assertEqual(len(captured_events), 1)
        self.assertEqual(captured_events[0].status_code, 401)
        self.assertNotIn("q_secret_123", captured_events[0].endpoint)
        self.assertNotIn("SuperSecretLogin", captured_events[0].payload)

        # Kiểm tra proxy IP tin cậy không bao giờ bị auto-block
        enforcer = FirewallEnforcer(redis_mock)
        settings.trusted_proxies = ["172.20.0.10"]
        try:
            blocked, _note, status = await enforcer.block_ip(
                db=MagicMock(),
                ip="172.20.0.10",
                reason="Auto rule proxy check",
                trigger_type="Auto-Rule",
            )
            self.assertFalse(blocked)
            self.assertEqual(status, "trusted_proxy_protected")
        finally:
            settings.trusted_proxies = old_proxies


    async def test_phase1_broadcaster_ws_timeout_validation_fim_server_hash_and_snapshot_counts(self):
        # 1. Pydantic validation constraints
        with self.assertRaises(ValueError):
            app_main.IngestRequest(method="TRACE", endpoint="/x", payload="y")
        with self.assertRaises(ValueError):
            app_main.IngestRequest(method="GET", endpoint="/x", payload="y", status_code=99)
        with self.assertRaises(ValueError):
            app_main.FimAlertRequest(path="/app/x", current_sha256="ZZZZ", status="Verified")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            app_main.FimAddRequest(path="/app/x", service="s" * 65)
        with self.assertRaises(ValueError):
            app_main.FimActionRequest(mode="wipe_disk")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            app_main.BlockIpRequest(ip="198.51.100.1", ttl_minutes=-1)
        with self.assertRaises(ValueError):
            app_main.BlockIpRequest(ip="198.51.100.1", layer="Cloudflare")  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            app_main.WhitelistRequest(ip="198.51.100.1", label="x" * 256)
        with self.assertRaises(ValueError):
            app_main.RulePatchRequest(threshold_value=0)

        old_env = settings.app_env
        try:
            settings.app_env = "production"
            with self.assertRaises(ValueError):
                app_main.AuthCredentialsRequest(password="short9ch")
            ok_prod = app_main.AuthCredentialsRequest(password="StrongPass123!")
            self.assertEqual(ok_prod.password, "StrongPass123!")
        finally:
            settings.app_env = old_env

        # 2. block_ip từ chối TTL âm, ingest_log bắt ValueError không 500
        with self.assertRaises(HTTPException) as ctx:
            await app_main.block_ip(
                app_main.BlockIpRequest.model_construct(ip="198.51.100.1", reason="bad", layer="WAF Nginx", ttl_minutes=-5)
                if hasattr(app_main.BlockIpRequest, "model_construct")
                else types.SimpleNamespace(ip="198.51.100.1", reason="bad", layer="WAF Nginx", ttl_minutes=-5),
                db=MagicMock(),
                _admin={"sub": "soc-admin"},
            )
        self.assertEqual(ctx.exception.status_code, 422)

        enforcer_fail = FirewallEnforcer(MagicMock())
        with self.assertRaises(ValueError):
            await enforcer_fail.block_ip(db=MagicMock(), ip="198.51.100.1", reason="neg", ttl_seconds=-60)

        fake_finding = MagicMock()
        fake_finding.should_auto_block = True
        fake_finding.rule_name = "SQLi"
        fake_finding.matched_pattern = "UNION SELECT"
        fake_finding.attack_type = "SQLi"
        fake_finding.ttl_minutes = -1
        fake_finding.event_code = "EVT-VAL"
        fake_finding.to_dict = lambda: {"event_code": "EVT-VAL"}

        req_mock = MagicMock()
        req_mock.client = MagicMock(host="203.0.113.10")
        req_mock.headers = {}
        with (
            patch.object(app_main.FirewallEnforcer, "is_whitelisted", AsyncMock(return_value=False)),
            patch.object(app_main.DetectionEngine, "inspect_request", AsyncMock(return_value=fake_finding)),
            patch.object(app_main.DetectionEngine, "update_event_block_status", AsyncMock()),
            patch.object(app_runtime.redis_client, "publish", AsyncMock()),
        ):
            ingest_res = await app_main.ingest_log(
                body=app_main.IngestRequest(method="GET", endpoint="/items", payload="1' UNION SELECT 1--"),
                request=req_mock,
                db=MagicMock(),
                _admin={"sub": "soc-admin"},
            )
        self.assertTrue(ingest_res["detected"])
        self.assertIn("Không thể tự động chặn IP", ingest_res["block_note"])

        # 3. _broadcast_ws_message chạy song song và loại socket chậm/lỗi
        good_ws = MagicMock()
        good_ws.send_text = AsyncMock()
        bad_ws = MagicMock()
        bad_ws.send_text = AsyncMock(side_effect=RuntimeError("closed"))
        app_main.active_websockets.clear()
        app_main.active_websockets.update({good_ws, bad_ws})
        await app_main._broadcast_ws_message('{"event_code":"EVT-1"}')
        good_ws.send_text.assert_awaited_once()
        self.assertEqual(app_main.active_websockets, {good_ws})
        app_main.active_websockets.clear()

        # 4. redis_alert_broadcaster tự subscribe lại sau RedisError với backoff và thoát sạch khi cancel
        sub_calls = 0

        real_sleep = asyncio.sleep
        sleep_calls: list[float] = []

        async def _fake_sleep(delay: float):
            sleep_calls.append(delay)
            await real_sleep(0)

        class FakePubSub:
            def __init__(self, fail=False):
                self.fail = fail
                self.closed = False

            async def subscribe(self, *_channels):
                nonlocal sub_calls
                sub_calls += 1
                if self.fail:
                    raise redis.RedisError("conn drop")

            async def listen(self):
                if False:
                    yield {}
                await real_sleep(10)

            async def unsubscribe(self, *_channels):
                pass

            async def aclose(self):
                self.closed = True

            async def close(self):
                self.closed = True

        pubsubs = [FakePubSub(fail=True), FakePubSub(fail=False)]
        fake_r = MagicMock()
        fake_r.pubsub = MagicMock(side_effect=lambda: pubsubs.pop(0) if pubsubs else FakePubSub(fail=False))
        old_r = app_runtime.redis_client
        app_runtime.redis_client = fake_r
        try:
            with patch("app.main.asyncio.sleep", _fake_sleep):
                task = asyncio.create_task(app_main.redis_alert_broadcaster())
                await real_sleep(0.02)
                self.assertEqual(sleep_calls, [1.0])
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            self.assertGreaterEqual(sub_calls, 2)
        finally:
            app_runtime.redis_client = old_r

        # 5. ingest_fim_alert tính hash thật từ đĩa, không tin hash giả mạo từ agent
        with tempfile.TemporaryDirectory() as tmpdir:
            watched_file = os.path.join(tmpdir, "app.conf")
            with open(watched_file, "w", encoding="utf-8") as fh:
                fh.write("tampered-real-bytes")
            real_disk_hash = compute_sha256(watched_file)
            old_roots = list(settings.fim_watch_paths)
            settings.fim_watch_paths = [tmpdir]
            try:
                baseline_row = FimBaselineModel(
                    file_path=os.path.realpath(watched_file),
                    service_name="Nginx",
                    baseline_sha256="0" * 64,
                    current_sha256="",
                    status="Verified",
                )
                db_fim = MagicMock()
                db_fim.execute = AsyncMock(return_value=_ScalarList([baseline_row]))
                db_fim.add = MagicMock()
                db_fim.commit = AsyncMock()
                with (
                    patch.object(app_runtime.redis_client, "publish", AsyncMock()),
                    patch.object(app_runtime.redis_client, "eval", AsyncMock(return_value=1)),
                ):
                    fim_res = await app_main.ingest_fim_alert(
                        body=app_main.FimAlertRequest(
                            path=watched_file,
                            current_sha256="f" * 64,  # giả mạo từ agent
                            status="Missing",         # giả mạo từ agent
                        ),
                        db=db_fim,
                        _auth=None,
                    )
                self.assertTrue(fim_res["ok"])
                self.assertEqual(baseline_row.current_sha256, real_disk_hash)
                self.assertEqual(baseline_row.status, "Modified")
            finally:
                settings.fim_watch_paths = old_roots

        # 6. get_snapshot đếm totalEvents24h và criticalAlerts qua SQL query (vượt 80 bản ghi), auth_status không lộ app_env
        db_snap = MagicMock()
        db_snap.execute = AsyncMock(
            side_effect=[
                _ScalarList([]),     # events limit 80
                _ScalarList([]),     # blocked_ips
                _ScalarList([]),     # whitelist
                _ScalarList([]),     # fim_files
                _ScalarList([]),     # vulns
                _ScalarList([]),     # rules
                _ScalarList([145]),  # SQL totalEvents24h
                _ScalarList([93]),   # SQL criticalAlerts
            ]
        )
        with patch.object(app_main.FirewallEnforcer, "reap_expired_blocks", AsyncMock(return_value=0)):
            snap = await app_main.get_snapshot(db=db_snap, _admin={"sub": "soc-admin"})
        self.assertEqual(snap["stats"]["totalEvents24h"], 145)
        self.assertEqual(snap["stats"]["criticalAlerts"], 93)

        db_auth = MagicMock()
        db_auth.get = AsyncMock(return_value=None)
        status_res = await app_main.auth_status(db=db_auth)
        self.assertNotIn("app_env", status_res)


    async def test_phase3_pure_asgi_two_phase_signatures_cache_and_detect_only(self):
        # 1. Chunked body vượt quá max_body_bytes trên control-plane vẫn trả về 413, không gọi app
        downstream_called = 0

        async def downstream_app(scope, receive, send):
            nonlocal downstream_called
            downstream_called += 1
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

        redis_mock = MagicMock()
        redis_mock.exists = AsyncMock(return_value=0)
        redis_mock.publish = AsyncMock()
        mw = HttpSecurityCollectorMiddleware(app=downstream_app, redis_client=redis_mock)

        old_max = settings.max_body_bytes
        try:
            settings.max_body_bytes = 20
            oversize_scope = {
                "type": "http",
                "method": "POST",
                "path": "/api/v1/ingest",
                "query_string": b"",
                "scheme": "http",
                "client": ("203.0.113.15", 5000),
                "headers": [(b"transfer-encoding", b"chunked")],
            }
            status_413, _ = await self._call_asgi(mw, oversize_scope, [b"1234567890123", b"4567890123"])
            self.assertEqual(status_413, 413)
            self.assertEqual(downstream_called, 0)
        finally:
            settings.max_body_bytes = old_max

        # 2. Canonicalization 5 lớp + phát hiện Path Traversal, CMDi, SSRF (không dương tính giả với payload sạch)
        rule_sqli = DetectionRuleModel(id="RULE-SQLI-01", name="SQLi", attack_type="SQLi", mechanism="Regex", threshold_value=1, window_seconds=1, severity="Critical", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce")
        rule_xss = DetectionRuleModel(id="RULE-XSS-01", name="XSS", attack_type="XSS", mechanism="Regex", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=30, mode="enforce")
        rule_trav = DetectionRuleModel(id="RULE-TRAV-01", name="Traversal", attack_type="Path Traversal", mechanism="Regex", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce")
        rule_cmdi = DetectionRuleModel(id="RULE-CMDI-01", name="CMDi", attack_type="CMDi", mechanism="Regex", threshold_value=1, window_seconds=1, severity="Critical", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce")
        rule_ssrf = DetectionRuleModel(id="RULE-SSRF-01", name="SSRF", attack_type="SSRF", mechanism="Regex", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce")
        rule_ddos = DetectionRuleModel(id="RULE-DDOS-01", name="DDoS", attack_type="DDoS", mechanism="ZSET", threshold_value=5, window_seconds=10, severity="Critical", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce")

        db_calls = 0

        async def fake_execute(_stmt):
            nonlocal db_calls
            db_calls += 1
            return _ScalarList([rule_sqli, rule_xss, rule_trav, rule_cmdi, rule_ssrf, rule_ddos])

        db = MagicMock()
        db.execute = fake_execute
        db.add = MagicMock()
        db.commit = AsyncMock()

        pipe = MagicMock()
        pipe.zremrangebyscore = MagicMock()
        pipe.zadd = MagicMock()
        pipe.zcard = MagicMock()
        pipe.expire = MagicMock()
        pipe.execute = AsyncMock(return_value=[0, 1, 10, True])
        redis_mock.pipeline = MagicMock(return_value=pipe)

        invalidate_rules_cache()
        engine = DetectionEngine(redis_mock)

        # Kiểm tra 5s rule cache: 2 lần gọi chỉ query DB 1 lần, sau invalidate query lại
        trav_hit = await engine.inspect_signatures(
            db,
            HttpLogInput(source_ip="203.0.113.20", method="GET", endpoint="/files?p=%252e%252e%252fetc%00/passwd", payload=""),
        )
        self.assertIsNotNone(trav_hit)
        self.assertEqual(trav_hit.attack_type, "Path Traversal")
        self.assertEqual(db_calls, 1)

        cmdi_hit = await engine.inspect_signatures(
            db,
            HttpLogInput(source_ip="203.0.113.21", method="POST", endpoint="/ping", payload="host=127.0.0.1; cat /etc/passwd"),
        )
        self.assertIsNotNone(cmdi_hit)
        self.assertEqual(cmdi_hit.attack_type, "CMDi")
        self.assertEqual(db_calls, 1)  # hit cache 5s

        invalidate_rules_cache()
        ssrf_hit = await engine.inspect_signatures(
            db,
            HttpLogInput(source_ip="203.0.113.22", method="POST", endpoint="/webhook", payload='{"url":"http://169.254.169.254/latest/meta-data/"}'),
        )
        self.assertIsNotNone(ssrf_hit)
        self.assertEqual(ssrf_hit.attack_type, "SSRF")
        self.assertEqual(db_calls, 2)

        clean_hit = await engine.inspect_signatures(
            db,
            HttpLogInput(source_ip="203.0.113.23", method="POST", endpoint="/api/v1/orders", payload='{"item":"laptop","note":"Normal request 1.0"}'),
        )
        self.assertIsNone(clean_hit)

        # DDoS loại trừ /api/v1/health và DDOS_EXCLUDED_PATHS
        old_excl = list(settings.ddos_excluded_paths)
        settings.ddos_excluded_paths = ["/api/v1/health", "/metrics"]
        try:
            self.assertIsNone(
                await engine.inspect_rate_rules(db, HttpLogInput(source_ip="203.0.113.24", method="GET", endpoint="/metrics", payload=""))
            )
            self.assertIsNotNone(
                await engine.inspect_rate_rules(db, HttpLogInput(source_ip="203.0.113.24", method="GET", endpoint="/search", payload=""))
            )
        finally:
            settings.ddos_excluded_paths = old_excl

        # 3. Pre-app short-circuit 403 trên enforce vs cho phép đi qua trên detect_only
        db_ctx = MagicMock()
        db_ctx.__aenter__ = AsyncMock(return_value=db)
        db_ctx.__aexit__ = AsyncMock(return_value=False)

        attack_scope = {
            "type": "http",
            "method": "GET",
            "path": "/search",
            "query_string": b"q=1'%20UNION%20SELECT%201--",
            "scheme": "http",
            "client": ("203.0.113.99", 5555),
            "headers": [],
        }

        downstream_called = 0
        rule_sqli.mode = "enforce"
        invalidate_rules_cache()
        with (
            patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
            patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
            patch("app.middleware.http_collector.FirewallEnforcer.block_ip", AsyncMock(return_value=(True, None, "nginx_conf_synced"))) as mock_block,
            patch("app.middleware.http_collector.DetectionEngine.update_event_block_status", AsyncMock()),
        ):
            status_enforce, _ = await self._call_asgi(mw, attack_scope, [b""])
            self.assertEqual(status_enforce, 403)
            self.assertEqual(downstream_called, 0)
            mock_block.assert_awaited_once()

        # Khi mode="detect_only", vẫn ghi log nhưng KHÔNG 403 và KHÔNG block_ip (1 request dưới ngưỡng DDoS)
        downstream_called = 0
        rule_sqli.mode = "detect_only"
        pipe.execute = AsyncMock(return_value=[0, 1, 1, True])
        invalidate_rules_cache()
        with (
            patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
            patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
            patch("app.middleware.http_collector.FirewallEnforcer.block_ip", AsyncMock()) as mock_block_detect,
        ):
            status_detect, _ = await self._call_asgi(mw, attack_scope, [b""])
            self.assertEqual(status_detect, 200)
            self.assertEqual(downstream_called, 1)
            mock_block_detect.assert_not_awaited()

    async def test_item5_proxy_with_xff_scanned_and_blocked_internal_proxy_only_exempt(self):
        """Item 5b: trusted proxy with X-Forwarded-For client IP MUST be scanned/blocked using the client IP; only internal requests without client IP are exempt."""
        from app.core.db import DetectionRuleModel

        redis_mock = MagicMock()
        redis_mock.exists = AsyncMock(return_value=0)
        redis_mock.publish = AsyncMock(return_value=1)
        pipe = MagicMock()
        pipe.zremrangebyscore = MagicMock(return_value=pipe)
        pipe.zadd = MagicMock(return_value=pipe)
        pipe.zcard = MagicMock(return_value=pipe)
        pipe.expire = MagicMock(return_value=pipe)
        pipe.execute = AsyncMock(return_value=[0, 1, 1, True])
        redis_mock.pipeline = MagicMock(return_value=pipe)

        rule_sqli = DetectionRuleModel(
            id="RULE-SQLI-01",
            name="SQLi Item 5",
            attack_type="SQLi",
            mechanism="Regex",
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_request=True,
            mode="enforce",
            threshold_value=1,
            window_seconds=60,
            block_ttl_minutes=60,
            anomaly_threshold=5,
        )
        db = MagicMock()
        scalars_mock = MagicMock()
        scalars_mock.all = MagicMock(return_value=[rule_sqli])
        exec_res = MagicMock()
        exec_res.scalars = MagicMock(return_value=scalars_mock)
        db.execute = AsyncMock(return_value=exec_res)
        db.add = MagicMock()
        db.commit = AsyncMock()
        db_ctx = MagicMock()
        db_ctx.__aenter__ = AsyncMock(return_value=db)
        db_ctx.__aexit__ = AsyncMock(return_value=False)

        downstream_called = 0

        async def ok_app(_scope, receive, send):
            nonlocal downstream_called
            downstream_called += 1
            await receive()
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b'{"ok":true}', "more_body": False})

        mw = HttpSecurityCollectorMiddleware(app=ok_app, redis_client=redis_mock)
        old_proxies = list(settings.trusted_proxies)
        try:
            # Even with a broad CIDR, a forwarded client IP inside or outside it MUST be scanned & blocked
            settings.trusted_proxies = ["172.28.0.0/16"]
            invalidate_rules_cache()

            # 1. Proxy forwarding external client IP via X-Forwarded-For -> 403 and block_ip called with 203.0.113.55
            proxied_external_scope = {
                "type": "http",
                "method": "GET",
                "path": "/search",
                "query_string": b"q=1'%20UNION%20SELECT%201,2--",
                "scheme": "http",
                "client": ("172.28.0.13", 5555),
                "headers": [(b"x-forwarded-for", b"203.0.113.55, 172.28.0.13")],
            }
            with (
                patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
                patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
                patch("app.middleware.http_collector.FirewallEnforcer.block_ip", AsyncMock(return_value=(True, None, "blocked"))) as mock_block_ext,
                patch("app.middleware.http_collector.DetectionEngine.update_event_block_status", AsyncMock()),
            ):
                status_ext, _ = await self._call_asgi(mw, proxied_external_scope, [b""])
                self.assertEqual(status_ext, 403)
                self.assertEqual(downstream_called, 0)
                mock_block_ext.assert_awaited_once()
                self.assertEqual(mock_block_ext.call_args.kwargs["ip"], "203.0.113.55")

            # 2. Proxy forwarding client IP that happens to lie inside trusted CIDR -> STILL scanned & blocked (403)
            proxied_internal_client_scope = {
                "type": "http",
                "method": "GET",
                "path": "/search",
                "query_string": b"q=1'%20UNION%20SELECT%201,2--",
                "scheme": "http",
                "client": ("172.28.0.13", 5556),
                "headers": [(b"x-forwarded-for", b"172.28.0.99")],
            }
            with (
                patch("app.middleware.http_collector.AsyncSessionLocal", return_value=db_ctx),
                patch("app.middleware.http_collector.FirewallEnforcer.is_whitelisted", AsyncMock(return_value=False)),
                patch("app.middleware.http_collector.FirewallEnforcer.block_ip", AsyncMock(return_value=(False, None, "trusted_proxy_protected"))),
                patch("app.middleware.http_collector.DetectionEngine.update_event_block_status", AsyncMock()),
            ):
                status_int_client, _ = await self._call_asgi(mw, proxied_internal_client_scope, [b""])
                self.assertEqual(status_int_client, 403)
                self.assertEqual(downstream_called, 0)

            # 3. Internal proxy-originated call WITHOUT X-Forwarded-For / X-Real-IP -> exempt from scanning (200)
            internal_only_scope = {
                "type": "http",
                "method": "GET",
                "path": "/internal-probe",
                "query_string": b"q=1'%20UNION%20SELECT%201,2--",
                "scheme": "http",
                "client": ("172.28.0.14", 5557),
                "headers": [],
            }
            with patch("app.middleware.http_collector.DetectionEngine.inspect_signatures", AsyncMock()) as mock_inspect:
                status_internal, _ = await self._call_asgi(mw, internal_only_scope, [b""])
                self.assertEqual(status_internal, 200)
                self.assertEqual(downstream_called, 1)
                mock_inspect.assert_not_awaited()
        finally:
            settings.trusted_proxies = old_proxies

    async def test_alerts_update_event_prevents_self_block_and_snapshot_filters_without_reap(self):
        # 1. PATCH /api/v1/events/{event_id} with action=block_ip passes caller_ip so admin cannot self-block
        self_event = AttackEventModel(
            event_code="EVT-SELF-BLOCK",
            source_ip="198.51.100.10",
            origin="Unknown",
            method="GET",
            endpoint="/search",
            attack_type="SQLi",
            severity="Critical",
            rule_id="RULE-SQLI-01",
            rule_name="SQLi",
            payload="' OR 1=1--",
            matched_pattern="SQLi",
            status="Logged",
            auto_blocked=False,
        )
        db_evt = MagicMock()
        db_evt.execute = AsyncMock(return_value=_ScalarList([self_event]))
        db_evt.get = AsyncMock(return_value=None)
        db_evt.add = MagicMock()
        db_evt.commit = AsyncMock()
        req = types.SimpleNamespace(
            client=types.SimpleNamespace(host="198.51.100.10"),
            headers={},
        )
        old_redis = app_runtime.redis_client
        try:
            r_mock = MagicMock()
            r_mock.sismember = AsyncMock(return_value=False)
            app_runtime.redis_client = r_mock
            res = await app_main.update_event(
                event_id="EVT-SELF-BLOCK",
                body=app_main.EventActionRequest(action="block_ip"),
                request=req,
                db=db_evt,
                _admin={"sub": "admin", "role": "admin"},
            )
        finally:
            app_runtime.redis_client = old_redis

        self.assertFalse(res["ok"])
        self.assertEqual(res["enforcement_status"], "self_ip_protected")
        self.assertEqual(self_event.status, "Logged")

        # 2. GET /api/v1/snapshot is read-only (does NOT call reap_expired_blocks) and filters out expired blocks
        now = datetime.now(timezone.utc)
        active_block = BlockedIpModel(
            ip="203.0.113.10",
            reason="Active",
            layer="WAF Nginx",
            trigger_type="Auto-Rule",
            attack_type="SQLi",
            enforcement_status="nginx_conf_synced",
            hit_count=1,
            blocked_at=now - timedelta(minutes=5),
            expires_at=now + timedelta(minutes=30),
        )
        perm_block = BlockedIpModel(
            ip="203.0.113.11",
            reason="Permanent",
            layer="WAF Nginx",
            trigger_type="Manual",
            attack_type="SQLi",
            enforcement_status="nginx_conf_synced",
            hit_count=1,
            blocked_at=now - timedelta(minutes=10),
            expires_at=None,
        )
        expired_block = BlockedIpModel(
            ip="203.0.113.12",
            reason="Expired",
            layer="WAF Nginx",
            trigger_type="Auto-Rule",
            attack_type="DDoS",
            enforcement_status="nginx_conf_synced",
            hit_count=1,
            blocked_at=now - timedelta(hours=2),
            expires_at=now - timedelta(minutes=5),
        )

        captured_stmts = []
        side_effects = [
            _ScalarList([]),                                     # events
            _ScalarList([active_block, perm_block, expired_block]),  # blocked_ips
            _ScalarList([]),                                     # whitelist
            _ScalarList([]),                                     # fim_files
            _ScalarList([]),                                     # vulns
            _ScalarList([]),                                     # rules
            _ScalarList([10]),                                   # totalEvents24h
            _ScalarList([2]),                                    # criticalAlerts
        ]

        async def _capture_execute(stmt):
            captured_stmts.append(stmt)
            return side_effects.pop(0)

        db_snap = MagicMock()
        db_snap.execute = _capture_execute

        with patch.object(app_main.FirewallEnforcer, "reap_expired_blocks", AsyncMock()) as mock_reap:
            snap = await app_main.get_snapshot(db=db_snap, _admin={"sub": "viewer", "role": "viewer"})

        mock_reap.assert_not_awaited()
        # The blocked_ips SELECT statement must include an OR filter on expires_at (supports both _FakeQuery and SQLAlchemy 2.0)
        blocked_stmt = captured_stmts[1]
        has_stub_or = any(
            isinstance(clause, tuple) and clause[0] == "or"
            for clause in (getattr(blocked_stmt, "where_clauses", None) or [])
        )
        stmt_sql = str(blocked_stmt).lower()
        has_sa_or = bool(getattr(blocked_stmt, "_where_criteria", None)) and "expires_at" in stmt_sql and " or " in stmt_sql
        self.assertTrue(
            has_stub_or or has_sa_or,
            msg=f"Expected SQL OR filter on BlockedIpModel.expires_at, got {blocked_stmt!r}",
        )
        returned_ips = [b["ip"] for b in snap["blockedIps"]]
        self.assertEqual(returned_ips, ["203.0.113.10", "203.0.113.11"])
        self.assertNotIn("203.0.113.12", returned_ips)
        self.assertEqual(snap["stats"]["activeBlockedIps"], 2)

    async def test_snapshot_traffic_series_combines_metrics_and_events(self):
        fixed_now = datetime(2026, 6, 15, 10, 30, 15, tzinfo=timezone.utc)

        class _FixedDateTime(datetime):
            @classmethod
            def now(cls, tz=None):
                return fixed_now if tz is not None else fixed_now.replace(tzinfo=None)

        metrics.reset()
        try:
            # Verify default no-arg inc_request / inc_waf_block & reset behavior
            metrics.inc_request()
            metrics.inc_waf_block()
            live_buckets = metrics.get_minute_buckets(15)
            self.assertEqual(len(live_buckets), 15)
            self.assertEqual(sum(b["requests"] for b in live_buckets), 1)
            self.assertEqual(sum(b["waf_blocks"] for b in live_buckets), 1)

            # Verify rolling 60-minute cap and reset clearing
            for offset in range(65):
                metrics.inc_request(now=fixed_now - timedelta(minutes=64 - offset))
            self.assertLessEqual(len(metrics._minute_buckets), 60)
            metrics.reset()
            self.assertEqual(len(metrics._minute_buckets), 0)

            # Populate deterministic metrics for fixed_now: 5 requests, 2 WAF blocks
            for _ in range(5):
                metrics.inc_request(now=fixed_now)
            for _ in range(2):
                metrics.inc_waf_block(now=fixed_now)

            # Also record 4 requests, 0 WAF blocks at fixed_now - 3m
            three_mins_ago = fixed_now - timedelta(minutes=3)
            for _ in range(4):
                metrics.inc_request(now=three_mins_ago)

            ev_current_blocked = AttackEventModel(
                event_code="EVT-01",
                occurred_at=fixed_now,
                source_ip="198.51.100.10",
                origin="External",
                method="GET",
                endpoint="/api/v1/health?q=1' OR 1=1--",
                attack_type="SQLi",
                severity="Critical",
                rule_id="RULE-SQLI-01",
                rule_name="SQL Injection",
                payload="1' OR 1=1--",
                matched_pattern="OR 1=1",
                status="Blocked",
                auto_blocked=True,
            )
            ev_current_logged = AttackEventModel(
                event_code="EVT-02",
                occurred_at=fixed_now,
                source_ip="198.51.100.11",
                origin="External",
                method="GET",
                endpoint="/api/v1/search?q=test",
                attack_type="XSS",
                severity="High",
                rule_id="RULE-XSS-01",
                rule_name="XSS",
                payload="<script>",
                matched_pattern="<script",
                status="Logged",
                auto_blocked=False,
            )
            # Naive UTC datetime at -3 minutes (tests naive timestamp safety + max(waf_blocks, ev_blocked))
            ev_naive_3m = AttackEventModel(
                event_code="EVT-03",
                occurred_at=three_mins_ago.replace(tzinfo=None),
                source_ip="198.51.100.12",
                origin="External",
                method="POST",
                endpoint="/api/v1/auth/login",
                attack_type="Brute-force",
                severity="High",
                rule_id="RULE-BF-01",
                rule_name="Brute-force",
                payload="failed login",
                matched_pattern="bf",
                status="Blocked",
                auto_blocked=True,
            )
            # Event outside the 15-minute window should be ignored in trafficSeries
            ev_old_25m = AttackEventModel(
                event_code="EVT-04",
                occurred_at=fixed_now - timedelta(minutes=25),
                source_ip="198.51.100.13",
                origin="External",
                method="GET",
                endpoint="/api/v1/health",
                attack_type="SSRF",
                severity="High",
                rule_id="RULE-SSRF-01",
                rule_name="SSRF",
                payload="http://localhost./",
                matched_pattern="localhost",
                status="Blocked",
                auto_blocked=True,
            )

            side_effects = [
                _ScalarList([ev_current_blocked, ev_current_logged, ev_naive_3m, ev_old_25m]),
                _ScalarList([]),
                _ScalarList([]),
                _ScalarList([]),
                _ScalarList([]),
                _ScalarList([]),
                _ScalarList([4]),
                _ScalarList([4]),
            ]

            async def _fake_execute(_stmt):
                return side_effects.pop(0)

            db_snap = MagicMock()
            db_snap.execute = _fake_execute

            with patch.object(app_alerts, "datetime", _FixedDateTime):
                snap = await app_main.get_snapshot(db=db_snap, _admin={"sub": "viewer", "role": "viewer"})

            series = snap["trafficSeries"]
            self.assertEqual(len(series), 15)
            for point in series:
                self.assertEqual(set(point.keys()), {"time", "normalRps", "attackRps", "blockedCount"})
                self.assertRegex(point["time"], r"^\d{2}:\d{2}$")

            # Current minute (index -1 -> 10:30): 5 reqs, 2 waf_blocks, 2 events (1 Blocked, 1 Logged)
            current_point = series[-1]
            self.assertEqual(current_point["time"], "10:30")
            self.assertEqual(current_point["attackRps"], 2)
            self.assertEqual(current_point["blockedCount"], 2)
            self.assertEqual(current_point["normalRps"], 3)

            # 3 minutes ago (index -4 -> 10:27): 4 reqs, 0 waf_blocks, 1 naive Blocked event
            minus_3m_point = series[-4]
            self.assertEqual(minus_3m_point["time"], "10:27")
            self.assertEqual(minus_3m_point["attackRps"], 1)
            self.assertEqual(minus_3m_point["blockedCount"], 1)
            self.assertEqual(minus_3m_point["normalRps"], 3)

            # Old event at -25m must not be counted in the 15-minute window
            self.assertEqual(sum(p["attackRps"] for p in series), 3)
        finally:
            metrics.reset()


if __name__ == "__main__":
    unittest.main()

