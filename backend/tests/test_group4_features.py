"""Tests for Group 4 features: alerting, observability, WebAuthn interface, and per-username rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
from unittest.mock import AsyncMock, MagicMock, patch

from security_harness import BaseSecurityTestCase, app_deps, app_main  # noqa: E402
import app.runtime as app_runtime  # noqa: E402
from fastapi import HTTPException  # noqa: E402
import redis.asyncio as redis  # noqa: E402

from app.core.alerting import (  # noqa: E402
    AlertDispatcher,
    AlertNotification,
    AlertingConfig,
    _is_safe_webhook_url,
    escalate_severity,
    sign_webhook_payload,
)
from app.core.observability import (  # noqa: E402
    JsonLogFormatter,
    MetricsRegistry,
    check_component_health,
    new_request_id,
    request_id_var,
)
from app.core.webauthn import (  # noqa: E402
    WebAuthnChallenge,
    WebAuthnCredentialRecord,
    WebAuthnProvider,
    WebAuthnVerificationResult,
)


class Group4FeaturesTests(BaseSecurityTestCase):
    def test_alerting_ssrf_url_validation(self) -> None:
        self.assertTrue(_is_safe_webhook_url("https://hooks.slack.com/services/T0/B0/XX"))
        self.assertFalse(_is_safe_webhook_url("http://hooks.slack.com/services/T0/B0/XX"))
        self.assertFalse(_is_safe_webhook_url("https://127.0.0.1/hook"))
        self.assertFalse(_is_safe_webhook_url("https://localhost/hook"))
        self.assertFalse(_is_safe_webhook_url("https://169.254.169.254/latest/meta-data"))
        self.assertFalse(_is_safe_webhook_url("https://10.0.0.5/hook"))
        self.assertFalse(_is_safe_webhook_url("file:///etc/passwd"))
        self.assertTrue(_is_safe_webhook_url("http://127.0.0.1:9999/hook", allow_private=True))

    def test_alerting_dedup_escalation_and_signature(self) -> None:
        cfg = AlertingConfig(
            webhook_url="https://example.com/sentinel-hook",
            webhook_secret="super-secret-webhook-key",
            min_severity="High",
            dedup_seconds=300.0,
            escalate_after_count=3,
        )
        dispatcher = AlertDispatcher(cfg)
        alert = AlertNotification(
            event_code="EVT-1",
            attack_type="SQLi",
            severity="High",
            source_ip="203.0.113.7",
            endpoint="/api/search",
            rule_id="SQLI-01",
            summary="UNION SELECT attempt",
        )
        self.assertEqual(escalate_severity("High", 1, 3), "High")
        self.assertEqual(escalate_severity("High", 3, 3), "Critical")
        self.assertEqual(escalate_severity("Critical", 5, 3), "Critical")

        should_1, sev_1 = dispatcher.prepare(alert, now=10.0)
        self.assertTrue(should_1)
        self.assertEqual(sev_1, "High")

        should_2, sev_2 = dispatcher.prepare(alert, now=15.0)
        self.assertFalse(should_2)
        self.assertEqual(sev_2, "High")

        # 3rd repeat escalates High -> Critical and bypasses dedup window immediately
        should_3, sev_3 = dispatcher.prepare(alert, now=20.0)
        self.assertTrue(should_3)
        self.assertEqual(sev_3, "Critical")

        # Verify HMAC-SHA256 webhook signature format and correctness
        body = b'{"event_code":"EVT-1"}'
        sig = sign_webhook_payload("super-secret-webhook-key", body)
        expected = hmac.new(b"super-secret-webhook-key", body, hashlib.sha256).hexdigest()
        self.assertEqual(sig, expected)

    def test_alerting_dispatch_signs_webhook(self) -> None:
        cfg = AlertingConfig(
            webhook_url="https://example.com/hook",
            webhook_secret="whsec_test_12345",
            min_severity="Medium",
            dedup_seconds=60.0,
            escalate_after_count=5,
        )
        dispatcher = AlertDispatcher(cfg)
        alert = AlertNotification(
            event_code="EVT-9",
            attack_type="XSS",
            severity="High",
            source_ip="198.51.100.4",
            endpoint="/comment",
            rule_id="XSS-01",
            summary="Script tag detected",
        )
        with patch.object(dispatcher, "_post_json", return_value=True) as post_mock:
            res = dispatcher.dispatch(alert, now=100.0)
        self.assertEqual(res, {"webhook": True})
        call_args = post_mock.call_args
        payload = call_args.args[1]
        headers = call_args.kwargs["headers"]
        expected_sig = sign_webhook_payload("whsec_test_12345", json.dumps(payload).encode("utf-8"))
        self.assertEqual(headers["X-Sentinel-Signature"], expected_sig)

    async def test_alerting_blocks_redirects_dns_rebinding_ipv6_and_handles_timeout(self) -> None:
        import asyncio
        import socket
        import types
        from app.core.alerting import _resolve_and_pin_target

        # IPv6 loopback & IPv4-mapped IPv6 loopback blocked
        self.assertFalse(_is_safe_webhook_url("https://[::1]/hook"))
        self.assertFalse(_is_safe_webhook_url("https://[::ffff:127.0.0.1]/hook"))
        self.assertFalse(_is_safe_webhook_url("https://[::ffff:169.254.169.254]/latest"))

        # Hostname resolving to private IP (DNS rebinding) rejected
        private_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with patch("app.core.alerting.socket.getaddrinfo", return_value=private_addr):
            self.assertIsNone(_resolve_and_pin_target("https://evil.example.com/hook"))

        cfg = AlertingConfig(webhook_url="https://hooks.example.com/alert", min_severity="High")
        dispatcher = AlertDispatcher(cfg)
        public_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        loop = asyncio.get_running_loop()

        # 302 redirect to http://127.0.0.1/ must NOT be followed and returns False
        redirect_client = MagicMock()
        redirect_client.follow_redirects = None
        redirect_client.__aenter__ = AsyncMock(return_value=redirect_client)
        redirect_client.__aexit__ = AsyncMock(return_value=False)
        redirect_client.post = AsyncMock(
            return_value=types.SimpleNamespace(status_code=302, headers={"location": "http://127.0.0.1/"})
        )
        captured_kwargs = {}

        def _make_redirect_client(*args, **kwargs):
            captured_kwargs.update(kwargs)
            return redirect_client

        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=public_addr)),
            patch("app.core.alerting.httpx.AsyncClient", side_effect=_make_redirect_client),
        ):
            ok = await dispatcher._post_json_async("https://hooks.example.com/alert", {"text": "test"})
        self.assertFalse(ok)
        self.assertIs(captured_kwargs.get("follow_redirects"), False)
        self.assertIn("https://93.184.216.34:443/alert", redirect_client.post.call_args.args[0])
        self.assertEqual(redirect_client.post.call_args.kwargs["headers"]["Host"], "hooks.example.com")
        self.assertEqual(redirect_client.post.call_args.kwargs["extensions"]["sni_hostname"], "hooks.example.com")

        # Valid webhook returns True
        ok_client = MagicMock()
        ok_client.__aenter__ = AsyncMock(return_value=ok_client)
        ok_client.__aexit__ = AsyncMock(return_value=False)
        ok_client.post = AsyncMock(return_value=types.SimpleNamespace(status_code=200))
        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=public_addr)),
            patch("app.core.alerting.httpx.AsyncClient", return_value=ok_client),
        ):
            self.assertTrue(await dispatcher._post_json_async("https://hooks.example.com/alert", {"text": "ok"}))

        # Timeout returns False without crashing worker
        timeout_client = MagicMock()
        timeout_client.__aenter__ = AsyncMock(return_value=timeout_client)
        timeout_client.__aexit__ = AsyncMock(return_value=False)
        timeout_client.post = AsyncMock(side_effect=TimeoutError("webhook timed out"))
        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=public_addr)),
            patch("app.core.alerting.httpx.AsyncClient", return_value=timeout_client),
        ):
            self.assertFalse(await dispatcher._post_json_async("https://hooks.example.com/alert", {"text": "slow"}))

    def test_observability_json_formatter_and_request_id(self) -> None:
        safe_id = new_request_id("req-abc_123")
        self.assertEqual(safe_id, "req-abc_123")
        bad_id = new_request_id("bad id\nheader-inject")
        self.assertNotIn("\n", bad_id)
        self.assertEqual(len(bad_id), 32)

        formatter = JsonLogFormatter()
        token = request_id_var.set("req-trace-99")
        try:
            record = logging.LogRecord(
                name="appsec.test",
                level=logging.INFO,
                pathname=__file__,
                lineno=1,
                msg="hello %s",
                args=("world",),
                exc_info=None,
            )
            parsed = json.loads(formatter.format(record))
        finally:
            request_id_var.reset(token)

        self.assertEqual(parsed["request_id"], "req-trace-99")
        self.assertEqual(parsed["message"], "hello world")
        self.assertEqual(parsed["level"], "INFO")

    def test_observability_metrics_prometheus_exposition(self) -> None:
        reg = MetricsRegistry()
        reg.inc_request()
        reg.inc_request()
        reg.inc_waf_block()
        reg.inc_waf_error()
        reg.observe_detector_latency_ms(3.5)
        reg.observe_detector_latency_ms(12.0)
        text = reg.render_prometheus()
        self.assertIn("sentinel_http_requests_total 2", text)
        self.assertIn("sentinel_waf_blocks_total 1", text)
        self.assertIn("sentinel_waf_errors_total 1", text)
        self.assertIn("sentinel_detector_latency_ms_count 2", text)
        self.assertIn('sentinel_detector_latency_ms_bucket{le="5"} 1', text)
        self.assertIn('sentinel_detector_latency_ms_bucket{le="25"} 2', text)

    async def test_observability_health_details_and_metrics_endpoints(self) -> None:
        ok_db = MagicMock()
        ok_db.__aenter__ = AsyncMock(return_value=ok_db)
        ok_db.__aexit__ = AsyncMock(return_value=None)
        ok_db.execute = AsyncMock(return_value=None)

        ok_redis = MagicMock()
        ok_redis.ping = AsyncMock(return_value=True)

        report_ok = await check_component_health(lambda: ok_db, ok_redis, ["."])
        self.assertEqual(report_ok["status"], "ok")
        self.assertEqual(report_ok["components"]["postgres"]["status"], "ok")
        self.assertEqual(report_ok["components"]["redis"]["status"], "ok")
        self.assertEqual(report_ok["components"]["fim"]["status"], "ok")

        bad_redis = MagicMock()
        bad_redis.ping = AsyncMock(side_effect=RuntimeError("redis down"))
        report_bad = await check_component_health(lambda: ok_db, bad_redis, ["/nonexistent-sentinel-fim-root"])
        self.assertEqual(report_bad["status"], "degraded")
        self.assertEqual(report_bad["components"]["redis"]["status"], "error")
        self.assertEqual(report_bad["components"]["fim"]["status"], "degraded")

        metrics_resp = await app_main.prometheus_metrics()
        self.assertEqual(metrics_resp.status_code, 200)
        self.assertIn("sentinel_http_requests_total", metrics_resp.body.decode("utf-8"))

    def test_webauthn_protocol_contract(self) -> None:
        class _DummyWebAuthnProvider:
            def begin_registration(
                self,
                username: str,
                display_name: str,
                existing_credential_ids: list[str],
                rp_id: str,
                origin: str,
            ) -> tuple[dict, WebAuthnChallenge]:
                return (
                    {"challenge": "abc"},
                    WebAuthnChallenge(
                        challenge_b64url="abc",
                        username=username,
                        purpose="register",
                        rp_id=rp_id,
                        origin=origin,
                    ),
                )

            def finish_registration(
                self,
                challenge: WebAuthnChallenge,
                attestation_response: dict,
            ) -> tuple[WebAuthnVerificationResult, WebAuthnCredentialRecord | None]:
                cred = WebAuthnCredentialRecord(
                    credential_id="cred-1",
                    username=challenge.username,
                    public_key_cose_b64="pk",
                    sign_count=1,
                )
                return WebAuthnVerificationResult(ok=True, credential_id=cred.credential_id, new_sign_count=1), cred

            def begin_authentication(
                self,
                username: str,
                allowed_credential_ids: list[str],
                rp_id: str,
                origin: str,
            ) -> tuple[dict, WebAuthnChallenge]:
                return (
                    {"challenge": "def"},
                    WebAuthnChallenge(
                        challenge_b64url="def",
                        username=username,
                        purpose="authenticate",
                        rp_id=rp_id,
                        origin=origin,
                    ),
                )

            def finish_authentication(
                self,
                challenge: WebAuthnChallenge,
                credential: WebAuthnCredentialRecord,
                assertion_response: dict,
            ) -> WebAuthnVerificationResult:
                return WebAuthnVerificationResult(
                    ok=True,
                    credential_id=credential.credential_id,
                    new_sign_count=credential.sign_count + 1,
                )

        provider = _DummyWebAuthnProvider()
        self.assertIsInstance(provider, WebAuthnProvider)
        _opts, ch = provider.begin_registration("alice", "Alice", [], "localhost", "https://localhost")
        reg_res, cred = provider.finish_registration(ch, {})
        self.assertTrue(reg_res.ok)
        self.assertIsNotNone(cred)
        assert cred is not None
        _auth_opts, auth_ch = provider.begin_authentication("alice", [cred.credential_id], "localhost", "https://localhost")
        res = provider.finish_authentication(auth_ch, cred, {})
        self.assertTrue(res.ok)
        self.assertEqual(res.new_sign_count, 2)

    async def test_per_username_rate_limit_fallback_blocks_after_threshold(self) -> None:
        broken_redis = MagicMock()
        broken_redis.eval = AsyncMock(side_effect=redis.RedisError("down"))
        broken_redis.zcount = AsyncMock(side_effect=redis.RedisError("down"))
        broken_redis.incr = AsyncMock(side_effect=redis.RedisError("down"))
        broken_redis.expire = AsyncMock(side_effect=redis.RedisError("down"))
        orig_redis = app_runtime.redis_client
        orig_limit = app_deps.settings.auth_rate_limit_per_user_per_min
        app_runtime.redis_client = broken_redis
        app_deps.settings.auth_rate_limit_per_user_per_min = 3
        try:
            await app_deps._record_username_login_failure("Alice")
            await app_deps._enforce_auth_username_rate_limit("Alice")
            await app_deps._record_username_login_failure("alice")
            await app_deps._enforce_auth_username_rate_limit("alice")
            await app_deps._record_username_login_failure(" ALiCe ")
            with self.assertRaises(HTTPException) as ctx:
                await app_deps._enforce_auth_username_rate_limit("alice")
            self.assertEqual(ctx.exception.status_code, 429)
            # Different username remains unaffected
            await app_deps._enforce_auth_username_rate_limit("bob")
        finally:
            app_runtime.redis_client = orig_redis
            app_deps.settings.auth_rate_limit_per_user_per_min = orig_limit

    async def test_request_id_middleware_echoes_and_resets_context(self) -> None:
        seen_ids: list[str] = []

        async def _inner(scope, receive, send):
            seen_ids.append(request_id_var.get("-"))
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok", "more_body": False})

        mw = app_main.RequestIdMiddleware(_inner)
        sent = []

        async def _send(msg):
            sent.append(msg)

        async def _recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        await mw(
            {"type": "http", "method": "GET", "path": "/api/v1/health", "headers": [(b"x-request-id", b"trace-123")]},
            _recv,
            _send,
        )
        self.assertEqual(seen_ids, ["trace-123"])
        self.assertEqual(request_id_var.get("-"), "-")
        start_headers = dict(sent[0]["headers"])
        self.assertEqual(start_headers[b"x-request-id"], b"trace-123")
