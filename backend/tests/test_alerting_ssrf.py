"""Focused SSRF and non-blocking async DNS tests for outbound webhook alerting."""

from __future__ import annotations

import asyncio
import socket
import time
import types
from unittest.mock import AsyncMock, MagicMock, patch

from security_harness import BaseSecurityTestCase  # noqa: E402

from app.core.alerting import (  # noqa: E402
    AlertDispatcher,
    AlertingConfig,
    _is_safe_webhook_url,
    _resolve_and_pin_target_async,
)


def _mock_async_client(response=None, side_effect=None):
    client = MagicMock()
    client.__aenter__ = AsyncMock(return_value=client)
    client.__aexit__ = AsyncMock(return_value=False)
    if side_effect is not None:
        client.post = AsyncMock(side_effect=side_effect)
    else:
        client.post = AsyncMock(return_value=response)
    return client


class AlertingSSRFTests(BaseSecurityTestCase):
    async def test_slow_dns_does_not_block_concurrent_coroutine(self) -> None:
        public_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        loop = asyncio.get_running_loop()

        async def _slow_getaddrinfo(host, port, type=0):
            await asyncio.sleep(0.25)
            return public_addr

        fast_finished_at: list[float] = []

        async def _fast_task():
            await asyncio.sleep(0.03)
            fast_finished_at.append(time.monotonic())

        start = time.monotonic()
        with patch.object(loop, "getaddrinfo", side_effect=_slow_getaddrinfo):
            res, _ = await asyncio.gather(
                _resolve_and_pin_target_async("https://slow.example.com/hook", dns_timeout_seconds=1.0),
                _fast_task(),
            )
        self.assertIsNotNone(res)
        self.assertEqual(len(fast_finished_at), 1)
        # Fast task must finish well before the 0.25s DNS lookup completes
        self.assertLess(fast_finished_at[0] - start, 0.15)

    async def test_dns_timeout_returns_false_without_raising(self) -> None:
        loop = asyncio.get_running_loop()

        async def _hanging_getaddrinfo(host, port, type=0):
            await asyncio.sleep(1.0)
            return []

        cfg = AlertingConfig(webhook_url="https://hang.example.com/hook", dns_timeout_seconds=0.05)
        dispatcher = AlertDispatcher(cfg)
        with patch.object(loop, "getaddrinfo", side_effect=_hanging_getaddrinfo):
            ok = await dispatcher._post_json_async("https://hang.example.com/hook", {"text": "test"})
        self.assertFalse(ok)

    async def test_mixed_public_and_private_dns_is_rejected(self) -> None:
        loop = asyncio.get_running_loop()
        mixed = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ]
        with patch.object(loop, "getaddrinfo", AsyncMock(return_value=mixed)):
            self.assertIsNone(await _resolve_and_pin_target_async("https://rebind.example.com/hook"))

        mixed_ipv6 = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", 443, 0, 0)),
        ]
        with patch.object(loop, "getaddrinfo", AsyncMock(return_value=mixed_ipv6)):
            self.assertIsNone(await _resolve_and_pin_target_async("https://rebind6.example.com/hook"))

    async def test_redirects_and_ipv6_loopback_rejected_and_valid_webhook_pinned(self) -> None:
        self.assertFalse(_is_safe_webhook_url("https://[::1]/hook"))
        self.assertFalse(_is_safe_webhook_url("https://[::ffff:127.0.0.1]/hook"))
        self.assertFalse(_is_safe_webhook_url("https://169.254.169.254/latest/meta-data"))

        loop = asyncio.get_running_loop()
        public_addr = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        cfg = AlertingConfig(webhook_url="https://hooks.example.com/notify", min_severity="High")
        dispatcher = AlertDispatcher(cfg)

        captured_opts: dict = {}
        redir_client = _mock_async_client(
            response=types.SimpleNamespace(status_code=302, headers={"location": "http://127.0.0.1/"})
        )

        def _client_factory(*args, **kwargs):
            captured_opts.update(kwargs)
            return redir_client

        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=public_addr)),
            patch("app.core.alerting.httpx.AsyncClient", side_effect=_client_factory),
        ):
            self.assertFalse(await dispatcher._post_json_async("https://hooks.example.com/notify", {"ok": 0}))
        self.assertIs(captured_opts.get("follow_redirects"), False)

        ok_client = _mock_async_client(response=types.SimpleNamespace(status_code=204))
        with (
            patch.object(loop, "getaddrinfo", AsyncMock(return_value=public_addr)),
            patch("app.core.alerting.httpx.AsyncClient", return_value=ok_client),
        ):
            self.assertTrue(await dispatcher._post_json_async("https://hooks.example.com/notify", {"ok": 1}))
        call_args = ok_client.post.call_args
        self.assertEqual(call_args.args[0], "https://93.184.216.34:443/notify")
        self.assertEqual(call_args.kwargs["headers"]["Host"], "hooks.example.com")
        self.assertEqual(call_args.kwargs["extensions"]["sni_hostname"], "hooks.example.com")

    def test_smtp_starttls_uses_verified_ssl_context_and_rejects_fqdn_trailing_dot(self) -> None:
        import ssl

        # Trailing-dot FQDN forms of blocked hostnames must be rejected immediately
        self.assertFalse(_is_safe_webhook_url("https://localhost./hook"))
        self.assertFalse(_is_safe_webhook_url("https://LOCALHOST.../hook"))
        self.assertFalse(_is_safe_webhook_url("https://metadata.google.internal./computeMetadata/v1/"))
        self.assertFalse(_is_safe_webhook_url("https://metadata.internal./"))

        smtp_client = MagicMock()
        smtp_client.__enter__ = MagicMock(return_value=smtp_client)
        smtp_client.__exit__ = MagicMock(return_value=False)

        cfg = AlertingConfig(
            smtp_host="smtp.example.com",
            smtp_port=587,
            smtp_user="alerts@example.com",
            smtp_password="secret-pass",
            smtp_from="alerts@example.com",
            smtp_to="soc@example.com",
        )
        dispatcher = AlertDispatcher(cfg)

        with patch("app.core.alerting.smtplib.SMTP", return_value=smtp_client):
            ok = dispatcher._send_email("Test Alert", "Body")

        self.assertTrue(ok)
        smtp_client.starttls.assert_called_once()
        tls_ctx = smtp_client.starttls.call_args.kwargs.get("context")
        self.assertIsInstance(tls_ctx, ssl.SSLContext)
        self.assertEqual(tls_ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(tls_ctx.check_hostname)
        smtp_client.login.assert_called_once_with("alerts@example.com", "secret-pass")
        smtp_client.send_message.assert_called_once()

