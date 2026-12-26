import hashlib
import ipaddress
import json
import logging
import posixpath
import time
import uuid
from typing import Any, Awaitable, Callable
from urllib.parse import parse_qsl

import redis.asyncio as redis

from app.core.config import settings
from app.core.db import AsyncSessionLocal, AttackEventModel
from app.core.security import (
    is_request_https,
    is_trusted_proxy_ip,
    parse_trusted_networks,
    redact_sensitive_text,
    resolve_trusted_client_ip,
)
from app.core.observability import metrics
from app.core.throttle import BoundedTTLCache
from app.engine.detector import DetectionEngine, HttpLogInput
from app.enforcer.firewall import FirewallEnforcer

logger = logging.getLogger("appsec.middleware")
_WAF_ERROR_THROTTLE_SECONDS = 30.0
_WAF_ERROR_EVENT_LAST = BoundedTTLCache(maxsize=2048, ttl_seconds=_WAF_ERROR_THROTTLE_SECONDS)

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]

EXACT_CONTROL_PLANE_PATHS = frozenset(
    {
        "/api/v1/health",
        "/api/v1/health/details",
        "/metrics",
        "/api/v1/auth/status",
        "/api/v1/auth/setup",
        "/api/v1/auth/logout",
        "/api/v1/auth/ws-ticket",
        "/api/v1/snapshot",
        "/api/v1/ingest",
        "/api/v1/fim-alert",
        "/docs",
        "/openapi.json",
    }
)

CONTROL_PLANE_SEGMENT_PREFIXES = (
    "/api/v1/auth/2fa",
    "/api/v1/fim",
    "/api/v1/firewall",
    "/api/v1/rules",
    "/api/v1/events",
    "/api/v1/vulns",
    "/api/v1/users",
    "/api/v1/audit",
    "/ws",
)


def _extract_login_safe_payload(body_text: str, query_text: str) -> str:
    """Trích xuất chỉ username và totp_code cho WAF login scan; tuyệt đối không lưu trường password."""
    safe_parts: list[str] = []
    if query_text:
        redacted_q = redact_sensitive_text(query_text)
        if redacted_q:
            safe_parts.append(redacted_q)
    stripped = (body_text or "").strip()
    if stripped.startswith("{"):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                for key in ("username", "totp_code"):
                    val = parsed.get(key)
                    if isinstance(val, str) and val.strip():
                        safe_parts.append(f"{key}={redact_sensitive_text(val)}")
        except (json.JSONDecodeError, ValueError, TypeError):
            # Malformed login payload is intentionally ignored; detector still scans raw safe_parts.
            pass
    elif stripped and "=" in stripped:
        for k, v in parse_qsl(stripped, keep_blank_values=False):
            if k.lower() in ("username", "totp_code") and v.strip():
                safe_parts.append(f"{k}={redact_sensitive_text(v)}")
    return " ".join(safe_parts).strip() or "(auth-login)"


def is_control_plane_path(raw_path: str) -> bool:
    """Kiểm tra chính xác ranh giới route/segment cho control plane, không dùng startswith rộng."""
    clean = (raw_path or "/").split("?", 1)[0]
    normalized = posixpath.normpath(clean)
    if normalized != "/" and normalized.endswith("/"):
        normalized = normalized.rstrip("/")
    if normalized in EXACT_CONTROL_PLANE_PATHS:
        return True
    return any(
        normalized == prefix or normalized.startswith(f"{prefix}/")
        for prefix in CONTROL_PLANE_SEGMENT_PREFIXES
    )


class _BodyTooLargeError(Exception):
    pass


async def _send_json_response(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    status_code: int,
    payload: dict[str, Any],
) -> None:
    body = json.dumps(payload).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


def _parse_headers(scope: dict[str, Any]) -> dict[str, str]:
    headers: dict[str, str] = {}
    for raw_k, raw_v in scope.get("headers") or []:
        key = raw_k.decode("latin-1").lower()
        val = raw_v.decode("latin-1")
        if key in headers:
            headers[key] = f"{headers[key]}, {val}"
        else:
            headers[key] = val
    return headers


def _make_replay_receive(
    body_bytes: bytes,
    original_receive: Callable[[], Awaitable[dict[str, Any]]],
) -> Callable[[], Awaitable[dict[str, Any]]]:
    sent = False

    async def _receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return await original_receive()

    return _receive


def _make_size_limited_receive(
    original_receive: Callable[[], Awaitable[dict[str, Any]]],
    max_bytes: int,
) -> Callable[[], Awaitable[dict[str, Any]]]:
    total = 0

    async def _receive() -> dict[str, Any]:
        nonlocal total
        message = await original_receive()
        if message.get("type") == "http.request":
            total += len(message.get("body") or b"")
            if total > max_bytes:
                raise _BodyTooLargeError()
        return message

    return _receive


async def _read_bounded_body(
    receive: Callable[[], Awaitable[dict[str, Any]]],
    max_bytes: int,
) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        msg_type = message.get("type")
        if msg_type == "http.disconnect":
            break
        if msg_type != "http.request":
            continue
        chunk = message.get("body") or b""
        total += len(chunk)
        if total > max_bytes:
            raise _BodyTooLargeError()
        if chunk:
            chunks.append(chunk)
        if not message.get("more_body", False):
            break
    return b"".join(chunks)


class HttpSecurityCollectorMiddleware:
    """Pure ASGI Middleware: giới hạn body, kiểm tra TLS production, chặn IP O(1) từ Redis và giám sát 2 pha trước/sau app."""

    def __init__(self, app: ASGIApp, redis_client: redis.Redis):
        self.app = app
        self.redis = redis_client

    @staticmethod
    def _is_control_plane_path(raw_path: str) -> bool:
        return is_control_plane_path(raw_path)

    @staticmethod
    def _extract_ip_from_headers(peer_ip: str, headers: dict[str, str]) -> str:
        return resolve_trusted_client_ip(
            peer_ip=peer_ip,
            x_forwarded_for=headers.get("x-forwarded-for"),
            x_real_ip=headers.get("x-real-ip"),
            trusted_cidrs=settings.trusted_proxies,
        )

    @staticmethod
    def _extract_forwarded_client_ip(peer_ip: str, headers: dict[str, str]) -> str | None:
        """Trích xuất IP client thật từ X-Forwarded-For/X-Real-IP khi peer là proxy tin cậy; trả None nếu là request nội bộ không mang IP client."""
        if not is_trusted_proxy_ip(peer_ip, settings.trusted_proxies):
            return None
        trusted_nets = parse_trusted_networks(settings.trusted_proxies)
        xff = (headers.get("x-forwarded-for") or "").strip()
        if xff:
            hops = [part.strip() for part in xff.split(",") if part.strip()]
            parsed_hops: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
            for hop in hops:
                clean = hop[7:] if hop.startswith("::ffff:") else hop
                try:
                    parsed_hops.append(ipaddress.ip_address(clean))
                except ValueError:
                    parsed_hops = []
                    break
            if parsed_hops:
                for hop_obj in reversed(parsed_hops):
                    if not any(hop_obj in net for net in trusted_nets):
                        return str(hop_obj)
                # Nếu toàn bộ hop nằm trong dải trusted_proxies rộng, vẫn lấy IP client đầu tiên
                return str(parsed_hops[0])
        x_real = (headers.get("x-real-ip") or "").strip()
        if x_real:
            clean = x_real[7:] if x_real.startswith("::ffff:") else x_real
            try:
                return str(ipaddress.ip_address(clean))
            except ValueError:
                pass
        return None

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "GET").upper()
        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        metrics.inc_request()
        headers = _parse_headers(scope)
        content_length_raw = headers.get("content-length")
        if content_length_raw:
            try:
                if int(content_length_raw) > settings.max_body_bytes:
                    await _send_json_response(
                        send,
                        413,
                        {"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                    )
                    return
            except ValueError:
                await _send_json_response(
                    send,
                    400,
                    {"detail": "Header Content-Length không hợp lệ."},
                )
                return

        has_body_framing = (
            method in ("POST", "PUT", "PATCH")
            or bool(content_length_raw and int(content_length_raw) > 0)
            or "chunked" in headers.get("transfer-encoding", "").lower()
        )
        if has_body_framing:
            try:
                body_bytes = await _read_bounded_body(receive, settings.max_body_bytes)
            except _BodyTooLargeError:
                await _send_json_response(
                    send,
                    413,
                    {"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                )
                return
            next_receive = _make_replay_receive(body_bytes, receive)
        else:
            body_bytes = b""
            next_receive = _make_size_limited_receive(receive, settings.max_body_bytes)

        scope.setdefault("state", {})["raw_body_sha256"] = hashlib.sha256(body_bytes).hexdigest()

        path = scope.get("path") or "/"
        normalized_path = posixpath.normpath(path)
        client = scope.get("client")
        peer_ip = client[0] if client else "127.0.0.1"
        scheme = scope.get("scheme") or "http"

        # Bảo vệ thông tin đăng nhập & Bearer token không truyền qua HTTP công khai trong production
        if (
            settings.app_env.strip().lower() == "production"
            and settings.require_https_in_production
            and normalized_path not in ("/api/v1/health", "/api/v1/fim-alert")
        ):
            has_sensitive_auth = (
                normalized_path.startswith("/api/v1/auth/")
                or normalized_path == "/api/v1/auth"
                or bool(headers.get("authorization"))
            )
            if has_sensitive_auth and not is_request_https(
                scheme=scheme,
                peer_ip=peer_ip,
                x_forwarded_proto=headers.get("x-forwarded-proto"),
                trusted_cidrs=settings.trusted_proxies,
            ):
                await _send_json_response(
                    send,
                    403,
                    {"detail": "Môi trường production yêu cầu HTTPS cho xác thực và Bearer token."},
                )
                return

        forwarded_client_ip = self._extract_forwarded_client_ip(peer_ip, headers)
        source_ip = forwarded_client_ip or self._extract_ip_from_headers(peer_ip, headers)
        is_internal_proxy_only = (
            is_trusted_proxy_ip(peer_ip, settings.trusted_proxies) and forwarded_client_ip is None
        )
        if is_control_plane_path(path):
            if normalized_path not in ("/api/v1/health", "/api/v1/health/details", "/metrics", "/api/v1/fim-alert"):
                try:
                    if await self.redis.exists(f"sentinel:blocked:{source_ip}"):
                        metrics.inc_waf_block()
                        await _send_json_response(
                            send,
                            403,
                            {"detail": f"IP {source_ip} đã bị chặn bởi AppSec Sentinel WAF."},
                        )
                        return
                except redis.RedisError:
                    if settings.fail_closed_on_redis_error:
                        await _send_json_response(
                            send,
                            503,
                            {"detail": "Dịch vụ kiểm tra WAF tạm thời gián đoạn (Redis không khả dụng)."},
                        )
                        return

            ctrl_started = False

            async def _ctrl_send_wrapper(message: dict[str, Any]) -> None:
                nonlocal ctrl_started
                if message.get("type") == "http.response.start":
                    ctrl_started = True
                await send(message)

            try:
                await self.app(scope, next_receive, _ctrl_send_wrapper)
            except _BodyTooLargeError:
                if not ctrl_started:
                    await _send_json_response(
                        send,
                        413,
                        {"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                    )
                return
            return

        try:
            if await self.redis.exists(f"sentinel:blocked:{source_ip}"):
                metrics.inc_waf_block()
                await _send_json_response(
                    send,
                    403,
                    {"detail": f"IP {source_ip} đã bị chặn bởi AppSec Sentinel WAF."},
                )
                return
        except redis.RedisError:
            if settings.fail_closed_on_redis_error:
                await _send_json_response(
                    send,
                    503,
                    {"detail": "Dịch vụ kiểm tra WAF tạm thời gián đoạn (Redis không khả dụng)."},
                )
                return

        max_scan = max(1024, int(getattr(settings, "waf_max_scan_bytes", 262144) or 262144))
        body_truncated = len(body_bytes) > max_scan
        if body_truncated:
            half = max_scan // 2
            scan_bytes = body_bytes[:half] + b"\n" + body_bytes[-half:]
        else:
            scan_bytes = body_bytes

        body_text = scan_bytes.decode("utf-8", errors="ignore")
        query_raw = scope.get("query_string") or b""
        query_text = query_raw.decode("latin-1") if isinstance(query_raw, (bytes, bytearray)) else str(query_raw)
        raw_endpoint = f"{path}?{query_text}" if query_text else path
        safe_endpoint = redact_sensitive_text(raw_endpoint)
        is_login_route = normalized_path == "/api/v1/auth/login"
        combined_payload = (
            _extract_login_safe_payload(body_text, query_text)
            if is_login_route
            else (redact_sensitive_text(body_text or query_text) or "(empty)")
        )
        log_input = HttpLogInput(
            source_ip=source_ip,
            method=method,
            endpoint=safe_endpoint if is_login_route else raw_endpoint,
            payload=combined_payload,
            status_code=200,
            headers=headers,
        )

        if is_internal_proxy_only:
            # Miễn quét WAF chỉ cho request nội bộ từ proxy/BFF không mang IP client (WS bridge, snapshot nền)
            internal_started = False

            async def _internal_send_wrapper(message: dict[str, Any]) -> None:
                nonlocal internal_started
                if message.get("type") == "http.response.start":
                    internal_started = True
                await send(message)

            try:
                await self.app(scope, next_receive, _internal_send_wrapper)
            except _BodyTooLargeError:
                if not internal_started:
                    await _send_json_response(
                        send,
                        413,
                        {"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                    )
            return

        # Pha 1 (Pre-app): kiểm tra chữ ký SQLi/XSS/Traversal/CMDi/SSRF trước khi chuyển tiếp vào ứng dụng
        sig_finding = None
        exempt = False
        async with AsyncSessionLocal() as db:
            enforcer = FirewallEnforcer(self.redis)
            whitelisted = await enforcer.is_whitelisted(db, source_ip)
            exempt = whitelisted
            if body_truncated:
                throttle_key = f"trunc:{source_ip}:{normalized_path}"
                if _WAF_ERROR_EVENT_LAST.allow(throttle_key, now=time.monotonic()):
                    try:
                        db.add(
                            AttackEventModel(
                                event_code=f"TRUNC-{uuid.uuid4().hex[:6].upper()}",
                                source_ip=source_ip,
                                origin="External",
                                method=method,
                                endpoint=safe_endpoint[:2000],
                                attack_type="Malformed-Input",
                                severity="Medium",
                                rule_id="RULE-MALFORMED-01",
                                rule_name="Body vượt quá waf_max_scan_bytes (quét đầu+cuối)",
                                payload=f"body_bytes={len(body_bytes)} max_scan={max_scan}",
                                matched_pattern="BODY_SCAN_TRUNCATED",
                                status="Logged",
                                auto_blocked=False,
                            )
                        )
                        await db.commit()
                    except Exception:
                        logger.exception("Không thể ghi sự kiện body scan truncation.")
            detector = DetectionEngine(self.redis)
            t_detect_start = time.perf_counter()
            try:
                sig_finding = await detector.inspect_signatures(db=db, event=log_input, is_whitelisted=exempt)
            except Exception as exc:
                # Intentional boundary: unexpected WAF engine failures must not crash requests with 500.
                metrics.inc_waf_error()
                logger.exception("Lỗi không mong muốn trong quá trình kiểm tra WAF cho %s %s: %s", method, safe_endpoint, exc)
                sig_finding = None
                now_mono = time.monotonic()
                throttle_key = f"{source_ip}:{normalized_path}"
                if _WAF_ERROR_EVENT_LAST.allow(throttle_key, now=now_mono):
                    try:
                        db.add(
                            AttackEventModel(
                                event_code=f"WAFERR-{uuid.uuid4().hex[:6].upper()}",
                                source_ip=source_ip,
                                origin="External",
                                method=method,
                                endpoint=safe_endpoint[:2000],
                                attack_type="WAF-ERROR",
                                severity="High",
                                rule_id="WAF-ERROR",
                                rule_name="Lỗi nội bộ bộ lọc WAF",
                                payload=combined_payload[:4000],
                                matched_pattern=type(exc).__name__,
                                status="Blocked" if settings.fail_closed_on_waf_error else "Logged",
                                auto_blocked=bool(settings.fail_closed_on_waf_error),
                            )
                        )
                        await db.commit()
                    except Exception:
                        # Intentional: telemetry write failure while recording WAF-ERROR must not mask fail_closed_on_waf_error handling.
                        logger.exception("Không thể lưu sự kiện WAF-ERROR vào cơ sở dữ liệu.")
                if settings.fail_closed_on_waf_error:
                    metrics.inc_waf_block()
                    await _send_json_response(
                        send,
                        403,
                        {"detail": "Yêu cầu bị từ chối do lỗi an toàn tại bộ lọc WAF."},
                    )
                    return
            finally:
                metrics.observe_detector_latency_ms((time.perf_counter() - t_detect_start) * 1000.0)

            if sig_finding:
                should_ban_ip = bool(sig_finding.should_auto_block) and not exempt
                should_reject_req = (
                    should_ban_ip
                    or (bool(getattr(sig_finding, "should_block_request", False)) and not exempt)
                )
                if should_reject_req:
                    blocked = False
                    if should_ban_ip:
                        try:
                            blocked, _, _ = await enforcer.block_ip(
                                db=db,
                                ip=source_ip,
                                reason=sig_finding.rule_name,
                                trigger_type="Auto-Rule",
                                attack_type=sig_finding.attack_type,
                                layer="WAF Nginx",
                                ttl_seconds=sig_finding.ttl_minutes * 60,
                            )
                        except ValueError:
                            blocked = False
                    await detector.update_event_block_status(
                        db,
                        sig_finding.event_code,
                        blocked=blocked if should_ban_ip else True,
                        auto_blocked=blocked,
                    )
                    sig_finding.auto_blocked = blocked
                    sig_finding.status = "Blocked"
                    metrics.inc_waf_block()
                    try:
                        await self.redis.publish("sentinel:alerts", json.dumps(sig_finding.to_dict()))
                    except redis.RedisError:
                        pass
                    await _send_json_response(
                        send,
                        403,
                        {
                            "detail": f"Yêu cầu bị chặn bởi AppSec Sentinel WAF ({sig_finding.attack_type}).",
                            "event_code": sig_finding.event_code,
                        },
                    )
                    return

                try:
                    await self.redis.publish("sentinel:alerts", json.dumps(sig_finding.to_dict()))
                except redis.RedisError:
                    pass

        # Chuyển tiếp xuống app và ghi nhận HTTP status code trả về
        response_status = 200
        response_started = False

        async def _send_wrapper(message: dict[str, Any]) -> None:
            nonlocal response_status, response_started
            if message.get("type") == "http.response.start":
                response_started = True
                response_status = int(message.get("status", 200))
            await send(message)

        try:
            await self.app(scope, next_receive, _send_wrapper)
        except _BodyTooLargeError:
            if not response_started:
                await _send_json_response(
                    send,
                    413,
                    {"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                )
            return

        # Pha 2 (Post-app): luôn đánh giá rule theo tần suất (Brute-force sau khi biết 401/429 và DDoS),
        # kể cả khi Pha 1 đã ghi nhận chữ ký ở chế độ detect_only.
        log_input.status_code = response_status
        try:
            async with AsyncSessionLocal() as db:
                enforcer = FirewallEnforcer(self.redis)
                detector = DetectionEngine(self.redis)
                try:
                    rate_finding = await detector.inspect_rate_rules(db=db, event=log_input, is_whitelisted=exempt)
                except redis.RedisError:
                    rate_finding = None

                if rate_finding:
                    if rate_finding.should_auto_block and not exempt:
                        try:
                            blocked, _, _ = await enforcer.block_ip(
                                db=db,
                                ip=source_ip,
                                reason=rate_finding.rule_name,
                                trigger_type="Auto-Rule",
                                attack_type=rate_finding.attack_type,
                                layer="Firewall iptables" if rate_finding.attack_type == "DDoS" else "WAF Nginx",
                                ttl_seconds=rate_finding.ttl_minutes * 60,
                            )
                        except ValueError:
                            blocked = False
                        await detector.update_event_block_status(db, rate_finding.event_code, blocked=blocked)
                        rate_finding.auto_blocked = blocked
                        rate_finding.status = "Blocked" if blocked else "Logged"
                    try:
                        await self.redis.publish("sentinel:alerts", json.dumps(rate_finding.to_dict()))
                    except redis.RedisError:
                        pass
        except Exception:
            # Intentional: Phase 2 runs after response bytes are already sent to the client.
            logger.exception("Lỗi không mong muốn ở Pha 2 (post-app) cho %s %s", method, safe_endpoint)
