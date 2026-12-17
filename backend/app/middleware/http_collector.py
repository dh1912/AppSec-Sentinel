import json
import posixpath
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
import redis.asyncio as redis
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.config import settings
from app.core.db import AsyncSessionLocal
from app.core.security import (
    is_request_https,
    is_trusted_proxy_ip,
    redact_sensitive_text,
    resolve_trusted_client_ip,
)
from app.engine.detector import DetectionEngine, HttpLogInput
from app.enforcer.firewall import FirewallEnforcer

EXACT_CONTROL_PLANE_PATHS = frozenset(
    {
        "/api/v1/health",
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
    "/api/v1/fim",
    "/api/v1/firewall",
    "/api/v1/rules",
    "/api/v1/events",
    "/api/v1/vulns",
    "/ws",
)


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


class HttpSecurityCollectorMiddleware(BaseHTTPMiddleware):
    """Phase 1 Middleware: xác định IP tin cậy, kiểm tra TLS production, chặn IP O(1) từ Redis và đẩy qua Detection Engine."""

    def __init__(self, app, redis_client: redis.Redis):
        super().__init__(app)
        self.redis = redis_client

    @staticmethod
    def _is_control_plane_path(raw_path: str) -> bool:
        return is_control_plane_path(raw_path)

    @staticmethod
    def _extract_ip(request: Request) -> str:
        peer_ip = request.client.host if request.client else "127.0.0.1"
        return resolve_trusted_client_ip(
            peer_ip=peer_ip,
            x_forwarded_for=request.headers.get("x-forwarded-for"),
            x_real_ip=request.headers.get("x-real-ip"),
            trusted_cidrs=settings.trusted_proxies,
        )

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.method == "OPTIONS":
            return await call_next(request)

        content_length_raw = request.headers.get("content-length")
        if content_length_raw:
            try:
                if int(content_length_raw) > settings.max_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                    )
            except ValueError:
                return JSONResponse(status_code=400, content={"detail": "Header Content-Length không hợp lệ."})

        path = request.url.path
        normalized_path = posixpath.normpath(path or "/")
        peer_ip = request.client.host if request.client else "127.0.0.1"

        # Bảo vệ thông tin đăng nhập & Bearer token không truyền qua HTTP công khai trong production
        if (
            settings.app_env.strip().lower() == "production"
            and settings.require_https_in_production
            and normalized_path not in ("/api/v1/health", "/api/v1/fim-alert")
        ):
            has_sensitive_auth = (
                normalized_path.startswith("/api/v1/auth/")
                or normalized_path == "/api/v1/auth"
                or bool(request.headers.get("authorization"))
            )
            if has_sensitive_auth and not is_request_https(
                scheme=request.url.scheme,
                peer_ip=peer_ip,
                x_forwarded_proto=request.headers.get("x-forwarded-proto"),
                trusted_cidrs=settings.trusted_proxies,
            ):
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Môi trường production yêu cầu HTTPS cho xác thực và Bearer token."},
                )

        if is_control_plane_path(path):
            return await call_next(request)

        source_ip = self._extract_ip(request)
        try:
            if await self.redis.exists(f"sentinel:blocked:{source_ip}"):
                return JSONResponse(
                    status_code=403,
                    content={"detail": f"IP {source_ip} đã bị chặn bởi AppSec Sentinel WAF."},
                )
        except redis.RedisError:
            pass

        chunks: list[bytes] = []
        total_read = 0
        async for chunk in request.stream():
            total_read += len(chunk)
            if total_read > settings.max_body_bytes:
                return JSONResponse(
                    status_code=413,
                    content={"detail": "Kích thước dữ liệu vượt quá giới hạn cho phép."},
                )
            chunks.append(chunk)
        body_bytes = b"".join(chunks)

        body_text = body_bytes.decode("utf-8", errors="ignore")[:2048]
        query_text = request.url.query or ""
        raw_endpoint = f"{path}?{query_text}" if query_text else path
        safe_endpoint = redact_sensitive_text(raw_endpoint)
        is_login_route = normalized_path == "/api/v1/auth/login"
        combined_payload = redact_sensitive_text(
            query_text if is_login_route else f"{query_text} {body_text}".strip()
        )

        async def receive_replay():
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = receive_replay  # noqa: SLF001
        response = await call_next(request)

        async with AsyncSessionLocal() as db:
            enforcer = FirewallEnforcer(self.redis)
            whitelisted = await enforcer.is_whitelisted(db, source_ip)
            is_proxy_ip = is_trusted_proxy_ip(source_ip, settings.trusted_proxies)
            detector = DetectionEngine(self.redis)
            try:
                finding = await detector.inspect_request(
                    db=db,
                    event=HttpLogInput(
                        source_ip=source_ip,
                        method=request.method,
                        endpoint=safe_endpoint if is_login_route else raw_endpoint,
                        payload=combined_payload or ("(auth-login)" if is_login_route else "(empty)"),
                        status_code=response.status_code,
                    ),
                    is_whitelisted=whitelisted or is_proxy_ip,
                )
            except redis.RedisError:
                finding = None
            if finding:
                if finding.should_auto_block and not whitelisted and not is_proxy_ip:
                    blocked, _, _ = await enforcer.block_ip(
                        db=db,
                        ip=source_ip,
                        reason=finding.rule_name,
                        trigger_type="Auto-Rule",
                        attack_type=finding.attack_type,
                        layer="Firewall iptables" if finding.attack_type == "DDoS" else "WAF Nginx",
                        ttl_seconds=finding.ttl_minutes * 60,
                    )
                    await detector.update_event_block_status(db, finding.event_code, blocked=blocked)
                    finding.auto_blocked = blocked
                    finding.status = "Blocked" if blocked else "Logged"
                try:
                    await self.redis.publish("sentinel:alerts", json.dumps(finding.to_dict()))
                except redis.RedisError:
                    pass

        return response
