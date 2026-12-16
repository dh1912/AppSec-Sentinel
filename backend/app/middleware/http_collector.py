import json
from typing import Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
import redis.asyncio as redis
from starlette.middleware.base import BaseHTTPMiddleware

from app.core.db import AsyncSessionLocal
from app.engine.detector import DetectionEngine, HttpLogInput
from app.enforcer.firewall import FirewallEnforcer

CONTROL_PLANE_PREFIXES = (
    "/api/v1/health",
    "/api/v1/ingest",
    "/api/v1/fim",
    "/api/v1/firewall",
    "/api/v1/rules",
    "/api/v1/events",
    "/api/v1/vulns",
    "/ws/",
    "/docs",
    "/openapi.json",
)


class HttpSecurityCollectorMiddleware(BaseHTTPMiddleware):
    """Phase 1 Middleware: thu thập HTTP request, kiểm tra IP bị chặn O(1) và chuyển qua Detection Engine."""

    def __init__(self, app, redis_client: redis.Redis):
        super().__init__(app)
        self.redis = redis_client

    @staticmethod
    def _extract_ip(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            return forwarded.split(",")[0].strip()
        if request.client:
            return request.client.host
        return "127.0.0.1"

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        if request.method == "OPTIONS":
            return await call_next(request)

        path = request.url.path
        if path.startswith(CONTROL_PLANE_PREFIXES):
            return await call_next(request)

        source_ip = self._extract_ip(request)
        if await self.redis.exists(f"sentinel:blocked:{source_ip}"):
            return JSONResponse(
                status_code=403,
                content={"detail": f"IP {source_ip} đã bị chặn bởi AppSec Sentinel WAF."},
            )

        body_bytes = await request.body()
        body_text = body_bytes.decode("utf-8", errors="ignore")[:2048]
        query_text = request.url.query or ""
        combined_payload = f"{query_text} {body_text}".strip()

        async def receive_replay():
            return {"type": "http.request", "body": body_bytes, "more_body": False}

        request._receive = receive_replay  # noqa: SLF001
        response = await call_next(request)

        async with AsyncSessionLocal() as db:
            enforcer = FirewallEnforcer(self.redis)
            whitelisted = await enforcer.is_whitelisted(db, source_ip)
            detector = DetectionEngine(self.redis)
            finding = await detector.inspect_request(
                db=db,
                event=HttpLogInput(
                    source_ip=source_ip,
                    method=request.method,
                    endpoint=f"{path}?{query_text}" if query_text else path,
                    payload=combined_payload or "(empty)",
                    status_code=response.status_code,
                ),
                is_whitelisted=whitelisted,
            )
            if finding:
                if finding.auto_blocked and not whitelisted:
                    blocked, _ = await enforcer.block_ip(
                        db=db,
                        ip=source_ip,
                        reason=finding.rule_name,
                        trigger_type="Auto-Rule",
                        attack_type=finding.attack_type,
                        layer="Firewall iptables" if finding.attack_type == "DDoS" else "WAF Nginx",
                        ttl_seconds=finding.ttl_minutes * 60,
                    )
                    finding.auto_blocked = blocked
                await self.redis.publish("sentinel:alerts", json.dumps(finding.to_dict()))

        return response
