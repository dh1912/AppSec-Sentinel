import asyncio
import logging
import time
from fastapi import (
    APIRouter,
    WebSocket,
    WebSocketDisconnect,
)
import redis.asyncio as redis
from app.core.config import settings
from app.core.security import is_request_https
from app import runtime
from app.deps import (
    CONSUME_WS_TICKET_LUA,
    active_websockets,
    ws_tickets_fallback,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()

MAX_WS_FRAME_BYTES = 4096
MAX_WS_MESSAGES_PER_MIN = 30
WS_HEARTBEAT_SECONDS = 30.0


async def _consume_ws_ticket(ticket: str | None) -> bool:
    if not ticket:
        return False
    redis_key = f"sentinel:wsticket:{ticket}"
    try:
        val = await runtime.redis_client.eval(CONSUME_WS_TICKET_LUA, 1, redis_key)
        return val is not None
    except redis.RedisError as exc:
        logger.warning("Redis WS ticket consume fallback: %s", exc)
        exp = ws_tickets_fallback.pop(ticket, 0.0)
        return exp > time.time()


@router.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket, ticket: str | None = None):
    if settings.app_env.strip().lower() == "production" and settings.require_https_in_production:
        peer_ip = websocket.client.host if websocket.client else "127.0.0.1"
        if not is_request_https(
            scheme="https" if websocket.url.scheme == "wss" else "http",
            peer_ip=peer_ip,
            x_forwarded_proto=websocket.headers.get("x-forwarded-proto"),
            trusted_cidrs=settings.trusted_proxies,
        ):
            await websocket.close(code=1008, reason="HTTPS/WSS required in production")
            return

    max_conns = max(1, int(getattr(settings, "max_ws_connections", 200) or 200))
    if len(active_websockets) >= max_conns:
        await websocket.close(code=1013, reason="Too many active WebSocket connections")
        return

    if not await _consume_ws_ticket(ticket):
        await websocket.close(code=1008, reason="Unauthorized WebSocket ticket")
        return

    await websocket.accept()
    active_websockets.add(websocket)
    msg_timestamps: list[float] = []
    try:
        while True:
            try:
                frame = await asyncio.wait_for(websocket.receive_text(), timeout=WS_HEARTBEAT_SECONDS)
            except asyncio.TimeoutError:
                await websocket.send_text('{"type":"ping"}')
                continue

            if len(frame.encode("utf-8", errors="ignore")) > MAX_WS_FRAME_BYTES:
                await websocket.close(code=1009, reason="WebSocket message too large")
                break

            now = time.monotonic()
            msg_timestamps = [t for t in msg_timestamps if now - t < 60.0]
            if len(msg_timestamps) >= MAX_WS_MESSAGES_PER_MIN:
                await websocket.close(code=1008, reason="WebSocket message rate limit exceeded")
                break
            msg_timestamps.append(now)
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.debug("WebSocket connection closed due to unexpected error.", exc_info=True)
    finally:
        active_websockets.discard(websocket)
