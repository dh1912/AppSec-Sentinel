import asyncio
import contextlib
import hmac
import json
import logging
import os
import uuid
from contextlib import asynccontextmanager

import ipaddress
from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse
import redis.asyncio as redis

from app.agent.fim_watcher import sync_fim_baselines_with_db
from app.core.config import settings
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import AsyncSessionLocal, get_db, init_db
from app.core.observability import (
    check_component_health,
    configure_logging,
    metrics,
    new_request_id,
    request_id_var,
)
from app.engine.detector import DetectionEngine, invalidate_rules_cache  # noqa: F401
from app.engine.ml_classifier import init_ml_classifier_from_settings
from app.enforcer.firewall import FirewallEnforcer
from app.middleware.http_collector import HttpSecurityCollectorMiddleware

from app import deps, runtime
from app.deps import (  # noqa: F401 - re-exported for backward compatibility
    AuthCredentialsRequest,
    BlockIpRequest,
    EventActionRequest,
    FIM_LEADER_ACQUIRE_INTERVAL,
    FIM_LEADER_KEY,
    FIM_LEADER_RELEASE_LUA,
    FIM_LEADER_RENEW_INTERVAL,
    FIM_LEADER_RENEW_LUA,
    FIM_LEADER_TTL_SECONDS,
    FimActionRequest,
    FimAddRequest,
    FimAlertRequest,
    GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD,
    IngestRequest,
    MAX_FALLBACK_RATE_BUCKETS,
    MAX_FALLBACK_REVOKED,
    MAX_FALLBACK_TICKETS,
    RATE_LIMIT_LUA,
    RulePatchRequest,
    TotpSetupRequest,
    TotpVerifyRequest,
    UNIFORM_AUTH_ERROR,
    UserCreateRequest,
    WhitelistRequest,
    _SECURITY_EVENT_THROTTLE,
    _SECURITY_EVENT_THROTTLE_SECONDS,
    _audit_details,
    _broadcast_ws_message,
    _check_account_lockout,
    _clear_login_failures,
    _enforce_auth_rate_limit,
    _enforce_fim_alert_rate_limit,
    _extract_bearer_token,
    _fim_leader_acquire_loop,
    _fim_leader_renew_loop,
    _get_trusted_ip,
    _is_token_revoked,
    _prune_expiring_dict,
    _prune_fallback_buckets,
    _publish_fim_sync,
    _record_login_failure,
    _record_throttled_security_event,
    _reject_if_ip_blocked,
    _resolve_bff_key_secret,
    _revoke_token_jti,
    _safe_client_ip,
    _send_ws_with_timeout,
    _write_audit_log,
    _write_throttled_login_failure_audit,
    account_lockouts_fallback,
    account_strikes_fallback,
    acquire_fim_leader_lock,
    active_websockets,
    audit_login_suppressed_fallback,
    audit_login_throttle_fallback,
    auth_attempts_fallback,
    auth_fallback_lock,
    enforce_db_retention,
    login_failures_fallback,
    redis_client,
    require_admin_auth,
    require_analyst_auth,
    require_fim_or_admin_auth,
    require_role,
    require_viewer_auth,
    revoked_tokens_fallback,
    vuln_scan_lock,
    ws_tickets_fallback,
)
from app.routers import alerts, audit, auth, fim, firewall, rules, vuln, ws
from app.routers.alerts import get_snapshot, ingest_log, list_events, update_event  # noqa: F401
from app.routers.audit import list_audit_logs  # noqa: F401
from app.routers.auth import (  # noqa: F401
    auth_login,
    auth_logout,
    auth_setup,
    auth_status,
    change_own_password,
    create_user,
    create_ws_ticket,
    delete_user,
    list_users,
    reset_user_password,
    setup_2fa,
    update_user_role,
    verify_2fa,
)
from app.routers.fim import add_fim_file, handle_fim_action, ingest_fim_alert, scan_fim_files  # noqa: F401
from app.routers.firewall import add_whitelist, block_ip, remove_whitelist, resync_firewall, unblock_ip  # noqa: F401
from app.routers.rules import update_rule  # noqa: F401
from app.routers.vuln import run_vuln_scan, toggle_vuln_status  # noqa: F401
from app.routers.ws import _consume_ws_ticket, websocket_alerts  # noqa: F401

configure_logging(settings.log_format)
logger = logging.getLogger("appsec.api")

REAPER_LEADER_KEY = "sentinel:reaper:leader"
REAPER_LEADER_TTL_SECONDS = 30
_REAPER_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""


async def redis_alert_broadcaster() -> None:
    backoff = 1.0
    while True:
        pubsub = runtime.redis_client.pubsub()
        try:
            await pubsub.subscribe("sentinel:alerts", "sentinel:fim_sync", "sentinel:rules_invalidate")
            backoff = 1.0
            async for message in pubsub.listen():
                if message.get("type") != "message":
                    continue
                channel = str(message.get("channel", ""))
                raw_data = str(message.get("data", ""))
                if channel == "sentinel:rules_invalidate":
                    invalidate_rules_cache()
                    continue
                if channel == "sentinel:fim_sync":
                    try:
                        sync_payload = json.loads(raw_data)
                        sync_path = str(sync_payload.get("path", ""))
                        raw_path = str(sync_payload.get("raw_path", sync_path))
                        digest = str(sync_payload.get("baseline_sha256", ""))
                        baselines = getattr(app.state, "fim_baselines", None)
                        if isinstance(baselines, dict) and sync_path and digest:
                            baselines[os.path.realpath(sync_path)] = digest
                            baselines[os.path.abspath(sync_path)] = digest
                            baselines[raw_path] = digest
                    except (json.JSONDecodeError, ValueError, TypeError, OSError) as exc:
                        logger.warning("Malformed FIM sync message ignored: %s", exc)
                    continue

                await _broadcast_ws_message(raw_data)
        except asyncio.CancelledError:
            raise
        except redis.RedisError as exc:
            logger.warning("Redis Pub/Sub disconnected (%s); reconnecting in %.1fs", exc, backoff)
            await asyncio.sleep(backoff)
            backoff = min(15.0, backoff * 2.0)
        finally:
            with contextlib.suppress(Exception):
                await pubsub.unsubscribe("sentinel:alerts", "sentinel:fim_sync", "sentinel:rules_invalidate")
            with contextlib.suppress(Exception):
                close_fn = getattr(pubsub, "aclose", None) or pubsub.close
                await close_fn()


async def ttl_reaper_loop(*, max_cycles: int | None = None, sleep_seconds: float = 5.0) -> None:
    worker_id = f"{os.getpid()}:{uuid.uuid4().hex[:8]}"
    tick = 0
    while max_cycles is None or tick < max_cycles:
        is_leader = False
        acquired_lock = False
        try:
            try:
                is_leader = bool(
                    await runtime.redis_client.set(
                        REAPER_LEADER_KEY,
                        worker_id,
                        nx=True,
                        ex=REAPER_LEADER_TTL_SECONDS,
                    )
                )
                acquired_lock = is_leader
            except redis.RedisError as exc:
                acquired_lock = False
                if settings.fail_closed_on_redis_error:
                    is_leader = False
                    logger.warning(
                        "Redis không khả dụng cho TTL reaper leader lock (%s); bỏ qua chu kỳ reap (fail-closed).",
                        exc,
                    )
                else:
                    is_leader = True
                    logger.warning(
                        "Redis không khả dụng cho TTL reaper leader lock (%s); fallback reap cục bộ (chế độ dev).",
                        exc,
                    )

            if is_leader:
                async with AsyncSessionLocal() as db:
                    enforcer = FirewallEnforcer(runtime.redis_client)
                    await enforcer.reap_expired_blocks(db)
                    if tick % 12 == 0:
                        await enforce_db_retention(db)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Intentional: background TTL reaper loop must stay alive across transient DB/Redis errors.
            logger.exception("Lỗi trong vòng lặp thu hồi TTL và dọn dẹp dữ liệu:")
        finally:
            if acquired_lock:
                with contextlib.suppress(Exception):
                    await runtime.redis_client.eval(_REAPER_RELEASE_LUA, 1, REAPER_LEADER_KEY, worker_id)
        tick += 1
        if max_cycles is not None and tick >= max_cycles:
            break
        await asyncio.sleep(sleep_seconds)


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    settings.validate_startup_security()
    await init_db()

    async with AsyncSessionLocal() as db:
        enforcer = FirewallEnforcer(runtime.redis_client)
        await enforcer.reap_expired_blocks(db)
        await enforcer.sync_whitelist_cache(db)
        await enforcer.sync_nginx_denylist(db)
        baselines = await sync_fim_baselines_with_db(db, settings.fim_watch_paths)

    deps.fim_baselines_state.clear()
    deps.fim_baselines_state.update(baselines)
    fastapi_app.state.fim_baselines = deps.fim_baselines_state
    fastapi_app.state.ml_classifier = init_ml_classifier_from_settings(DetectionEngine.normalize_payload)
    broadcaster_task = asyncio.create_task(redis_alert_broadcaster())
    reaper_task = asyncio.create_task(ttl_reaper_loop())
    fim_ingest_url = f"{settings.internal_api_url.rstrip('/')}/api/v1/fim-alert"
    worker_id = f"{os.getpid()}:{uuid.uuid4().hex[:8]}"
    fim_leader_task = asyncio.create_task(_fim_leader_acquire_loop(worker_id, deps.fim_baselines_state, fim_ingest_url))
    try:
        yield
    finally:
        fim_leader_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await fim_leader_task
        broadcaster_task.cancel()
        reaper_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await broadcaster_task
        with contextlib.suppress(asyncio.CancelledError):
            await reaper_task
        await runtime.redis_client.aclose()


_is_prod = settings.app_env.strip().lower() == "production"
app = FastAPI(
    title="AppSec Sentinel Python Backend",
    version="1.1.0",
    lifespan=lifespan,
    docs_url=None if _is_prod else "/docs",
    redoc_url=None if _is_prod else "/redoc",
    openapi_url=None if _is_prod else "/openapi.json",
)

class SecurityHeadersMiddleware:
    """Pure ASGI middleware gắn security header mặc định và chống cache endpoint xác thực."""

    def __init__(self, app_instance):
        self.app = app_instance

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path") or "/")

        async def _send_with_headers(message):
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                existing_keys = {k.decode("latin-1").lower() for k, _ in headers}
                defaults = [
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                ]
                if path.startswith("/api/v1/auth"):
                    defaults.append((b"cache-control", b"no-store"))
                for k, v in defaults:
                    if k.decode("latin-1") not in existing_keys:
                        headers.append((k, v))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send_with_headers)


class RequestIdMiddleware:
    """Pure ASGI middleware attaching correlation X-Request-ID to contextvars and responses."""

    def __init__(self, app_instance):
        self.app = app_instance

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        incoming_id = None
        for k, v in scope.get("headers") or []:
            if k.decode("latin-1").lower() == "x-request-id":
                incoming_id = v.decode("latin-1")
                break
        req_id = new_request_id(incoming_id)
        token = request_id_var.set(req_id)

        async def _send_with_request_id(message):
            if message.get("type") == "http.response.start":
                headers = list(message.get("headers") or [])
                existing = {k.decode("latin-1").lower() for k, _ in headers}
                if "x-request-id" not in existing:
                    headers.append((b"x-request-id", req_id.encode("ascii")))
                message = {**message, "headers": headers}
            await send(message)

        try:
            await self.app(scope, receive, _send_with_request_id)
        finally:
            request_id_var.reset(token)


# Đăng ký Collector trước, CORSMiddleware và SecurityHeadersMiddleware sau (LIFO)
app.add_middleware(HttpSecurityCollectorMiddleware, redis_client=redis_client)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=[
        "Authorization",
        "Content-Type",
        "X-FIM-Token",
        "X-Metrics-Token",
        "X-Request-ID",
        "X-BFF-Key-Id",
        "X-BFF-Timestamp",
        "X-BFF-Nonce",
        "X-BFF-Signature",
        "X-Acting-User",
        "X-Acting-Role",
        "X-Acting-Ver",
    ],
    expose_headers=["X-Request-ID"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(RequestIdMiddleware)


def _is_internal_peer_ip(peer_ip: str) -> bool:
    if not peer_ip:
        return False
    clean = peer_ip.strip()
    if clean.startswith("::ffff:"):
        clean = clean[7:]
    try:
        addr = ipaddress.ip_address(clean)
        return bool(addr.is_loopback or addr.is_private)
    except ValueError:
        return False


async def _require_internal_or_viewer(
    request: Request = None,  # type: ignore[assignment]
    authorization: str | None = Header(default=None),
    x_bff_signature: str | None = Header(default=None),
    x_metrics_token: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> None:
    expected_metrics = (settings.metrics_token or "").strip()
    provided_metrics = x_metrics_token
    if provided_metrics is None and request is not None:
        provided_metrics = request.headers.get("x-metrics-token")
    if (
        expected_metrics
        and isinstance(provided_metrics, str)
        and provided_metrics.strip()
        and hmac.compare_digest(
            provided_metrics.strip().encode("utf-8"),
            expected_metrics.encode("utf-8"),
        )
    ):
        return
    if (isinstance(authorization, str) and authorization.strip()) or (
        isinstance(x_bff_signature, str) and x_bff_signature.strip()
    ):
        await require_viewer_auth(
            request=request,
            authorization=authorization,
            x_service_token=None,
            x_bff_key_id=request.headers.get("x-bff-key-id") if request is not None else None,
            x_bff_timestamp=request.headers.get("x-bff-timestamp") if request is not None else None,
            x_bff_nonce=request.headers.get("x-bff-nonce") if request is not None else None,
            x_bff_signature=x_bff_signature,
            x_acting_user=request.headers.get("x-acting-user") if request is not None else None,
            x_acting_role=request.headers.get("x-acting-role") if request is not None else None,
            x_acting_ver=request.headers.get("x-acting-ver") if request is not None else None,
            db=db,
        )
        return
    raise HTTPException(
        status_code=403,
        detail="Chỉ cho phép truy cập với chữ ký BFF (viewer+), Bearer token hợp lệ hoặc header X-Metrics-Token.",
    )


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/v1/health/details")
async def health_details(_ok: None = Depends(_require_internal_or_viewer)):
    report = await check_component_health(AsyncSessionLocal, runtime.redis_client, settings.fim_watch_paths)
    report["service"] = settings.app_name
    status_code = 200 if report.get("status") == "ok" else 503
    return JSONResponse(status_code=status_code, content=report)


@app.get("/metrics")
async def prometheus_metrics(_ok: None = Depends(_require_internal_or_viewer)):
    return PlainTextResponse(
        content=metrics.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


# Include domain APIRouters
app.include_router(auth.router)
app.include_router(alerts.router)
app.include_router(rules.router)
app.include_router(firewall.router)
app.include_router(fim.router)
app.include_router(vuln.router)
app.include_router(audit.router)
app.include_router(ws.router)
