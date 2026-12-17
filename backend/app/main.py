import asyncio
import contextlib
import hmac
import json
import logging
import os
import secrets
import time
import uuid
from collections import defaultdict
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
import redis.asyncio as redis
from sqlalchemy import delete, desc, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.fim_watcher import (
    compute_sha256,
    is_path_within_watch_roots,
    scan_fim_baselines_now,
    start_fim_observer,
    sync_fim_baselines_with_db,
)
from app.core.config import settings
from app.core.db import (
    AdminCredentialModel,
    AsyncSessionLocal,
    AttackEventModel,
    BlockedIpModel,
    DetectionRuleModel,
    FimBaselineModel,
    VulnFindingModel,
    WhitelistIpModel,
    get_db,
    init_db,
)
from app.core.security import (
    create_bearer_token,
    hash_password,
    is_request_https,
    redact_sensitive_text,
    resolve_trusted_client_ip,
    verify_bearer_token,
    verify_password,
)
from app.engine.detector import DetectionEngine, HttpLogInput
from app.engine.vuln_scanner import VulnScanError, audit_python_dependencies_async
from app.enforcer.firewall import FirewallEnforcer
from app.middleware.http_collector import HttpSecurityCollectorMiddleware

logger = logging.getLogger("appsec.api")

MAX_FALLBACK_RATE_BUCKETS = 4096
MAX_FALLBACK_TICKETS = 2048
MAX_FALLBACK_REVOKED = 4096

RATE_LIMIT_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local cutoff = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local ttl = tonumber(ARGV[5])
redis.call('ZREMRANGEBYSCORE', key, 0, cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    return 0
end
redis.call('ZADD', key, now, member)
redis.call('EXPIRE', key, ttl)
return 1
"""

CONSUME_WS_TICKET_LUA = """
local val = redis.call('GET', KEYS[1])
if val then
    redis.call('DEL', KEYS[1])
end
return val
"""

redis_client = redis.from_url(settings.redis_url, decode_responses=True)
active_websockets: set[WebSocket] = set()
ws_tickets_fallback: dict[str, float] = {}
revoked_tokens_fallback: dict[str, float] = {}
auth_attempts_fallback: dict[str, list[float]] = defaultdict(list)
auth_fallback_lock = asyncio.Lock()


class AuthCredentialsRequest(BaseModel):
    password: str = Field(..., min_length=6, max_length=128)


class IngestRequest(BaseModel):
    method: str = "POST"
    endpoint: str
    payload: str
    status_code: int = 200
    origin: str = "Authenticated Ingest"


class FimAlertRequest(BaseModel):
    path: str
    baseline_sha256: str = ""
    current_sha256: str = ""
    status: str = "Modified"


class FimAddRequest(BaseModel):
    path: str
    service: str = "Watched App Service"


class FimActionRequest(BaseModel):
    mode: str = "recheck_file"


class EventActionRequest(BaseModel):
    action: str


class BlockIpRequest(BaseModel):
    ip: str
    reason: str = "Chặn thủ công qua SOC"
    layer: str = "WAF Nginx"
    ttl_minutes: int = 60


class WhitelistRequest(BaseModel):
    ip: str
    label: str = "IP tin cậy"


class RulePatchRequest(BaseModel):
    enabled: bool | None = None
    auto_block: bool | None = None
    threshold_value: int | None = None
    block_ttl_minutes: int | None = None


def _get_trusted_ip(request: Request) -> str:
    peer_ip = request.client.host if request.client else "127.0.0.1"
    return resolve_trusted_client_ip(
        peer_ip=peer_ip,
        x_forwarded_for=request.headers.get("x-forwarded-for"),
        x_real_ip=request.headers.get("x-real-ip"),
        trusted_cidrs=settings.trusted_proxies,
    )


def _prune_fallback_buckets(now: float) -> None:
    cutoff = now - 60.0
    for ip in list(auth_attempts_fallback.keys()):
        fresh = [ts for ts in auth_attempts_fallback[ip] if ts >= cutoff]
        if fresh:
            auth_attempts_fallback[ip] = fresh
        else:
            auth_attempts_fallback.pop(ip, None)


def _prune_expiring_dict(store: dict[str, float], max_size: int, now: float) -> None:
    for k in list(store.keys()):
        if store[k] <= now:
            store.pop(k, None)
    while len(store) > max_size:
        store.pop(next(iter(store)), None)


async def _enforce_auth_rate_limit(client_ip: str) -> None:
    now = time.time()
    key = f"sentinel:ratelimit:auth:{client_ip}"
    try:
        member = f"{now}:{secrets.token_hex(4)}"
        allowed = await redis_client.eval(
            RATE_LIMIT_LUA,
            1,
            key,
            str(now),
            str(now - 60.0),
            str(settings.auth_rate_limit_per_min),
            member,
            "65",
        )
        if not int(allowed):
            raise HTTPException(
                status_code=429,
                detail="Quá nhiều yêu cầu xác thực. Vui lòng thử lại sau 1 phút.",
            )
        return
    except redis.RedisError as exc:
        logger.warning("Redis rate limit fallback activated for %s: %s", client_ip, exc)
        async with auth_fallback_lock:
            _prune_fallback_buckets(now)
            recent = [ts for ts in auth_attempts_fallback.get(client_ip, []) if ts >= now - 60.0]
            if len(recent) >= settings.auth_rate_limit_per_min:
                raise HTTPException(
                    status_code=429,
                    detail="Quá nhiều yêu cầu xác thực. Vui lòng thử lại sau 1 phút.",
                )
            if client_ip not in auth_attempts_fallback and len(auth_attempts_fallback) >= MAX_FALLBACK_RATE_BUCKETS:
                excess = len(auth_attempts_fallback) - MAX_FALLBACK_RATE_BUCKETS + 1
                for old_ip in list(auth_attempts_fallback.keys())[:excess]:
                    auth_attempts_fallback.pop(old_ip, None)
            recent.append(now)
            auth_attempts_fallback[client_ip] = recent


async def _reject_if_ip_blocked(client_ip: str) -> None:
    try:
        if await redis_client.exists(f"sentinel:blocked:{client_ip}"):
            raise HTTPException(
                status_code=403,
                detail=f"IP {client_ip} đã bị chặn bởi AppSec Sentinel WAF.",
            )
    except redis.RedisError:
        pass


def _extract_bearer_token(authorization: str | None) -> str:
    if not authorization:
        raise HTTPException(status_code=401, detail="Yêu cầu xác thực Bearer token.")
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        raise HTTPException(status_code=401, detail="Định dạng Authorization Bearer không hợp lệ.")
    return parts[1].strip()


async def _revoke_token_jti(jti: str, exp: float) -> None:
    now = time.time()
    ttl = max(1, int(exp - now))
    try:
        await redis_client.setex(f"sentinel:revoked:{jti}", ttl, "1")
    except redis.RedisError as exc:
        logger.warning("Redis token revocation fallback for %s: %s", jti, exc)
    _prune_expiring_dict(revoked_tokens_fallback, MAX_FALLBACK_REVOKED, now)
    revoked_tokens_fallback[jti] = exp


async def _is_token_revoked(jti: str) -> bool:
    if not jti:
        return False
    now = time.time()
    if revoked_tokens_fallback.get(jti, 0) > now:
        return True
    try:
        return bool(await redis_client.exists(f"sentinel:revoked:{jti}"))
    except redis.RedisError:
        return False


async def require_admin_auth(authorization: str | None = Header(default=None)) -> dict:
    token = _extract_bearer_token(authorization)
    payload = verify_bearer_token(token, settings.soc_token_secret)
    if not payload:
        raise HTTPException(status_code=401, detail="Phiên đăng nhập không hợp lệ hoặc đã hết hạn.")
    jti = str(payload.get("jti", ""))
    if await _is_token_revoked(jti):
        raise HTTPException(status_code=401, detail="Phiên đăng nhập đã bị thu hồi.")
    return payload


async def require_fim_or_admin_auth(
    x_fim_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
) -> None:
    if x_fim_token and hmac.compare_digest(x_fim_token.strip(), settings.fim_agent_token):
        return
    if authorization:
        await require_admin_auth(authorization)
        return
    raise HTTPException(status_code=401, detail="Thiếu xác thực FIM agent hoặc quản trị viên.")


async def _publish_fim_sync(path: str, baseline_sha256: str) -> None:
    real_path = os.path.realpath(path)
    abs_path = os.path.abspath(path)
    baselines = getattr(app.state, "fim_baselines", None)
    if isinstance(baselines, dict):
        baselines[real_path] = baseline_sha256
        baselines[abs_path] = baseline_sha256
        baselines[path] = baseline_sha256
    try:
        await redis_client.publish(
            "sentinel:fim_sync",
            json.dumps({"path": real_path, "raw_path": path, "baseline_sha256": baseline_sha256}),
        )
    except redis.RedisError as exc:
        logger.warning("Failed to publish FIM sync event for %s: %s", real_path, exc)


async def enforce_db_retention(db: AsyncSession) -> int:
    """Giới hạn tuổi và tổng số bản ghi attack_events để tránh phình PostgreSQL."""
    cutoff = datetime.now(timezone.utc) - timedelta(days=max(1, settings.event_retention_days))
    res = await db.execute(delete(AttackEventModel).where(AttackEventModel.occurred_at < cutoff))
    deleted = res.rowcount or 0

    total_events = (await db.execute(select(func.count(AttackEventModel.id)))).scalar_one()
    if total_events > settings.max_attack_events:
        keep_cutoff_ids = (
            select(AttackEventModel.id)
            .order_by(desc(AttackEventModel.occurred_at), desc(AttackEventModel.id))
            .limit(settings.max_attack_events)
        )
        cap_res = await db.execute(delete(AttackEventModel).where(AttackEventModel.id.not_in(keep_cutoff_ids)))
        deleted += cap_res.rowcount or 0

    if deleted > 0:
        await db.commit()
    return deleted


async def redis_alert_broadcaster() -> None:
    pubsub = redis_client.pubsub()
    await pubsub.subscribe("sentinel:alerts", "sentinel:fim_sync")
    try:
        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue
            channel = str(message.get("channel", ""))
            raw_data = str(message.get("data", ""))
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
                except Exception as exc:
                    logger.warning("Malformed FIM sync message ignored: %s", exc)
                continue

            for ws in list(active_websockets):
                try:
                    await ws.send_text(raw_data)
                except Exception:
                    active_websockets.discard(ws)
    finally:
        await pubsub.unsubscribe("sentinel:alerts", "sentinel:fim_sync")
        await pubsub.close()


async def ttl_reaper_loop() -> None:
    tick = 0
    while True:
        try:
            async with AsyncSessionLocal() as db:
                enforcer = FirewallEnforcer(redis_client)
                await enforcer.reap_expired_blocks(db)
                if tick % 12 == 0:
                    await enforce_db_retention(db)
        except Exception:
            logger.exception("Lỗi trong vòng lặp thu hồi TTL và dọn dẹp dữ liệu:")
        tick += 1
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(fastapi_app: FastAPI):
    settings.validate_startup_security()
    await init_db()

    async with AsyncSessionLocal() as db:
        enforcer = FirewallEnforcer(redis_client)
        await enforcer.reap_expired_blocks(db)
        await enforcer.sync_nginx_denylist(db)
        baselines = await sync_fim_baselines_with_db(db, settings.fim_watch_paths)

    fastapi_app.state.fim_baselines = baselines
    broadcaster_task = asyncio.create_task(redis_alert_broadcaster())
    reaper_task = asyncio.create_task(ttl_reaper_loop())
    fim_observer = start_fim_observer(
        settings.fim_watch_paths,
        "http://127.0.0.1:8000/api/v1/fim-alert",
        baselines=baselines,
        fim_token=settings.fim_agent_token,
    )
    try:
        yield
    finally:
        fim_observer.stop()
        fim_observer.join(timeout=2)
        broadcaster_task.cancel()
        reaper_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await broadcaster_task
        with contextlib.suppress(asyncio.CancelledError):
            await reaper_task
        await redis_client.close()


app = FastAPI(title="AppSec Sentinel Python Backend", version="1.1.0", lifespan=lifespan)

# Đăng ký Collector trước và CORSMiddleware sau (LIFO) để CORSMiddleware chạy ngoài cùng trên mọi phản hồi 403/OPTIONS
app.add_middleware(HttpSecurityCollectorMiddleware, redis_client=redis_client)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-FIM-Token"],
)


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "service": settings.app_name}


@app.get("/api/v1/auth/status")
async def auth_status(db: AsyncSession = Depends(get_db)):
    env_configured = bool(settings.soc_admin_password.strip())
    cred = await db.get(AdminCredentialModel, "primary")
    setup_required = (
        settings.app_env.strip().lower() != "production"
        and not env_configured
        and cred is None
    )
    return {
        "setup_required": setup_required,
        "app_env": settings.app_env,
    }


@app.post("/api/v1/auth/setup")
async def auth_setup(
    body: AuthCredentialsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    client_ip = _get_trusted_ip(request)
    await _reject_if_ip_blocked(client_ip)
    await _enforce_auth_rate_limit(client_ip)
    if settings.app_env.strip().lower() == "production" or settings.soc_admin_password.strip():
        raise HTTPException(status_code=403, detail="Mật khẩu quản trị đã được cấu hình từ hệ thống.")
    existing = await db.get(AdminCredentialModel, "primary")
    if existing:
        raise HTTPException(status_code=409, detail="Tài khoản quản trị ban đầu đã được thiết lập.")

    salt_b64, hash_b64 = hash_password(body.password.strip())
    db.add(AdminCredentialModel(id="primary", salt_b64=salt_b64, password_hash_b64=hash_b64))
    await db.commit()
    token = create_bearer_token("soc-admin", settings.soc_token_secret)
    return {"ok": True, "token": token}


@app.post("/api/v1/auth/login")
async def auth_login(
    body: AuthCredentialsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
):
    client_ip = _get_trusted_ip(request)
    await _reject_if_ip_blocked(client_ip)
    await _enforce_auth_rate_limit(client_ip)
    env_password = settings.soc_admin_password.strip()
    if env_password:
        valid = hmac.compare_digest(body.password.strip(), env_password)
    else:
        cred = await db.get(AdminCredentialModel, "primary")
        if not cred:
            raise HTTPException(status_code=409, detail="Chưa thiết lập mật khẩu quản trị lần đầu.")
        valid = verify_password(body.password.strip(), cred.salt_b64, cred.password_hash_b64)

    if not valid:
        raise HTTPException(status_code=401, detail="Mật khẩu quản trị không chính xác.")

    token = create_bearer_token("soc-admin", settings.soc_token_secret)
    return {"ok": True, "token": token}


@app.post("/api/v1/auth/logout")
async def auth_logout(
    authorization: str | None = Header(default=None),
    _admin: dict = Depends(require_admin_auth),
):
    token = _extract_bearer_token(authorization)
    payload = verify_bearer_token(token, settings.soc_token_secret)
    if payload and payload.get("jti"):
        await _revoke_token_jti(str(payload["jti"]), float(payload.get("exp", time.time())))
    return {"ok": True}


@app.post("/api/v1/auth/ws-ticket")
async def create_ws_ticket(_admin: dict = Depends(require_admin_auth)):
    now = time.time()
    ticket = secrets.token_urlsafe(24)
    try:
        await redis_client.setex(f"sentinel:wsticket:{ticket}", 30, "1")
    except redis.RedisError as exc:
        logger.warning("Redis WS ticket store fallback activated: %s", exc)
        _prune_expiring_dict(ws_tickets_fallback, MAX_FALLBACK_TICKETS, now)
        ws_tickets_fallback[ticket] = now + 30.0
    return {"ticket": ticket, "expires_in": 30}


@app.post("/api/v1/ingest")
async def ingest_log(
    body: IngestRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    # Luôn dùng IP nguồn đã xác thực từ kết nối/proxy tin cậy, không cho client tự chọn IP nạn nhân
    clean_ip = _get_trusted_ip(request)
    enforcer = FirewallEnforcer(redis_client)
    whitelisted = await enforcer.is_whitelisted(db, clean_ip)
    detector = DetectionEngine(redis_client)
    finding = await detector.inspect_request(
        db=db,
        event=HttpLogInput(
            source_ip=clean_ip,
            method=body.method,
            endpoint=body.endpoint,
            payload=body.payload,
            status_code=body.status_code,
            origin=body.origin,
        ),
        is_whitelisted=whitelisted,
    )
    if not finding:
        return {"detected": False}

    block_note = None
    if finding.should_auto_block and not whitelisted:
        blocked, skipped, _ = await enforcer.block_ip(
            db=db,
            ip=clean_ip,
            reason=f"{finding.rule_name} ({finding.matched_pattern})",
            trigger_type="Auto-Rule",
            attack_type=finding.attack_type,
            layer="Firewall iptables" if finding.attack_type == "DDoS" else "WAF Nginx",
            ttl_seconds=finding.ttl_minutes * 60,
        )
        await detector.update_event_block_status(db, finding.event_code, blocked=blocked)
        finding.auto_blocked = blocked
        finding.status = "Blocked" if blocked else "Logged"
        block_note = skipped
    elif whitelisted:
        block_note = f"IP {clean_ip} thuộc Whitelist nên được miễn trừ chặn."

    try:
        await redis_client.publish("sentinel:alerts", json.dumps(finding.to_dict()))
    except redis.RedisError as exc:
        logger.warning("Failed to publish alert %s: %s", finding.event_code, exc)
    return {"detected": True, "finding": finding.to_dict(), "block_note": block_note}


@app.post("/api/v1/fim-alert")
async def ingest_fim_alert(
    body: FimAlertRequest,
    db: AsyncSession = Depends(get_db),
    _auth: None = Depends(require_fim_or_admin_auth),
):
    allowed, real_path = is_path_within_watch_roots(body.path, settings.fim_watch_paths)
    if not allowed or not real_path:
        raise HTTPException(status_code=400, detail="Đường dẫn tệp FIM nằm ngoài phạm vi thư mục được cấu hình.")

    row = (
        await db.execute(select(FimBaselineModel).where(FimBaselineModel.file_path == real_path))
    ).scalar_one_or_none()
    if row:
        if row.status == body.status and row.current_sha256 == body.current_sha256:
            row.last_checked = datetime.now(timezone.utc)
            await db.commit()
            return {"ok": True, "deduplicated": True, "event_code": None}

        # Không ghi đè baseline_sha256 gốc khi phát hiện sai lệch
        row.current_sha256 = body.current_sha256
        row.status = body.status if row.baseline_sha256 else "PendingApproval"
        row.last_checked = datetime.now(timezone.utc)
        baseline_prefix = row.baseline_sha256[:16] if row.baseline_sha256 else "NONE"
    else:
        total_fim = (await db.execute(select(func.count(FimBaselineModel.id)))).scalar_one()
        if total_fim >= settings.max_fim_baselines:
            raise HTTPException(status_code=409, detail="Đã đạt giới hạn tối đa số lượng tệp FIM được giám sát.")
        safe_status = "Missing" if body.status == "Missing" else "PendingApproval"
        db.add(
            FimBaselineModel(
                file_path=real_path,
                service_name="Watched Host File",
                baseline_sha256="",
                current_sha256=body.current_sha256,
                status=safe_status,
                changed_by="Chờ quản trị viên duyệt baseline" if safe_status == "PendingApproval" else None,
            )
        )
        baseline_prefix = "NONE"

    event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
    final_status = row.status if row else ("Missing" if body.status == "Missing" else "PendingApproval")
    db.add(
        AttackEventModel(
            event_code=event_code,
            source_ip="127.0.0.1",
            origin="Host nội bộ · FIM Agent",
            method="FS_CREATE" if final_status == "PendingApproval" else "FS_WRITE",
            endpoint=real_path,
            attack_type="FIM",
            severity="High" if final_status == "PendingApproval" else "Critical",
            rule_id="RULE-FIM-01",
            rule_name=(
                "Phát hiện tệp mới trong thư mục giám sát (chờ duyệt Baseline)"
                if final_status == "PendingApproval"
                else "Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm"
            ),
            payload=f"baseline={baseline_prefix}... != current={body.current_sha256[:16]}...",
            matched_pattern=f"FIM_{final_status.upper()}",
            status="Logged",
            auto_blocked=False,
        )
    )
    await db.commit()
    try:
        await redis_client.publish(
            "sentinel:alerts",
            json.dumps({"event_code": event_code, "attack_type": "FIM", "path": real_path, "status": final_status}),
        )
    except redis.RedisError:
        pass
    return {"ok": True, "event_code": event_code}


@app.post("/api/v1/fim")
async def add_fim_file(
    body: FimAddRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    allowed, real_path = is_path_within_watch_roots(body.path, settings.fim_watch_paths)
    if not allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Đường dẫn phải nằm trong các thư mục FIM được cấu hình: {', '.join(settings.fim_watch_paths)}",
        )
    if os.path.islink(body.path) or not os.path.exists(real_path) or not os.path.isfile(real_path):
        raise HTTPException(status_code=404, detail="Tệp không tồn tại trên hệ thống để tính SHA-256.")

    try:
        digest = compute_sha256(real_path)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Không thể đọc tệp để tính mã băm SHA-256.") from exc

    now = datetime.now(timezone.utc)
    existing = (
        await db.execute(select(FimBaselineModel).where(FimBaselineModel.file_path == real_path))
    ).scalar_one_or_none()
    if existing:
        if existing.status != "PendingApproval" and existing.baseline_sha256:
            raise HTTPException(status_code=409, detail="Tệp này đã nằm trong danh sách giám sát FIM.")
        existing.service_name = (body.service or "").strip() or existing.service_name
        existing.baseline_sha256 = digest
        existing.current_sha256 = digest
        existing.status = "Verified"
        existing.changed_by = None
        existing.last_checked = now
        row = existing
    else:
        total_fim = (await db.execute(select(func.count(FimBaselineModel.id)))).scalar_one()
        if total_fim >= settings.max_fim_baselines:
            raise HTTPException(status_code=409, detail="Đã đạt giới hạn tối đa số lượng tệp FIM được giám sát.")
        row = FimBaselineModel(
            file_path=real_path,
            service_name=(body.service or "").strip() or "Watched App Service",
            baseline_sha256=digest,
            current_sha256=digest,
            status="Verified",
            last_checked=now,
        )
        db.add(row)

    await db.commit()
    await db.refresh(row)
    await _publish_fim_sync(real_path, digest)

    return {"ok": True, "id": str(row.id), "path": real_path, "baseline_sha256": digest}


@app.post("/api/v1/fim/scan")
async def scan_fim_files(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    baselines = getattr(app.state, "fim_baselines", None)
    if not isinstance(baselines, dict):
        baselines = {}
        app.state.fim_baselines = baselines
    summary = await scan_fim_baselines_now(db, baselines, redis_client)
    return {"ok": True, **summary}


@app.post("/api/v1/fim/{fim_id}/restore")
async def handle_fim_action(
    fim_id: int,
    body: FimActionRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    row = await db.get(FimBaselineModel, fim_id)
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy bản ghi FIM.")

    real_path = os.path.realpath(row.file_path)
    now = datetime.now(timezone.utc)

    if body.mode == "accept_new_baseline":
        allowed, verified_real = is_path_within_watch_roots(real_path, settings.fim_watch_paths)
        if not allowed:
            raise HTTPException(status_code=400, detail="Đường dẫn tệp FIM nằm ngoài phạm vi watch root hợp lệ.")
        if not os.path.exists(verified_real) or not os.path.isfile(verified_real):
            raise HTTPException(
                status_code=400,
                detail="Không thể chấp nhận baseline mới vì tệp không tồn tại trên đĩa.",
            )
        try:
            current_hash = compute_sha256(verified_real)
        except OSError as exc:
            raise HTTPException(status_code=400, detail="Không thể đọc tệp trên đĩa.") from exc

        row.baseline_sha256 = current_hash
        row.current_sha256 = current_hash
        row.status = "Verified"
        row.changed_by = None
        row.last_checked = now
        await db.commit()
        await _publish_fim_sync(row.file_path, current_hash)

        return {
            "ok": True,
            "id": fim_id,
            "status": row.status,
            "baseline_sha256": current_hash,
            "message": "Đã cập nhật mã băm hiện tại trên đĩa làm baseline mới và đồng bộ mọi worker.",
        }

    if row.status == "PendingApproval" or not row.baseline_sha256:
        raise HTTPException(
            status_code=400,
            detail="Tệp đang chờ duyệt baseline lần đầu; hãy chọn duyệt làm baseline mới.",
        )

    # Kiểm tra lại tệp thật trên đĩa (không giả mạo khôi phục nội dung khi không có bản sao lưu)
    if not os.path.exists(real_path) or not os.path.isfile(real_path):
        row.status = "Missing"
        row.current_sha256 = ""
        row.last_checked = now
        await db.commit()
        raise HTTPException(
            status_code=409,
            detail="Tệp hiện không tồn tại trên đĩa và hệ thống không lưu bản sao để tự khôi phục.",
        )

    try:
        disk_hash = compute_sha256(real_path)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Không thể đọc tệp trên đĩa để kiểm tra lại.") from exc

    row.current_sha256 = disk_hash
    row.last_checked = now
    if disk_hash == row.baseline_sha256:
        row.status = "Verified"
        row.changed_by = None
        await db.commit()
        await _publish_fim_sync(row.file_path, row.baseline_sha256)
        return {
            "ok": True,
            "matched": True,
            "id": fim_id,
            "status": row.status,
            "message": "Tệp trên đĩa đã khớp với mã băm baseline gốc.",
        }

    row.status = "Modified"
    await db.commit()
    raise HTTPException(
        status_code=409,
        detail="Tệp trên đĩa vẫn khác baseline gốc; hệ thống không lưu bản sao nội dung nên hãy khôi phục thủ công hoặc chấp nhận baseline mới.",
    )


@app.get("/api/v1/events")
async def list_events(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    safe_limit = max(1, min(limit, 200))
    rows = (
        await db.execute(
            select(AttackEventModel).order_by(desc(AttackEventModel.occurred_at)).limit(safe_limit)
        )
    ).scalars().all()
    return [
        {
            "id": r.event_code,
            "occurred_at": r.occurred_at.isoformat(),
            "source_ip": r.source_ip,
            "origin": r.origin,
            "method": r.method,
            "endpoint": redact_sensitive_text(r.endpoint),
            "attack_type": r.attack_type,
            "severity": r.severity,
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "payload": redact_sensitive_text(r.payload),
            "matched_pattern": r.matched_pattern,
            "status": r.status,
            "auto_blocked": r.auto_blocked,
        }
        for r in rows
    ]


@app.patch("/api/v1/events/{event_id}")
async def update_event(
    event_id: str,
    body: EventActionRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    row = (
        await db.execute(select(AttackEventModel).where(AttackEventModel.event_code == event_id))
    ).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy sự kiện.")

    if body.action == "acknowledge":
        row.status = "Acknowledged"
        await db.commit()
        return {"ok": True, "status": row.status}

    if body.action == "block_ip":
        enforcer = FirewallEnforcer(redis_client)
        try:
            blocked, note, enforcement_status = await enforcer.block_ip(
                db=db,
                ip=row.source_ip,
                reason=f"Chặn từ sự kiện {row.event_code}: {row.attack_type}",
                trigger_type="Manual",
                attack_type=row.attack_type,
                layer="Firewall iptables" if row.attack_type == "DDoS" else "WAF Nginx",
                ttl_seconds=3600,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="IP của sự kiện không hợp lệ để chặn.") from exc

        if blocked:
            row.status = "Blocked"
            row.auto_blocked = True
            await db.commit()
        return {
            "ok": blocked,
            "status": row.status,
            "enforcement_status": enforcement_status,
            "message": note,
        }

    raise HTTPException(status_code=400, detail="Hành động sự kiện không hợp lệ.")


@app.get("/api/v1/snapshot")
async def get_snapshot(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    await enforcer.reap_expired_blocks(db)

    events = (
        await db.execute(select(AttackEventModel).order_by(desc(AttackEventModel.occurred_at)).limit(80))
    ).scalars().all()
    blocked_ips = (
        await db.execute(select(BlockedIpModel).order_by(desc(BlockedIpModel.blocked_at)))
    ).scalars().all()
    whitelist = (
        await db.execute(select(WhitelistIpModel).order_by(desc(WhitelistIpModel.added_at)))
    ).scalars().all()
    fim_files = (
        await db.execute(select(FimBaselineModel).order_by(desc(FimBaselineModel.last_checked)))
    ).scalars().all()
    vulns = (
        await db.execute(select(VulnFindingModel).order_by(desc(VulnFindingModel.cvss).nulls_last()))
    ).scalars().all()
    rules = (
        await db.execute(select(DetectionRuleModel).order_by(DetectionRuleModel.id))
    ).scalars().all()

    critical_alerts = sum(
        1 for e in events if e.severity in ("Critical", "High") and e.status != "Acknowledged"
    )
    fim_alerts = sum(1 for f in fim_files if f.status != "Verified")
    open_vulns = sum(1 for v in vulns if v.status == "Open")

    return {
        "dataSourceMode": "fastapi",
        "events": [
            {
                "id": r.event_code,
                "timestamp": r.occurred_at.isoformat(),
                "sourceIp": r.source_ip,
                "origin": r.origin,
                "method": r.method,
                "endpoint": redact_sensitive_text(r.endpoint),
                "attackType": r.attack_type,
                "severity": r.severity,
                "ruleId": r.rule_id,
                "ruleName": r.rule_name,
                "payload": redact_sensitive_text(r.payload),
                "matchedPattern": r.matched_pattern,
                "status": r.status,
                "autoBlocked": r.auto_blocked,
                "isSimulated": False,
            }
            for r in events
        ],
        "blockedIps": [
            {
                "ip": b.ip,
                "reason": b.reason,
                "triggerType": b.trigger_type,
                "attackType": b.attack_type,
                "layer": b.layer,
                "enforcementStatus": b.enforcement_status,
                "blockedAt": b.blocked_at.isoformat(),
                "expiresAt": b.expires_at.isoformat() if b.expires_at else None,
                "hitCount": b.hit_count,
            }
            for b in blocked_ips
        ],
        "whitelist": [
            {"ip": w.ip, "label": w.label, "addedAt": w.added_at.isoformat()}
            for w in whitelist
        ],
        "fimFiles": [
            {
                "id": str(f.id),
                "path": f.file_path,
                "service": f.service_name,
                "baselineSha256": f.baseline_sha256,
                "currentSha256": f.current_sha256,
                "lastChecked": f.last_checked.isoformat(),
                "status": f.status,
                "changedBy": f.changed_by,
                "isSimulated": False,
            }
            for f in fim_files
        ],
        "vulns": [
            {
                "id": str(v.id),
                "cveId": v.cve_id,
                "title": v.title,
                "component": v.component,
                "cvss": v.cvss,
                "severity": v.severity,
                "remediation": v.remediation,
                "status": v.status,
                "detectedAt": v.detected_at.isoformat(),
            }
            for v in vulns
        ],
        "rules": [
            {
                "id": r.id,
                "name": r.name,
                "attackType": r.attack_type,
                "mechanism": r.mechanism,
                "thresholdText": f"> {r.threshold_value} / {r.window_seconds}s",
                "thresholdValue": r.threshold_value,
                "windowSeconds": r.window_seconds,
                "severity": r.severity,
                "enabled": r.enabled,
                "autoBlock": r.auto_block,
                "blockTtlMinutes": r.block_ttl_minutes,
            }
            for r in rules
        ],
        "trafficSeries": [],
        "roadmap": [],
        "stats": {
            "totalEvents24h": len(events),
            "criticalAlerts": critical_alerts,
            "activeBlockedIps": len(blocked_ips),
            "fimAlerts": fim_alerts,
            "openVulns": open_vulns,
        },
    }


@app.post("/api/v1/firewall/block")
async def block_ip(
    body: BlockIpRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    try:
        blocked, note, enforcement_status = await enforcer.block_ip(
            db=db,
            ip=body.ip,
            reason=body.reason,
            trigger_type="Manual",
            layer=body.layer,
            ttl_seconds=max(0, body.ttl_minutes) * 60,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    if not blocked:
        code = 409 if enforcement_status in ("whitelisted", "trusted_proxy_protected") else 502
        raise HTTPException(status_code=code, detail=note)
    return {
        "ok": True,
        "blocked": True,
        "ip": body.ip,
        "enforcement_status": enforcement_status,
        "note": note,
    }


@app.delete("/api/v1/firewall/block/{ip}")
async def unblock_ip(
    ip: str,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    try:
        ok, enforcement_status, note = await enforcer.unblock_ip(db=db, ip=ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc
    if not ok:
        raise HTTPException(status_code=502, detail=note or "Không thể gỡ chặn hoàn toàn trên mọi lớp.")
    return {"ok": True, "ip": ip, "enforcement_status": enforcement_status}


@app.post("/api/v1/firewall/resync")
async def resync_firewall(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    summary = await enforcer.resync_enforcement(db)
    if not summary["nginx_synced"]:
        raise HTTPException(status_code=502, detail="Không thể ghi tệp blocked_ips.conf khi đồng bộ lại.")
    return {"ok": True, **summary}


@app.post("/api/v1/firewall/whitelist")
async def add_whitelist(
    body: WhitelistRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    try:
        await redis_client.sadd("sentinel:whitelist", clean_ip)
    except redis.RedisError as exc:
        logger.warning("Failed to add %s to Redis whitelist: %s", clean_ip, exc)
    existing = await db.get(WhitelistIpModel, clean_ip)
    if not existing:
        db.add(WhitelistIpModel(ip=clean_ip, label=body.label))
        await db.commit()
    unblock_ok, unblock_status, unblock_note = await enforcer.unblock_ip(db=db, ip=clean_ip)
    if not unblock_ok:
        raise HTTPException(
            status_code=502,
            detail=unblock_note or f"Đã thêm whitelist nhưng gỡ chặn thất bại ({unblock_status}).",
        )
    return {"ok": True, "ip": clean_ip}


@app.delete("/api/v1/firewall/whitelist/{ip}")
async def remove_whitelist(
    ip: str,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    try:
        await redis_client.srem("sentinel:whitelist", clean_ip)
    except redis.RedisError as exc:
        logger.warning("Failed to remove %s from Redis whitelist: %s", clean_ip, exc)
    existing = await db.get(WhitelistIpModel, clean_ip)
    if existing:
        await db.delete(existing)
        await db.commit()
    return {"ok": True, "ip": clean_ip}


@app.post("/api/v1/vulns/scan")
async def run_vuln_scan(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    try:
        findings = await audit_python_dependencies_async()
    except VulnScanError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    existing_rows = (await db.execute(select(VulnFindingModel))).scalars().all()
    existing_by_key = {row.finding_key: row for row in existing_rows}

    seen_keys: set[str] = set()
    added_count = 0
    resolved_count = 0

    for item in findings:
        finding_key = f"{item.cve_id}::{item.component}"
        if finding_key in seen_keys:
            continue
        seen_keys.add(finding_key)

        existing = existing_by_key.get(finding_key)
        if existing:
            existing.title = item.title
            existing.cvss = item.cvss
            existing.severity = item.severity
            existing.remediation = item.remediation
            existing.detected_at = now
            if existing.status == "Resolved":
                existing.status = "Open"
        else:
            added_count += 1
            db.add(
                VulnFindingModel(
                    finding_key=finding_key,
                    cve_id=item.cve_id,
                    title=item.title,
                    component=item.component,
                    cvss=item.cvss,
                    severity=item.severity,
                    remediation=item.remediation,
                    status="Open",
                    detected_at=now,
                )
            )

    for existing in existing_rows:
        if existing.finding_key not in seen_keys and existing.status == "Open":
            existing.status = "Resolved"
            resolved_count += 1

    await db.commit()
    return {
        "scanned": True,
        "added_count": added_count,
        "resolved_count": resolved_count,
        "findings": [f.to_dict() for f in findings],
    }


@app.patch("/api/v1/vulns/{vuln_id}")
async def toggle_vuln_status(
    vuln_id: int,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    row = await db.get(VulnFindingModel, vuln_id)
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy lỗ hổng.")
    row.status = "Mitigated" if row.status == "Open" else "Open"
    await db.commit()
    return {"ok": True, "id": str(row.id), "status": row.status}


@app.patch("/api/v1/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    body: RulePatchRequest,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    rule = await db.get(DetectionRuleModel, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail="Không tìm thấy quy tắc.")
    if body.enabled is not None:
        rule.enabled = body.enabled
    if body.auto_block is not None:
        rule.auto_block = body.auto_block
    if body.threshold_value is not None and body.threshold_value > 0:
        rule.threshold_value = body.threshold_value
    if body.block_ttl_minutes is not None and body.block_ttl_minutes >= 0:
        rule.block_ttl_minutes = body.block_ttl_minutes
    await db.commit()
    return {"ok": True, "rule_id": rule_id}


async def _consume_ws_ticket(ticket: str | None) -> bool:
    if not ticket:
        return False
    redis_key = f"sentinel:wsticket:{ticket}"
    try:
        val = await redis_client.eval(CONSUME_WS_TICKET_LUA, 1, redis_key)
        return val is not None
    except redis.RedisError as exc:
        logger.warning("Redis WS ticket consume fallback: %s", exc)
        exp = ws_tickets_fallback.pop(ticket, 0.0)
        return exp > time.time()


@app.websocket("/ws/alerts")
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

    if not await _consume_ws_ticket(ticket):
        await websocket.close(code=1008, reason="Unauthorized WebSocket ticket")
        return

    await websocket.accept()
    active_websockets.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_websockets.discard(websocket)
