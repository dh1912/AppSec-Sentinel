"""Shared runtime state, Pydantic request models, retention, FIM leader lock, and WS helpers."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, cast

from fastapi import WebSocket
from pydantic import BaseModel, Field, field_validator
import redis.asyncio as redis
from sqlalchemy import delete, desc, func, select
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime
from app.core.config import settings
from app.core.db import AttackEventModel, AuditLogModel
from app.core.security import hash_password

logger = logging.getLogger("appsec.api")

MAX_FALLBACK_RATE_BUCKETS = runtime.MAX_FALLBACK_RATE_BUCKETS
MAX_FALLBACK_TICKETS = runtime.MAX_FALLBACK_TICKETS
MAX_FALLBACK_REVOKED = runtime.MAX_FALLBACK_REVOKED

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

FIM_LEADER_KEY = "sentinel:fim:leader"
FIM_LEADER_TTL_SECONDS = 30
FIM_LEADER_RENEW_INTERVAL = 15.0
FIM_LEADER_ACQUIRE_INTERVAL = 10.0
FIM_LEADER_RENEW_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('EXPIRE', KEYS[1], tonumber(ARGV[2]))
end
return 0
"""
FIM_LEADER_RELEASE_LUA = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""

GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD = 50
GLOBAL_LOCKOUT_WINDOW_SECONDS = 3600
_DUMMY_SALT_B64, _DUMMY_HASH_B64 = hash_password("appsec-sentinel-dummy-timing-guard")
UNIFORM_AUTH_ERROR = "Tên đăng nhập, mật khẩu hoặc mã 2FA không chính xác."

redis_client = runtime.redis_client
active_websockets: set[WebSocket] = set()
fim_baselines_state: dict[str, str] = {}
ws_tickets_fallback: dict[str, float] = {}
revoked_tokens_fallback: dict[str, float] = {}
auth_attempts_fallback: dict[str, list[float]] = defaultdict(list)
auth_user_attempts_fallback: dict[str, list[float]] = defaultdict(list)
login_failures_fallback: dict[str, list[float]] = defaultdict(list)
account_lockouts_fallback: dict[str, float] = {}
account_strikes_fallback: dict[str, int] = defaultdict(int)
twofa_attempts_fallback: dict[str, list[float]] = defaultdict(list)
twofa_failures_fallback: dict[str, list[float]] = defaultdict(list)
twofa_lockouts_fallback: dict[str, float] = {}
twofa_strikes_fallback: dict[str, int] = defaultdict(int)
audit_login_throttle_fallback: dict[str, float] = {}
audit_login_suppressed_fallback: dict[str, int] = defaultdict(int)
auth_fallback_lock = asyncio.Lock()
vuln_scan_lock = asyncio.Lock()


USERNAME_RE = r"^\.*[a-zA-Z0-9_-][a-zA-Z0-9._-]*$"


class AuthCredentialsRequest(BaseModel):
    username: str = Field(default="admin", min_length=2, max_length=64, pattern=USERNAME_RE)
    password: str = Field(..., min_length=6, max_length=128)
    totp_code: str | None = Field(default=None, max_length=32)

    @field_validator("password")
    @classmethod
    def validate_password_for_env(cls, value: str) -> str:
        clean = value.strip()
        min_len = 10 if settings.app_env.strip().lower() == "production" else 6
        if len(clean) < min_len:
            raise ValueError(f"Mật khẩu phải có ít nhất {min_len} ký tự.")
        return clean


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64, pattern=USERNAME_RE)
    password: str = Field(..., min_length=10, max_length=128)
    role: Literal["viewer", "analyst", "admin"] = "analyst"


class UserRolePatchRequest(BaseModel):
    role: Literal["viewer", "analyst", "admin"]


class UserPasswordResetRequest(BaseModel):
    password: str = Field(..., min_length=10, max_length=128)


class SelfPasswordChangeRequest(BaseModel):
    old_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)


class TotpSetupRequest(BaseModel):
    current_code: str | None = Field(default=None, max_length=12)


class TotpVerifyRequest(BaseModel):
    code: str = Field(..., pattern=r"^[0-9]{6}$")


class IngestRequest(BaseModel):
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"] = "POST"
    endpoint: str = Field(..., min_length=1, max_length=2000)
    payload: str = Field(..., max_length=8192)
    status_code: int = Field(default=200, ge=100, le=599)
    origin: str = Field(default="Authenticated Ingest", max_length=64)


class FimAlertRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=4096)
    baseline_sha256: str = Field(default="", pattern=r"^[a-f0-9]{0,64}$")
    current_sha256: str = Field(default="", pattern=r"^[a-f0-9]{0,64}$")
    status: Literal["Modified", "Missing", "PendingApproval"] = "Modified"


class FimAddRequest(BaseModel):
    path: str = Field(..., min_length=1, max_length=4096)
    service: str = Field(default="Watched App Service", max_length=64)


class FimActionRequest(BaseModel):
    mode: Literal["recheck_file", "accept_new_baseline"] = "recheck_file"


class EventActionRequest(BaseModel):
    action: str


class BlockIpRequest(BaseModel):
    """Yêu cầu chặn IP thủ công. ttl_minutes=0 nghĩa là chặn vĩnh viễn (không hết hạn TTL)."""

    ip: str = Field(..., min_length=2, max_length=64)
    reason: str = Field(default="Chặn thủ công qua SOC", max_length=500)
    layer: Literal["WAF Nginx", "Firewall iptables"] = "WAF Nginx"
    ttl_minutes: int = Field(default=60, ge=0, le=525600)


class WhitelistRequest(BaseModel):
    ip: str = Field(..., min_length=2, max_length=64)
    label: str = Field(default="IP tin cậy", max_length=255)


class RulePatchRequest(BaseModel):
    enabled: bool | None = None
    auto_block: bool | None = None
    block_request: bool | None = None
    threshold_value: int | None = Field(default=None, ge=1, le=100000)
    block_ttl_minutes: int | None = Field(default=None, ge=0, le=525600)
    mode: Literal["enforce", "detect_only"] | None = None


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


async def acquire_fim_leader_lock(worker_id: str) -> bool:
    try:
        acquired = await runtime.redis_client.set(FIM_LEADER_KEY, worker_id, nx=True, ex=FIM_LEADER_TTL_SECONDS)
        return bool(acquired)
    except redis.RedisError as exc:
        logger.warning("Redis FIM leader lock unavailable, falling back to local observer: %s", exc)
        return True


async def _fim_leader_renew_loop(worker_id: str, renew_interval: float = FIM_LEADER_RENEW_INTERVAL) -> bool:
    while True:
        await asyncio.sleep(renew_interval)
        try:
            renewed = await runtime.redis_client.eval(
                FIM_LEADER_RENEW_LUA,
                1,
                FIM_LEADER_KEY,
                worker_id,
                str(FIM_LEADER_TTL_SECONDS),
            )
            if not int(renewed or 0):
                logger.warning("Worker %s mất FIM leader lock; dừng observer để nhường leader mới.", worker_id)
                return False
        except asyncio.CancelledError:
            raise
        except redis.RedisError as exc:
            logger.warning("Failed to renew FIM leader lock: %s", exc)


async def _fim_leader_acquire_loop(
    worker_id: str,
    baselines: dict[str, str],
    ingest_url: str,
    *,
    acquire_interval: float = FIM_LEADER_ACQUIRE_INTERVAL,
    renew_interval: float = FIM_LEADER_RENEW_INTERVAL,
    max_cycles: int | None = None,
) -> None:
    """Vòng lặp bầu chọn/chuyển đổi FIM leader: worker dự phòng tự tiếp quản khi leader cũ mất lock."""
    cycles = 0
    while max_cycles is None or cycles < max_cycles:
        cycles += 1
        observer = None
        is_leader = await acquire_fim_leader_lock(worker_id)
        try:
            if is_leader:
                logger.info("Worker %s trở thành FIM leader.", worker_id)
                observer = runtime.start_fim_observer(
                    settings.fim_watch_paths,
                    ingest_url,
                    baselines=baselines,
                    fim_token=settings.fim_agent_token,
                )
                await _fim_leader_renew_loop(worker_id, renew_interval=renew_interval)
        except asyncio.CancelledError:
            raise
        finally:
            if observer is not None:
                with contextlib.suppress(Exception):
                    observer.stop()
                    observer.join(timeout=2)
            if is_leader:
                with contextlib.suppress(Exception):
                    await runtime.redis_client.eval(FIM_LEADER_RELEASE_LUA, 1, FIM_LEADER_KEY, worker_id)

        if max_cycles is not None and cycles >= max_cycles:
            break
        await asyncio.sleep(acquire_interval)


async def _publish_fim_sync(
    path: str,
    baseline_sha256: str,
    baselines: dict[str, str] | None = None,
) -> None:
    real_path = os.path.realpath(path)
    abs_path = os.path.abspath(path)
    target_baselines = baselines if isinstance(baselines, dict) else fim_baselines_state
    target_baselines[real_path] = baseline_sha256
    target_baselines[abs_path] = baseline_sha256
    target_baselines[path] = baseline_sha256
    fim_baselines_state[real_path] = baseline_sha256
    fim_baselines_state[abs_path] = baseline_sha256
    fim_baselines_state[path] = baseline_sha256
    try:
        await runtime.redis_client.publish(
            "sentinel:fim_sync",
            json.dumps({"path": real_path, "raw_path": path, "baseline_sha256": baseline_sha256}),
        )
    except redis.RedisError as exc:
        logger.warning("Failed to publish FIM sync event for %s: %s", real_path, exc)


async def enforce_db_retention(db: AsyncSession) -> int:
    """Giới hạn tuổi và tổng số bản ghi attack_events và audit_logs để tránh phình PostgreSQL."""
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=max(1, settings.event_retention_days))
    res = await db.execute(delete(AttackEventModel).where(AttackEventModel.occurred_at < cutoff))
    deleted = cast(CursorResult[Any], res).rowcount or 0

    total_events = (await db.execute(select(func.count(AttackEventModel.id)))).scalar_one()
    if total_events > settings.max_attack_events:
        keep_cutoff_ids = (
            select(AttackEventModel.id)
            .order_by(desc(AttackEventModel.occurred_at), desc(AttackEventModel.id))
            .limit(settings.max_attack_events)
        )
        cap_res = await db.execute(delete(AttackEventModel).where(AttackEventModel.id.not_in(keep_cutoff_ids)))
        deleted += cast(CursorResult[Any], cap_res).rowcount or 0

    audit_cutoff = now - timedelta(days=max(1, settings.audit_retention_days))
    audit_res = await db.execute(delete(AuditLogModel).where(AuditLogModel.occurred_at < audit_cutoff))
    deleted += cast(CursorResult[Any], audit_res).rowcount or 0

    total_audits = (await db.execute(select(func.count(AuditLogModel.id)))).scalar_one()
    if total_audits > settings.max_audit_logs:
        keep_audit_ids = (
            select(AuditLogModel.id)
            .order_by(desc(AuditLogModel.occurred_at), desc(AuditLogModel.id))
            .limit(settings.max_audit_logs)
        )
        audit_cap_res = await db.execute(delete(AuditLogModel).where(AuditLogModel.id.not_in(keep_audit_ids)))
        deleted += cast(CursorResult[Any], audit_cap_res).rowcount or 0

    if deleted > 0:
        await db.commit()
    return deleted


async def _send_ws_with_timeout(ws: WebSocket, raw_data: str) -> WebSocket | None:
    try:
        await asyncio.wait_for(ws.send_text(raw_data), timeout=2.0)
        return None
    except Exception:
        # Intentional: any send/timeout/disconnect error drops only this slow or dead WebSocket client.
        logger.debug("WebSocket send failed; dropping client connection.", exc_info=True)
        return ws


async def _broadcast_ws_message(raw_data: str) -> None:
    targets = list(active_websockets)
    if not targets:
        return
    results = await asyncio.gather(*(_send_ws_with_timeout(ws, raw_data) for ws in targets))
    for failed_ws in results:
        if failed_ws is not None:
            active_websockets.discard(failed_ws)
