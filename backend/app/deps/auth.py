"""Authentication, RBAC, bearer revocation, lockout, and rate-limiting dependencies."""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time

from fastapi import Depends, Header, HTTPException, Request
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime
from app.core.config import settings
from app.core.db import UserAccountModel, get_db
from app.core.security import VALID_RBAC_ROLES, is_trusted_proxy_ip, resolve_trusted_client_ip, verify_bearer_token
from app.deps import security_events
from app.deps.bff import verify_bff_headers_and_nonce
from app.deps.state import (
    GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD,
    GLOBAL_LOCKOUT_WINDOW_SECONDS,
    RATE_LIMIT_LUA,
    _prune_expiring_dict,
    _prune_fallback_buckets,
    account_lockouts_fallback,
    account_strikes_fallback,
    auth_attempts_fallback,
    auth_fallback_lock,
    auth_user_attempts_fallback,
    login_failures_fallback,
    revoked_tokens_fallback,
    twofa_attempts_fallback,
    twofa_failures_fallback,
    twofa_lockouts_fallback,
    twofa_strikes_fallback,
)

logger = logging.getLogger("appsec.api")


def _get_trusted_ip(request: Request) -> str:
    peer_ip = request.client.host if request.client else "127.0.0.1"
    return resolve_trusted_client_ip(
        peer_ip=peer_ip,
        x_forwarded_for=request.headers.get("x-forwarded-for"),
        x_real_ip=request.headers.get("x-real-ip"),
        trusted_cidrs=settings.trusted_proxies,
    )


def _safe_client_ip(request: Request | None) -> str:
    if request is None:
        return ""
    return _get_trusted_ip(request)


async def _enforce_auth_rate_limit(client_ip: str) -> None:
    now = time.time()
    key = f"sentinel:ratelimit:auth:{client_ip}"
    try:
        member = f"{now}:{secrets.token_hex(4)}"
        allowed = await runtime.redis_client.eval(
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
            max_buckets = runtime.MAX_FALLBACK_RATE_BUCKETS
            if client_ip not in auth_attempts_fallback and len(auth_attempts_fallback) >= max_buckets:
                excess = len(auth_attempts_fallback) - max_buckets + 1
                for old_ip in list(auth_attempts_fallback.keys())[:excess]:
                    auth_attempts_fallback.pop(old_ip, None)
            recent.append(now)
            auth_attempts_fallback[client_ip] = recent


known_good_login_ips_fallback: dict[str, float] = {}


async def _mark_known_good_login_ip(username: str, client_ip: str) -> None:
    """Remember a recently successful full-auth login IP (skipping trusted proxies/BFF IPs) with bounded TTL."""
    clean_user = (username or "").strip().lower()
    if not clean_user or not client_ip:
        return
    if is_trusted_proxy_ip(client_ip, settings.trusted_proxies):
        return
    ttl_hours = max(1, int(getattr(settings, "known_good_ip_ttl_hours", 24) or 24))
    ttl_seconds = ttl_hours * 3600
    key = f"sentinel:known_ok_ip:{clean_user}:{client_ip}"
    try:
        await runtime.redis_client.setex(key, ttl_seconds, "1")
    except redis.RedisError:
        pass
    known_good_login_ips_fallback[f"{clean_user}:{client_ip}"] = time.time() + ttl_seconds


async def _clear_known_good_login_ips(username: str) -> None:
    """Invalidate all remembered known-good login IPs for a user after credential or role changes."""
    clean_user = (username or "").strip().lower()
    if not clean_user:
        return
    prefix = f"{clean_user}:"
    for fb_key in [k for k in list(known_good_login_ips_fallback.keys()) if k.startswith(prefix)]:
        known_good_login_ips_fallback.pop(fb_key, None)
    pattern = f"sentinel:known_ok_ip:{clean_user}:*"
    try:
        keys_to_delete: list[str] = []
        if hasattr(runtime.redis_client, "scan_iter"):
            async for k in runtime.redis_client.scan_iter(match=pattern):
                keys_to_delete.append(k)
        if keys_to_delete:
            await runtime.redis_client.delete(*keys_to_delete)
    except redis.RedisError:
        pass


async def _is_known_good_login_ip(username: str, client_ip: str) -> bool:
    clean_user = (username or "").strip().lower()
    if not clean_user or not client_ip:
        return False
    if is_trusted_proxy_ip(client_ip, settings.trusted_proxies):
        return False
    key = f"sentinel:known_ok_ip:{clean_user}:{client_ip}"
    try:
        if await runtime.redis_client.exists(key):
            return True
    except redis.RedisError:
        pass
    return known_good_login_ips_fallback.get(f"{clean_user}:{client_ip}", 0.0) > time.time()


async def _record_username_login_failure(username: str, client_ip: str = "") -> None:
    """Increment per-(username, IP) failed login counter (never called on successful logins)."""
    clean_user = (username or "").strip().lower()
    if not clean_user:
        return
    ip_scope = client_ip or "unknown"
    user_hash = hashlib.sha256(clean_user.encode("utf-8")).hexdigest()[:16]
    bucket_id = f"{user_hash}:{ip_scope}"
    now = time.time()
    key = f"sentinel:ratelimit:auth_user_fail:{bucket_id}"
    try:
        member = f"{now}:{secrets.token_hex(4)}"
        await runtime.redis_client.eval(
            RATE_LIMIT_LUA,
            1,
            key,
            str(now),
            str(now - 60.0),
            "100000",
            member,
            "65",
        )
        return
    except redis.RedisError:
        async with auth_fallback_lock:
            cutoff = now - 60.0
            recent = [ts for ts in auth_user_attempts_fallback.get(bucket_id, []) if ts >= cutoff]
            recent.append(now)
            auth_user_attempts_fallback[bucket_id] = recent


async def _enforce_auth_username_rate_limit(username: str, client_ip: str = "") -> None:
    """Throttle repeated FAILED login attempts per (username, IP) so attackers cannot DoS admin logins."""
    clean_user = (username or "").strip().lower()
    if not clean_user:
        return
    ip_scope = client_ip or "unknown"
    user_hash = hashlib.sha256(clean_user.encode("utf-8")).hexdigest()[:16]
    bucket_id = f"{user_hash}:{ip_scope}"
    limit = max(1, int(getattr(settings, "auth_rate_limit_per_user_per_min", 10)))
    now = time.time()
    key = f"sentinel:ratelimit:auth_user_fail:{bucket_id}"
    try:
        count = int(await runtime.redis_client.zcount(key, str(now - 60.0), "+inf"))
        if count >= limit:
            raise HTTPException(
                status_code=429,
                detail="Quá nhiều yêu cầu xác thực thất bại cho tài khoản này. Vui lòng thử lại sau 1 phút.",
            )
        return
    except redis.RedisError as exc:
        logger.warning("Redis username rate limit fallback activated for hash=%s: %s", user_hash, exc)
        async with auth_fallback_lock:
            cutoff = now - 60.0
            for k in list(auth_user_attempts_fallback.keys()):
                fresh = [ts for ts in auth_user_attempts_fallback[k] if ts >= cutoff]
                if fresh:
                    auth_user_attempts_fallback[k] = fresh
                else:
                    auth_user_attempts_fallback.pop(k, None)
            recent = [ts for ts in auth_user_attempts_fallback.get(bucket_id, []) if ts >= cutoff]
            if len(recent) >= limit:
                raise HTTPException(
                    status_code=429,
                    detail="Quá nhiều yêu cầu xác thực thất bại cho tài khoản này. Vui lòng thử lại sau 1 phút.",
                )


async def _enforce_fim_alert_rate_limit(scope_key: str) -> None:
    now = time.time()
    key = f"sentinel:ratelimit:fim:{scope_key}"
    try:
        member = f"{now}:{secrets.token_hex(4)}"
        allowed = await runtime.redis_client.eval(
            RATE_LIMIT_LUA,
            1,
            key,
            str(now),
            str(now - 60.0),
            str(settings.fim_alert_rate_limit_per_min),
            member,
            "65",
        )
        if not int(allowed):
            raise HTTPException(status_code=429, detail="Quá nhiều cảnh báo FIM trong 1 phút.")
    except redis.RedisError as exc:
        if settings.fail_closed_on_redis_error:
            raise HTTPException(
                status_code=503,
                detail="Dịch vụ giới hạn tần suất FIM tạm thời gián đoạn (Redis không khả dụng).",
            ) from exc


async def _reject_if_ip_blocked(client_ip: str) -> None:
    try:
        if await runtime.redis_client.exists(f"sentinel:blocked:{client_ip}"):
            raise HTTPException(
                status_code=403,
                detail=f"IP {client_ip} đã bị chặn bởi AppSec Sentinel WAF.",
            )
    except redis.RedisError as exc:
        if settings.fail_closed_on_redis_error:
            raise HTTPException(
                status_code=503,
                detail="Dịch vụ kiểm tra chặn IP tạm thời gián đoạn (Redis không khả dụng).",
            ) from exc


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
        await runtime.redis_client.setex(f"sentinel:revoked:{jti}", ttl, "1")
    except redis.RedisError as exc:
        logger.warning("Redis token revocation fallback for %s: %s", jti, exc)
    _prune_expiring_dict(revoked_tokens_fallback, runtime.MAX_FALLBACK_REVOKED, now)
    revoked_tokens_fallback[jti] = exp


async def _is_token_revoked(jti: str) -> bool:
    if not jti:
        return False
    now = time.time()
    if revoked_tokens_fallback.get(jti, 0) > now:
        return True
    try:
        return bool(await runtime.redis_client.exists(f"sentinel:revoked:{jti}"))
    except redis.RedisError as exc:
        if settings.fail_closed_on_redis_error:
            raise HTTPException(
                status_code=503,
                detail="Dịch vụ kiểm tra phiên đăng nhập tạm thời gián đoạn (Redis không khả dụng).",
            ) from exc
        return False


async def _check_account_lockout(username: str, client_ip: str = "") -> None:
    ip_scope = client_ip or "unknown"
    ip_lock_key = f"sentinel:lockout:ip:{username}:{ip_scope}"
    global_lock_key = f"sentinel:lockout:global:{username}"
    try:
        if await runtime.redis_client.exists(ip_lock_key):
            raise HTTPException(
                status_code=423,
                detail="Tài khoản tạm thời bị khóa do đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )
        if await runtime.redis_client.exists(global_lock_key):
            if await _is_known_good_login_ip(username, ip_scope):
                return
            raise HTTPException(
                status_code=423,
                detail="Tài khoản tạm thời bị khóa do đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )
        return
    except redis.RedisError:
        if settings.fail_closed_on_redis_error:
            raise HTTPException(
                status_code=503,
                detail="Dịch vụ kiểm tra khóa tài khoản tạm thời gián đoạn (Redis không khả dụng).",
            )
        now = time.time()
        _prune_expiring_dict(account_lockouts_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
        pair_key = f"ip:{username}:{ip_scope}"
        global_key = f"global:{username}"
        if account_lockouts_fallback.get(pair_key, 0.0) > now:
            raise HTTPException(
                status_code=423,
                detail="Tài khoản tạm thời bị khóa do đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )
        if account_lockouts_fallback.get(global_key, 0.0) > now:
            if await _is_known_good_login_ip(username, ip_scope):
                return
            raise HTTPException(
                status_code=423,
                detail="Tài khoản tạm thời bị khóa do đăng nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )


async def _record_login_failure(username: str, client_ip: str = "") -> None:
    ip_scope = client_ip or "unknown"
    threshold = max(1, settings.account_lockout_threshold)
    base_lock_seconds = max(60, settings.account_lockout_minutes * 60)
    pair_key = f"ip:{username}:{ip_scope}"
    fail_key = f"sentinel:loginfail:ip:{username}:{ip_scope}"
    lock_key = f"sentinel:lockout:ip:{username}:{ip_scope}"
    strike_key = f"sentinel:lockout_strikes:ip:{username}:{ip_scope}"
    global_fail_key = f"sentinel:loginfail:global:{username}"
    global_lock_key = f"sentinel:lockout:global:{username}"
    try:
        count = int(await runtime.redis_client.incr(fail_key))
        await runtime.redis_client.expire(fail_key, base_lock_seconds)
        if count >= threshold:
            strikes = int(await runtime.redis_client.incr(strike_key))
            await runtime.redis_client.expire(strike_key, 86400)
            exp_ttl = min(3600, base_lock_seconds * (2 ** min(max(0, strikes - 1), 3)))
            await runtime.redis_client.setex(lock_key, exp_ttl, "1")

        global_count = int(await runtime.redis_client.incr(global_fail_key))
        await runtime.redis_client.expire(global_fail_key, GLOBAL_LOCKOUT_WINDOW_SECONDS)
        if global_count >= GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD:
            await runtime.redis_client.setex(global_lock_key, base_lock_seconds, "1")
        return
    except redis.RedisError:
        now = time.time()
        async with auth_fallback_lock:
            recent = [ts for ts in login_failures_fallback.get(pair_key, []) if ts >= now - base_lock_seconds]
            recent.append(now)
            login_failures_fallback[pair_key] = recent
            if len(recent) >= threshold:
                account_strikes_fallback[pair_key] += 1
                exp_ttl = min(3600, base_lock_seconds * (2 ** min(account_strikes_fallback[pair_key] - 1, 3)))
                _prune_expiring_dict(account_lockouts_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
                account_lockouts_fallback[pair_key] = now + exp_ttl

            g_key = f"global:{username}"
            g_recent = [
                ts
                for ts in login_failures_fallback.get(g_key, [])
                if ts >= now - GLOBAL_LOCKOUT_WINDOW_SECONDS
            ]
            g_recent.append(now)
            login_failures_fallback[g_key] = g_recent
            if len(g_recent) >= GLOBAL_ACCOUNT_LOCKOUT_THRESHOLD:
                _prune_expiring_dict(account_lockouts_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
                account_lockouts_fallback[g_key] = now + base_lock_seconds


async def _clear_login_failures(username: str, client_ip: str = "") -> None:
    ip_scope = client_ip or "unknown"
    pair_key = f"ip:{username}:{ip_scope}"
    try:
        await runtime.redis_client.delete(
            f"sentinel:loginfail:ip:{username}:{ip_scope}",
            f"sentinel:lockout:ip:{username}:{ip_scope}",
            f"sentinel:lockout_strikes:ip:{username}:{ip_scope}",
        )
    except redis.RedisError:
        pass
    login_failures_fallback.pop(pair_key, None)
    account_lockouts_fallback.pop(pair_key, None)
    account_strikes_fallback.pop(pair_key, None)


async def _enforce_2fa_rate_limit(
    username: str,
    client_ip: str = "",
    *,
    db: AsyncSession | None = None,
    action: str = "auth_2fa",
    user_role: str = "viewer",
) -> None:
    """Rate limit 2FA setup/verify requests per (username, IP) using dedicated Redis keys and audit logging."""
    clean_user = (username or "").strip().lower() or "unknown"
    ip_scope = client_ip or "unknown"
    user_hash = hashlib.sha256(clean_user.encode("utf-8")).hexdigest()[:16]
    bucket_id = f"{user_hash}:{ip_scope}"
    limit = max(1, int(getattr(settings, "auth_rate_limit_per_user_per_min", 10)))
    now = time.time()
    key = f"sentinel:ratelimit:2fa:{bucket_id}"
    exceeded = False
    try:
        member = f"{now}:{secrets.token_hex(4)}"
        allowed = await runtime.redis_client.eval(
            RATE_LIMIT_LUA,
            1,
            key,
            str(now),
            str(now - 60.0),
            str(limit),
            member,
            "65",
        )
        if not int(allowed):
            exceeded = True
    except redis.RedisError as exc:
        logger.warning("Redis 2FA rate limit fallback activated for hash=%s: %s", user_hash, exc)
        async with auth_fallback_lock:
            cutoff = now - 60.0
            for k in list(twofa_attempts_fallback.keys()):
                fresh = [ts for ts in twofa_attempts_fallback[k] if ts >= cutoff]
                if fresh:
                    twofa_attempts_fallback[k] = fresh
                else:
                    twofa_attempts_fallback.pop(k, None)
            recent = [ts for ts in twofa_attempts_fallback.get(bucket_id, []) if ts >= cutoff]
            if len(recent) >= limit:
                exceeded = True
            else:
                recent.append(now)
                twofa_attempts_fallback[bucket_id] = recent
    if exceeded:
        if db is not None:
            await security_events._write_audit_log(
                db,
                actor=username or "unknown",
                actor_role=user_role,
                action=f"{action}_rate_limited",
                target=username or "unknown",
                ip_address=client_ip,
                outcome="denied",
            )
        raise HTTPException(
            status_code=429,
            detail="Quá nhiều yêu cầu xác thực 2FA. Vui lòng thử lại sau 1 phút.",
        )


async def _check_2fa_lockout(username: str, client_ip: str = "") -> None:
    clean_user = (username or "").strip().lower() or "unknown"
    ip_scope = client_ip or "unknown"
    lock_key = f"sentinel:lockout:2fa:{clean_user}:{ip_scope}"
    try:
        if await runtime.redis_client.exists(lock_key):
            raise HTTPException(
                status_code=423,
                detail="Thao tác 2FA tạm thời bị khóa do nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )
        return
    except redis.RedisError as exc:
        if settings.fail_closed_on_redis_error:
            raise HTTPException(
                status_code=503,
                detail="Dịch vụ kiểm tra khóa 2FA tạm thời gián đoạn (Redis không khả dụng).",
            ) from exc
        now = time.time()
        _prune_expiring_dict(twofa_lockouts_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
        if twofa_lockouts_fallback.get(f"{clean_user}:{ip_scope}", 0.0) > now:
            raise HTTPException(
                status_code=423,
                detail="Thao tác 2FA tạm thời bị khóa do nhập sai quá nhiều lần. Vui lòng thử lại sau.",
            )


async def _record_2fa_failure(
    username: str,
    client_ip: str = "",
    *,
    db: AsyncSession | None = None,
    action: str = "auth_2fa",
    user_role: str = "viewer",
) -> bool:
    """Record a failed 2FA verification attempt; returns True when lockout threshold is reached."""
    clean_user = (username or "").strip().lower() or "unknown"
    ip_scope = client_ip or "unknown"
    threshold = max(1, settings.account_lockout_threshold)
    base_lock_seconds = max(60, settings.account_lockout_minutes * 60)
    pair_key = f"{clean_user}:{ip_scope}"
    fail_key = f"sentinel:2fafail:{pair_key}"
    lock_key = f"sentinel:lockout:2fa:{pair_key}"
    strike_key = f"sentinel:2fastrikes:{pair_key}"
    locked_now = False
    try:
        count = int(await runtime.redis_client.incr(fail_key))
        await runtime.redis_client.expire(fail_key, base_lock_seconds)
        if count >= threshold:
            strikes = int(await runtime.redis_client.incr(strike_key))
            await runtime.redis_client.expire(strike_key, 86400)
            exp_ttl = min(3600, base_lock_seconds * (2 ** min(max(0, strikes - 1), 3)))
            await runtime.redis_client.setex(lock_key, exp_ttl, "1")
            locked_now = True
    except redis.RedisError:
        now = time.time()
        async with auth_fallback_lock:
            recent = [ts for ts in twofa_failures_fallback.get(pair_key, []) if ts >= now - base_lock_seconds]
            recent.append(now)
            twofa_failures_fallback[pair_key] = recent
            if len(recent) >= threshold:
                twofa_strikes_fallback[pair_key] += 1
                exp_ttl = min(3600, base_lock_seconds * (2 ** min(twofa_strikes_fallback[pair_key] - 1, 3)))
                _prune_expiring_dict(twofa_lockouts_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
                twofa_lockouts_fallback[pair_key] = now + exp_ttl
                locked_now = True
    if locked_now and db is not None:
        await security_events._write_audit_log(
            db,
            actor=username or "unknown",
            actor_role=user_role,
            action=f"{action}_lockout",
            target=username or "unknown",
            ip_address=client_ip,
            outcome="denied",
        )
    return locked_now


async def _clear_2fa_failures(username: str, client_ip: str = "") -> None:
    clean_user = (username or "").strip().lower() or "unknown"
    ip_scope = client_ip or "unknown"
    pair_key = f"{clean_user}:{ip_scope}"
    try:
        await runtime.redis_client.delete(
            f"sentinel:2fafail:{pair_key}",
            f"sentinel:lockout:2fa:{pair_key}",
            f"sentinel:2fastrikes:{pair_key}",
        )
    except redis.RedisError:
        pass
    twofa_failures_fallback.pop(pair_key, None)
    twofa_lockouts_fallback.pop(pair_key, None)
    twofa_strikes_fallback.pop(pair_key, None)


def require_role(
    *allowed_roles: str,
    allow_enrollment_scope: bool = False,
    allowed_scopes: tuple[str, ...] = (),
):
    effective_allowed_scopes = allowed_scopes or (("2fa_enroll", "2fa_verify") if allow_enrollment_scope else ())
    async def _dependency(
        request: Request = None,  # type: ignore[assignment]
        authorization: str | None = Header(default=None),
        x_service_token: str | None = Header(default=None),
        x_bff_key_id: str | None = Header(default=None),
        x_bff_timestamp: str | None = Header(default=None),
        x_bff_nonce: str | None = Header(default=None),
        x_bff_signature: str | None = Header(default=None),
        x_acting_user: str | None = Header(default=None),
        x_acting_role: str | None = Header(default=None),
        x_acting_ver: str | None = Header(default=None),
        db: AsyncSession = Depends(get_db),
    ) -> dict:
        req_method = request.method if request is not None else "GET"
        req_path = request.url.path if request is not None else "/api/v1/snapshot"
        req_query = request.url.query if request is not None else ""
        peer_ip = request.client.host if request is not None and request.client else "127.0.0.1"

        if isinstance(x_service_token, str) and x_service_token.strip():
            await security_events._record_throttled_security_event(
                attack_type="BFF-SIGNATURE-FAIL",
                rule_id="BFF-SIGNATURE-FAIL",
                rule_name="Cơ chế X-Service-Token kiểu cũ bị từ chối",
                source_ip=peer_ip,
                method=req_method,
                endpoint=req_path,
                matched_pattern="legacy_x_service_token",
            )
            raise HTTPException(
                status_code=401,
                detail="Cơ chế X-Service-Token kiểu cũ đã bị vô hiệu hóa; vui lòng sử dụng chữ ký BFF (X-BFF-Signature, X-BFF-Nonce, X-BFF-Timestamp, X-BFF-Key-Id).",
            )

        has_bff_headers = any(
            isinstance(h, str) and bool(h.strip())
            for h in (x_bff_key_id, x_bff_timestamp, x_bff_nonce, x_bff_signature)
        )
        if has_bff_headers:
            return await verify_bff_headers_and_nonce(
                request=request,
                req_method=req_method,
                req_path=req_path,
                req_query=req_query,
                peer_ip=peer_ip,
                x_bff_key_id=x_bff_key_id,
                x_bff_timestamp=x_bff_timestamp,
                x_bff_nonce=x_bff_nonce,
                x_bff_signature=x_bff_signature,
                x_acting_user=x_acting_user,
                x_acting_role=x_acting_role,
                x_acting_ver=x_acting_ver,
                allowed_roles=allowed_roles,
                db=db,
            )

        token = _extract_bearer_token(authorization)
        previous = [settings.soc_token_secret_previous] if settings.soc_token_secret_previous.strip() else None
        payload = verify_bearer_token(
            token,
            settings.soc_token_secret,
            previous_secrets=previous,
        )
        if not payload:
            raise HTTPException(status_code=401, detail="Phiên đăng nhập không hợp lệ hoặc đã hết hạn.")
        jti = str(payload.get("jti", ""))
        if await _is_token_revoked(jti):
            raise HTTPException(status_code=401, detail="Phiên đăng nhập đã bị thu hồi.")
        raw_role = payload.get("role")
        if not isinstance(raw_role, str) or raw_role not in VALID_RBAC_ROLES:
            raise HTTPException(status_code=401, detail="Token thiếu hoặc sai thông tin vai trò (role).")

        token_scope = payload.get("scope")
        if token_scope is not None and token_scope not in effective_allowed_scopes:
            raise HTTPException(
                status_code=403,
                detail="Token ghi danh 2FA chỉ được phép sử dụng cho bước thiết lập/xác minh 2FA tương ứng.",
            )

        effective_role = raw_role
        sub = str(payload.get("sub", ""))
        is_builtin_admin = sub in ("admin", "soc-admin")
        if sub and not payload.get("service"):
            if db is None:
                raise HTTPException(
                    status_code=500,
                    detail="Thiếu phiên cơ sở dữ liệu để xác thực tài khoản.",
                )
            user_row = await db.get(UserAccountModel, sub)
            if user_row is None and not is_builtin_admin:
                raise HTTPException(status_code=401, detail="Tài khoản không còn tồn tại hoặc đã bị vô hiệu hóa.")
            if user_row is not None:
                db_ver = int(getattr(user_row, "token_version", 1) or 1)
                tok_ver = int(payload.get("ver", 1) or 1)
                if tok_ver != db_ver:
                    raise HTTPException(status_code=401, detail="Phiên đăng nhập đã bị thu hồi do thay đổi bảo mật tài khoản.")
                db_role = getattr(user_row, "role", None)
                if isinstance(db_role, str) and db_role in VALID_RBAC_ROLES:
                    effective_role = db_role

        if allowed_roles and effective_role not in allowed_roles:
            raise HTTPException(status_code=403, detail="Tài khoản không đủ quyền thực hiện thao tác này.")
        return {**payload, "role": effective_role}

    return _dependency


require_admin_auth = require_role("admin")
require_analyst_auth = require_role("analyst", "admin")
require_viewer_auth = require_role("viewer", "analyst", "admin")
require_enrollment_or_viewer_auth = require_role("viewer", "analyst", "admin", allow_enrollment_scope=True)
require_enrollment_setup_or_viewer_auth = require_role(
    "viewer", "analyst", "admin", allowed_scopes=("2fa_enroll",)
)
require_enrollment_verify_or_viewer_auth = require_role(
    "viewer", "analyst", "admin", allowed_scopes=("2fa_enroll", "2fa_verify")
)


async def require_fim_or_admin_auth(
    request: Request = None,  # type: ignore[assignment]
    x_fim_token: str | None = Header(default=None),
    authorization: str | None = Header(default=None),
    db: AsyncSession = Depends(get_db),
) -> str:
    expected_fim = (settings.fim_agent_token or "").strip()
    if (
        expected_fim
        and isinstance(x_fim_token, str)
        and hmac.compare_digest(x_fim_token.strip().encode("utf-8"), expected_fim.encode("utf-8"))
    ):
        token_digest = hashlib.sha256(x_fim_token.strip().encode("utf-8")).hexdigest()[:12]
        return f"fim:{token_digest}"
    if isinstance(authorization, str) and authorization:
        await require_admin_auth(
            request=request,
            authorization=authorization,
            x_service_token=None,
            x_bff_key_id=None,
            x_bff_timestamp=None,
            x_bff_nonce=None,
            x_bff_signature=None,
            x_acting_user=None,
            x_acting_role=None,
            x_acting_ver=None,
            db=db,
        )
        return "admin"
    raise HTTPException(status_code=401, detail="Thiếu xác thực FIM agent hoặc quản trị viên.")
