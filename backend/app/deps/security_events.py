"""Throttled security telemetry events and structured audit log helpers."""

from __future__ import annotations

import json
import logging
import time
import uuid

import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime
from app.core.db import AttackEventModel, AuditLogModel
from app.core.security import redact_sensitive_text
from app.core.throttle import BoundedTTLCache
from app.deps.state import (
    _prune_expiring_dict,
    audit_login_suppressed_fallback,
    audit_login_throttle_fallback,
)

logger = logging.getLogger("appsec.api")

_SECURITY_EVENT_THROTTLE_SECONDS = 30.0
_SECURITY_EVENT_THROTTLE = BoundedTTLCache(maxsize=2048, ttl_seconds=_SECURITY_EVENT_THROTTLE_SECONDS)


async def _write_audit_log(
    db: AsyncSession,
    *,
    actor: str,
    actor_role: str,
    action: str,
    target: str = "",
    ip_address: str = "",
    outcome: str = "success",
    details: dict | None = None,
) -> None:
    safe_target = redact_sensitive_text(target)[:255]
    safe_details = redact_sensitive_text(json.dumps(details or {}, ensure_ascii=False))
    db.add(
        AuditLogModel(
            actor=actor[:64],
            actor_role=actor_role[:24],
            action=action[:64],
            target=safe_target,
            ip_address=ip_address[:64],
            outcome=outcome[:24],
            details_json=safe_details,
        )
    )
    await db.commit()


async def _write_throttled_login_failure_audit(
    db: AsyncSession,
    *,
    username: str,
    actor_role: str,
    action: str,
    ip_address: str,
    reason: str | None = None,
) -> bool:
    """Giới hạn ghi audit đăng nhập thất bại: tối đa 1 bản ghi / 10s cho mỗi cặp (ip, username)."""
    throttle_id = f"{ip_address or 'unknown'}:{username}"
    throttle_key = f"sentinel:audit_throttle:login_fail:{throttle_id}"
    suppressed_key = f"sentinel:audit_suppressed:login_fail:{throttle_id}"
    suppressed_count = 0
    should_log = True

    try:
        acquired = await runtime.redis_client.set(throttle_key, "1", nx=True, ex=10)
        if not acquired:
            await runtime.redis_client.incr(suppressed_key)
            await runtime.redis_client.expire(suppressed_key, 300)
            should_log = False
        else:
            prev = (
                await runtime.redis_client.getdel(suppressed_key)
                if hasattr(runtime.redis_client, "getdel")
                else await runtime.redis_client.get(suppressed_key)
            )
            if prev is not None:
                if not hasattr(runtime.redis_client, "getdel"):
                    await runtime.redis_client.delete(suppressed_key)
                suppressed_count = int(prev or 0)
    except redis.RedisError:
        now = time.time()
        _prune_expiring_dict(audit_login_throttle_fallback, runtime.MAX_FALLBACK_RATE_BUCKETS, now)
        if audit_login_throttle_fallback.get(throttle_id, 0.0) > now:
            if (
                len(audit_login_suppressed_fallback) >= runtime.MAX_FALLBACK_RATE_BUCKETS
                and throttle_id not in audit_login_suppressed_fallback
            ):
                audit_login_suppressed_fallback.pop(next(iter(audit_login_suppressed_fallback)), None)
            audit_login_suppressed_fallback[throttle_id] += 1
            should_log = False
        else:
            audit_login_throttle_fallback[throttle_id] = now + 10.0
            suppressed_count = audit_login_suppressed_fallback.pop(throttle_id, 0)

    if not should_log:
        return False

    details_payload: dict[str, object] = {}
    if suppressed_count > 0:
        details_payload["suppressed_count"] = suppressed_count
    if reason:
        details_payload["reason"] = reason
    await _write_audit_log(
        db,
        actor=username,
        actor_role=actor_role,
        action=action,
        target=username,
        ip_address=ip_address,
        outcome="failed",
        details=details_payload,
    )
    return True


def _audit_details(claims: dict | None, extra: dict | None = None) -> dict:
    payload = dict(extra or {})
    if isinstance(claims, dict) and claims.get("via"):
        payload["via"] = str(claims["via"])
    return payload


async def _record_throttled_security_event(
    attack_type: str,
    rule_id: str,
    rule_name: str,
    source_ip: str,
    method: str,
    endpoint: str,
    matched_pattern: str,
    severity: str = "High",
    status: str = "Blocked",
) -> None:
    now_mono = time.monotonic()
    key = f"{attack_type}:{source_ip}:{endpoint.split('?', 1)[0]}"
    if not _SECURITY_EVENT_THROTTLE.allow(key, now=now_mono):
        return
    try:
        async with runtime.AsyncSessionLocal() as db:
            db.add(
                AttackEventModel(
                    event_code=f"SEC-{uuid.uuid4().hex[:6].upper()}",
                    source_ip=source_ip,
                    origin="Internal-BFF",
                    method=method,
                    endpoint=redact_sensitive_text(endpoint)[:2000],
                    attack_type=attack_type,
                    severity=severity,
                    rule_id=rule_id,
                    rule_name=rule_name,
                    payload=f"pattern={matched_pattern}",
                    matched_pattern=matched_pattern[:255],
                    status=status,
                    auto_blocked=False,
                )
            )
            await db.commit()
    except Exception:
        # Intentional: security telemetry write failure must not mask the 401/403 auth rejection.
        logger.exception("Không thể ghi sự kiện bảo mật %s vào cơ sở dữ liệu.", attack_type)
