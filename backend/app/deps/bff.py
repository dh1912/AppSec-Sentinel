"""Express BFF HKDF-SHA256 HMAC signature verification and fail-closed Redis nonce guard."""

from __future__ import annotations

import hashlib
import logging

from fastapi import HTTPException, Request
import redis.asyncio as redis

from app import runtime
from app.core.config import settings
from app.core.security import verify_bff_request_signature
from app.deps import security_events

logger = logging.getLogger("appsec.api")


def _resolve_bff_key_secret(key_id: str | None) -> str:
    if not isinstance(key_id, str):
        return ""
    clean_id = key_id.strip()
    if clean_id == settings.bff_key_id:
        return settings.bff_service_token.strip()
    if settings.bff_service_token_previous.strip() and clean_id == settings.bff_previous_key_id:
        return settings.bff_service_token_previous.strip()
    return ""


async def verify_bff_headers_and_nonce(
    *,
    request: Request | None,
    req_method: str,
    req_path: str,
    req_query: str,
    peer_ip: str,
    x_bff_key_id: str | None,
    x_bff_timestamp: str | None,
    x_bff_nonce: str | None,
    x_bff_signature: str | None,
    x_acting_user: str | None,
    x_acting_role: str | None,
    allowed_roles: tuple[str, ...],
) -> dict:
    """Verify HKDF-SHA256 HMAC signature and enforce single-use nonce in Redis (fail-closed HTTP 503)."""
    secret = _resolve_bff_key_secret(x_bff_key_id)
    body_sha256: str | None = None
    if request is not None:
        req_state = getattr(request, "state", None)
        body_sha256 = getattr(req_state, "raw_body_sha256", None)
        if not isinstance(body_sha256, str) or not body_sha256:
            raw_body = await request.body()
            body_sha256 = hashlib.sha256(raw_body).hexdigest()
    else:
        body_sha256 = hashlib.sha256(b"").hexdigest()

    verified_acting = (
        verify_bff_request_signature(
            service_token=secret,
            method=req_method,
            path=req_path,
            query_string=req_query,
            body_sha256_hex=body_sha256,
            key_id=x_bff_key_id,
            timestamp_raw=x_bff_timestamp,
            nonce=x_bff_nonce,
            acting_user=x_acting_user,
            acting_role=x_acting_role,
            signature=x_bff_signature,
            max_skew_seconds=30,
        )
        if secret
        else None
    )
    if verified_acting is None:
        await security_events._record_throttled_security_event(
            attack_type="BFF-SIGNATURE-FAIL",
            rule_id="BFF-SIGNATURE-FAIL",
            rule_name="Chữ ký request từ BFF không hợp lệ hoặc quá hạn",
            source_ip=peer_ip,
            method=req_method,
            endpoint=req_path,
            matched_pattern="invalid_or_expired_signature",
        )
        raise HTTPException(
            status_code=401,
            detail="Thiếu hoặc sai chữ ký request từ BFF (X-BFF-* / X-Acting-*).",
        )
    acting_user, acting_role, clean_nonce, clean_key_id = verified_acting
    try:
        nonce_ok = await runtime.redis_client.set(
            f"sentinel:bffnonce:{clean_key_id}:{clean_nonce}",
            "1",
            nx=True,
            ex=90,
        )
    except redis.RedisError as exc:
        logger.error("Redis unavailable during BFF nonce verification (fail-closed): %s", exc)
        raise HTTPException(
            status_code=503,
            detail="Dịch vụ kiểm tra nonce BFF tạm thời gián đoạn (fail-closed).",
        ) from exc
    if not nonce_ok:
        await security_events._record_throttled_security_event(
            attack_type="BFF-SIGNATURE-FAIL",
            rule_id="BFF-SIGNATURE-FAIL",
            rule_name="Phát hiện dùng lại nonce request từ BFF",
            source_ip=peer_ip,
            method=req_method,
            endpoint=req_path,
            matched_pattern="replayed_bff_nonce",
        )
        raise HTTPException(
            status_code=401,
            detail="Nonce của request BFF đã được sử dụng hoặc hết hiệu lực.",
        )
    if allowed_roles and acting_role not in allowed_roles:
        raise HTTPException(status_code=403, detail="Tài khoản không đủ quyền thực hiện thao tác này.")
    return {
        "sub": acting_user,
        "role": acting_role,
        "service": True,
        "via": "express-bff",
        "key_id": clean_key_id,
    }
