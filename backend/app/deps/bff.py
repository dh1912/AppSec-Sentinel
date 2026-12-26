"""Express BFF HKDF-SHA256 HMAC signature verification and fail-closed Redis nonce guard."""

from __future__ import annotations

import hashlib
import logging

from fastapi import HTTPException, Request
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession

from app import runtime
from app.core.config import settings
from app.core.db import UserAccountModel
from app.core.security import VALID_RBAC_ROLES, verify_bff_request_signature
from app.deps import security_events

logger = logging.getLogger("appsec.api")

_INTERNAL_SERVICE_IDENTITIES = frozenset({"express-ws-bridge", "service", "system"})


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
    x_acting_ver: str | None = None,
    allowed_roles: tuple[str, ...],
    db: AsyncSession | None = None,
) -> dict:
    """Verify HKDF-SHA256 HMAC signature, fail-closed Redis nonce, and DB token_version/role."""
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
            acting_ver=x_acting_ver,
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
    acting_user, acting_role, acting_ver, clean_nonce, clean_key_id = verified_acting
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

    effective_role = acting_role
    if acting_user not in _INTERNAL_SERVICE_IDENTITIES:
        if db is None:
            raise HTTPException(
                status_code=500,
                detail="Thiếu phiên cơ sở dữ liệu để xác thực tài khoản BFF.",
            )
        user_row = await db.get(UserAccountModel, acting_user)
        is_builtin_admin = acting_user in ("admin", "soc-admin")
        if user_row is None and not is_builtin_admin:
            raise HTTPException(
                status_code=401,
                detail="Tài khoản không còn tồn tại hoặc đã bị vô hiệu hóa.",
            )
        if user_row is not None:
            db_ver = int(getattr(user_row, "token_version", 1) or 1)
            if acting_ver != db_ver:
                raise HTTPException(
                    status_code=401,
                    detail="Phiên đăng nhập BFF đã bị thu hồi do thay đổi bảo mật tài khoản.",
                )
            db_role = getattr(user_row, "role", None)
            if not isinstance(db_role, str) or db_role not in VALID_RBAC_ROLES:
                raise HTTPException(
                    status_code=401,
                    detail="Vai trò tài khoản trong cơ sở dữ liệu không hợp lệ.",
                )
            effective_role = db_role
        else:
            if acting_ver != 1:
                raise HTTPException(
                    status_code=401,
                    detail="Phiên đăng nhập BFF không khớp phiên bản token quản trị mặc định.",
                )
            effective_role = "admin"

    if allowed_roles and effective_role not in allowed_roles:
        raise HTTPException(status_code=403, detail="Tài khoản không đủ quyền thực hiện thao tác này.")
    return {
        "sub": acting_user,
        "role": effective_role,
        "ver": acting_ver,
        "service": True,
        "via": "express-bff",
        "key_id": clean_key_id,
    }
