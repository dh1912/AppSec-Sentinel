import logging
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)
import redis.asyncio as redis
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import (
    WhitelistIpModel,
    get_db,
)
from app.enforcer.firewall import FirewallEnforcer
from app import runtime
from app.deps import (
    BlockIpRequest,
    WhitelistRequest,
    _audit_details,
    _safe_client_ip,
    _write_audit_log,
    require_admin_auth,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.post("/api/v1/firewall/block")
async def block_ip(
    body: BlockIpRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    if body.ttl_minutes < 0:
        raise HTTPException(status_code=422, detail="ttl_minutes phải >= 0 (0 = chặn vĩnh viễn).")
    enforcer = FirewallEnforcer(runtime.redis_client)
    try:
        blocked, note, enforcement_status = await enforcer.block_ip(
            db=db,
            ip=body.ip,
            reason=body.reason,
            trigger_type="Manual",
            layer=body.layer,
            ttl_seconds=body.ttl_minutes * 60,
            caller_ip=_safe_client_ip(request),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP hoặc TTL không hợp lệ.") from exc

    if not blocked:
        code = (
            409
            if enforcement_status
            in ("whitelisted", "trusted_proxy_protected", "loopback_protected", "self_ip_protected")
            else 502
        )
        raise HTTPException(status_code=code, detail=note)
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="firewall_block",
        target=body.ip,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin, {"layer": body.layer, "ttl_minutes": body.ttl_minutes}),
    )
    return {
        "ok": True,
        "blocked": True,
        "ip": body.ip,
        "enforcement_status": enforcement_status,
        "note": note,
    }


@router.delete("/api/v1/firewall/block/{ip}")
async def unblock_ip(
    ip: str,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(runtime.redis_client)
    try:
        ok, enforcement_status, note = await enforcer.unblock_ip(db=db, ip=ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc
    if not ok:
        raise HTTPException(status_code=502, detail=note or "Không thể gỡ chặn hoàn toàn trên mọi lớp.")
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="firewall_unblock",
        target=ip,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin),
    )
    return {"ok": True, "ip": ip, "enforcement_status": enforcement_status}


@router.post("/api/v1/firewall/resync")
async def resync_firewall(
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(runtime.redis_client)
    summary = await enforcer.resync_enforcement(db)
    if not summary["nginx_synced"]:
        raise HTTPException(status_code=502, detail="Không thể ghi tệp blocked_ips.conf khi đồng bộ lại.")
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="firewall_resync",
        target="nginx_blocklist",
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin),
    )
    return {"ok": True, **summary}


@router.post("/api/v1/firewall/whitelist")
async def add_whitelist(
    body: WhitelistRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(runtime.redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    try:
        await runtime.redis_client.sadd("sentinel:whitelist", clean_ip)
        await runtime.redis_client.delete(f"sentinel:wl_neg:{clean_ip}")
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
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="whitelist_add",
        target=clean_ip,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin, {"label": body.label}),
    )
    return {"ok": True, "ip": clean_ip}


@router.delete("/api/v1/firewall/whitelist/{ip}")
async def remove_whitelist(
    ip: str,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    enforcer = FirewallEnforcer(runtime.redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    try:
        await runtime.redis_client.srem("sentinel:whitelist", clean_ip)
    except redis.RedisError as exc:
        logger.warning("Failed to remove %s from Redis whitelist: %s", clean_ip, exc)
    existing = await db.get(WhitelistIpModel, clean_ip)
    if existing:
        await db.delete(existing)
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="whitelist_remove",
        target=clean_ip,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin),
    )
    return {"ok": True, "ip": clean_ip}


