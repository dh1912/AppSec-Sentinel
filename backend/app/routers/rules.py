import logging
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import (
    DetectionRuleModel,
    get_db,
)
from app import runtime
from app.engine.detector import invalidate_rules_cache
import redis.asyncio as redis
from app.deps import (
    RulePatchRequest,
    _audit_details,
    _safe_client_ip,
    _write_audit_log,
    require_admin_auth,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.patch("/api/v1/rules/{rule_id}")
async def update_rule(
    rule_id: str,
    body: RulePatchRequest,
    request: Request = None,  # type: ignore[assignment]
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
    if body.block_request is not None:
        rule.block_request = body.block_request
    if body.threshold_value is not None:
        if body.threshold_value < 1 or body.threshold_value > 100000:
            raise HTTPException(status_code=422, detail="threshold_value phải nằm trong khoảng 1–100000.")
        rule.threshold_value = body.threshold_value
    if body.block_ttl_minutes is not None:
        if body.block_ttl_minutes < 0 or body.block_ttl_minutes > 525600:
            raise HTTPException(status_code=422, detail="block_ttl_minutes phải nằm trong khoảng 0–525600.")
        rule.block_ttl_minutes = body.block_ttl_minutes
    if body.mode is not None:
        rule.mode = body.mode
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="rule_update",
        target=rule_id,
        ip_address=_safe_client_ip(request),
        details=_audit_details(
            _admin,
            {
                "enabled": rule.enabled,
                "auto_block": rule.auto_block,
                "block_request": bool(getattr(rule, "block_request", True)),
                "mode": getattr(rule, "mode", "enforce"),
            },
        ),
    )
    invalidate_rules_cache()
    try:
        await runtime.redis_client.publish("sentinel:rules_invalidate", rule_id)
    except redis.RedisError as exc:
        logger.warning("Không thể gửi tín hiệu sentinel:rules_invalidate cho %s: %s", rule_id, exc)
    return {"ok": True, "rule_id": rule_id}


