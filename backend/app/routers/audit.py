import logging
import json
from fastapi import APIRouter, Depends
from sqlalchemy import (
    desc,
    func,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import (
    AuditLogModel,
    get_db,
)
from app.deps import require_admin_auth
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.get("/api/v1/audit")
async def list_audit_logs(
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    safe_limit = max(1, min(limit, 200))
    safe_offset = max(0, offset)
    rows = (
        await db.execute(
            select(AuditLogModel)
            .order_by(desc(AuditLogModel.occurred_at), desc(AuditLogModel.id))
            .offset(safe_offset)
            .limit(safe_limit)
        )
    ).scalars().all()
    total = int((await db.execute(select(func.count(AuditLogModel.id)))).scalar_one())
    return {
        "total": total,
        "limit": safe_limit,
        "offset": safe_offset,
        "items": [
            {
                "id": r.id,
                "occurred_at": r.occurred_at.isoformat() if r.occurred_at else None,
                "actor": r.actor,
                "actor_role": r.actor_role,
                "action": r.action,
                "target": r.target,
                "ip_address": r.ip_address,
                "outcome": r.outcome,
                "details": json.loads(r.details_json or "{}"),
            }
            for r in rows
        ],
    }


