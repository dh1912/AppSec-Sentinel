import logging
import json
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
)
import redis.asyncio as redis
from sqlalchemy import (
    desc,
    func,
    or_,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import (
    AttackEventModel,
    BlockedIpModel,
    DetectionRuleModel,
    FimBaselineModel,
    VulnFindingModel,
    WhitelistIpModel,
    get_db,
)
from app.core.observability import metrics
from app.core.security import redact_sensitive_text
from app.engine.detector import (
    DetectionEngine,
    HttpLogInput,
)
from app.enforcer.firewall import FirewallEnforcer
from app import runtime
from app.deps import (
    EventActionRequest,
    IngestRequest,
    _audit_details,
    _get_trusted_ip,
    _safe_client_ip,
    _write_audit_log,
    require_admin_auth,
    require_analyst_auth,
    require_viewer_auth,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.post("/api/v1/ingest")
async def ingest_log(
    body: IngestRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    # Luôn dùng IP nguồn đã xác thực từ kết nối/proxy tin cậy, không cho client tự chọn IP nạn nhân
    clean_ip = _get_trusted_ip(request)
    enforcer = FirewallEnforcer(runtime.redis_client)
    whitelisted = await enforcer.is_whitelisted(db, clean_ip)
    detector = DetectionEngine(runtime.redis_client)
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
        try:
            blocked, skipped, _ = await enforcer.block_ip(
                db=db,
                ip=clean_ip,
                reason=f"{finding.rule_name} ({finding.matched_pattern})",
                trigger_type="Auto-Rule",
                attack_type=finding.attack_type,
                layer="Firewall iptables" if finding.attack_type == "DDoS" else "WAF Nginx",
                ttl_seconds=finding.ttl_minutes * 60,
            )
            block_note = skipped
        except ValueError as exc:
            blocked = False
            block_note = f"Không thể tự động chặn IP: {exc}"
        await detector.update_event_block_status(db, finding.event_code, blocked=blocked)
        finding.auto_blocked = blocked
        finding.status = "Blocked" if blocked else "Logged"
    elif whitelisted:
        block_note = f"IP {clean_ip} thuộc Whitelist nên được miễn trừ chặn."

    try:
        await runtime.redis_client.publish("sentinel:alerts", json.dumps(finding.to_dict()))
    except redis.RedisError as exc:
        logger.warning("Failed to publish alert %s: %s", finding.event_code, exc)
    return {"detected": True, "finding": finding.to_dict(), "block_note": block_note}




@router.get("/api/v1/events")
async def list_events(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_viewer_auth),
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
            "detection_source": getattr(r, "detection_source", "rule"),
            "ml_score": getattr(r, "ml_score", None),
        }
        for r in rows
    ]


@router.patch("/api/v1/events/{event_id}")
async def update_event(
    event_id: str,
    body: EventActionRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_analyst_auth),
):
    row = (
        await db.execute(select(AttackEventModel).where(AttackEventModel.event_code == event_id))
    ).scalar_one_or_none()
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy sự kiện.")

    actor = str(_admin.get("sub", "analyst"))
    role = str(_admin.get("role", "analyst"))

    if body.action == "acknowledge":
        row.status = "Acknowledged"
        await _write_audit_log(
            db,
            actor=actor,
            actor_role=role,
            action="event_acknowledge",
            target=row.event_code,
            ip_address=_safe_client_ip(request),
            details=_audit_details(_admin),
        )
        return {"ok": True, "status": row.status}

    if body.action == "block_ip":
        if role != "admin":
            raise HTTPException(status_code=403, detail="Chỉ vai trò admin mới được phép chặn IP.")
        enforcer = FirewallEnforcer(runtime.redis_client)
        try:
            blocked, note, enforcement_status = await enforcer.block_ip(
                db=db,
                ip=row.source_ip,
                reason=f"Chặn từ sự kiện {row.event_code}: {row.attack_type}",
                trigger_type="Manual",
                attack_type=row.attack_type,
                layer="Firewall iptables" if row.attack_type == "DDoS" else "WAF Nginx",
                ttl_seconds=3600,
                caller_ip=_safe_client_ip(request),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="IP của sự kiện không hợp lệ để chặn.") from exc

        if blocked:
            row.status = "Blocked"
            row.auto_blocked = True
            await _write_audit_log(
                db,
                actor=actor,
                actor_role=role,
                action="event_block_ip",
                target=row.source_ip,
                ip_address=_safe_client_ip(request),
                details=_audit_details(_admin, {"event_code": row.event_code}),
            )
        return {
            "ok": blocked,
            "status": row.status,
            "enforcement_status": enforcement_status,
            "message": note,
        }

    raise HTTPException(status_code=400, detail="Hành động sự kiện không hợp lệ.")


@router.get("/api/v1/snapshot")
async def get_snapshot(
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_viewer_auth),
):
    now = datetime.now(timezone.utc)
    events = (
        await db.execute(select(AttackEventModel).order_by(desc(AttackEventModel.occurred_at)).limit(80))
    ).scalars().all()
    raw_blocked_ips = (
        await db.execute(
            select(BlockedIpModel)
            .where(or_(BlockedIpModel.expires_at.is_(None), BlockedIpModel.expires_at > now))
            .order_by(desc(BlockedIpModel.blocked_at))
        )
    ).scalars().all()
    blocked_ips = [b for b in raw_blocked_ips if b.expires_at is None or b.expires_at > now]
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

    cutoff_24h = now - timedelta(hours=24)
    total_events_24h = int(
        (
            await db.execute(
                select(func.count(AttackEventModel.id)).where(AttackEventModel.occurred_at >= cutoff_24h)
            )
        ).scalar_one()
    )
    critical_alerts = int(
        (
            await db.execute(
                select(func.count(AttackEventModel.id)).where(
                    AttackEventModel.occurred_at >= cutoff_24h,
                    AttackEventModel.severity.in_(("Critical", "High")),
                    AttackEventModel.status != "Acknowledged",
                )
            )
        ).scalar_one()
    )
    fim_alerts = sum(1 for f in fim_files if f.status != "Verified")
    open_vulns = sum(1 for v in vulns if v.status == "Open")

    minute_buckets = metrics.get_minute_buckets(minutes=15, now=now)
    valid_minutes = {int(bucket["minute"]) for bucket in minute_buckets}
    events_by_minute: dict[int, list[int]] = {}
    for ev in events:
        occurred_at = getattr(ev, "occurred_at", None)
        if occurred_at is None:
            continue
        ts_utc = (
            occurred_at.replace(tzinfo=timezone.utc)
            if occurred_at.tzinfo is None
            else occurred_at.astimezone(timezone.utc)
        )
        ev_minute = int(ts_utc.timestamp() // 60)
        if ev_minute not in valid_minutes:
            continue
        counts = events_by_minute.setdefault(ev_minute, [0, 0])
        counts[0] += 1
        if getattr(ev, "status", "") == "Blocked":
            counts[1] += 1

    traffic_series = []
    for bucket in minute_buckets:
        minute_key = int(bucket["minute"])
        req_count = int(bucket["requests"])
        waf_blocks = int(bucket["waf_blocks"])
        ev_total, ev_blocked = events_by_minute.get(minute_key, [0, 0])
        blocked_count = max(waf_blocks, ev_blocked)
        normal_rps = max(0, req_count - blocked_count)
        traffic_series.append(
            {
                "time": str(bucket["time"]),
                "normalRps": normal_rps,
                "attackRps": ev_total,
                "blockedCount": blocked_count,
            }
        )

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
                "detectionSource": getattr(r, "detection_source", "rule"),
                "mlScore": getattr(r, "ml_score", None),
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
                "lastSeenAt": (getattr(v, "last_seen_at", None) or v.detected_at).isoformat(),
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
                "mode": getattr(r, "mode", "enforce"),
            }
            for r in rules
        ],
        "trafficSeries": traffic_series,
        "roadmap": [],
        "stats": {
            "totalEvents24h": total_events_24h,
            "criticalAlerts": critical_alerts,
            "activeBlockedIps": len(blocked_ips),
            "fimAlerts": fim_alerts,
            "openVulns": open_vulns,
        },
    }


