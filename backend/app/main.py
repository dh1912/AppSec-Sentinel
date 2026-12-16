import asyncio
import contextlib
import json
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import redis.asyncio as redis
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.fim_watcher import start_fim_observer
from app.core.config import settings
from app.core.db import (
    AttackEventModel,
    BlockedIpModel,
    DetectionRuleModel,
    FimBaselineModel,
    VulnFindingModel,
    WhitelistIpModel,
    get_db,
    init_db,
)
from app.engine.detector import DetectionEngine, HttpLogInput
from app.engine.vuln_scanner import audit_python_dependencies
from app.enforcer.firewall import FirewallEnforcer
from app.middleware.http_collector import HttpSecurityCollectorMiddleware

redis_client = redis.from_url(settings.redis_url, decode_responses=True)
active_websockets: set[WebSocket] = set()


class IngestRequest(BaseModel):
    source_ip: str
    method: str = "POST"
    endpoint: str
    payload: str
    status_code: int = 200
    origin: str = "External"


class FimAlertRequest(BaseModel):
    path: str
    baseline_sha256: str
    current_sha256: str
    status: str = "Modified"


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


async def redis_alert_broadcaster() -> None:
    pubsub = redis_client.pubsub()
    await pubsub.subscribe("sentinel:alerts")
    try:
        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue
            for ws in list(active_websockets):
                try:
                    await ws.send_text(str(message["data"]))
                except Exception:
                    active_websockets.discard(ws)
    finally:
        await pubsub.unsubscribe("sentinel:alerts")
        await pubsub.close()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await init_db()
    broadcaster_task = asyncio.create_task(redis_alert_broadcaster())
    fim_observer = start_fim_observer(
        settings.fim_watch_paths,
        "http://127.0.0.1:8000/api/v1/fim-alert",
    )
    try:
        yield
    finally:
        fim_observer.stop()
        fim_observer.join(timeout=2)
        broadcaster_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await broadcaster_task
        await redis_client.close()


app = FastAPI(title="AppSec Sentinel Python Backend", version="1.0.0", lifespan=lifespan)

# Đăng ký Collector trước và CORSMiddleware sau (LIFO) để CORSMiddleware chạy ngoài cùng trên mọi phản hồi 403/OPTIONS
app.add_middleware(HttpSecurityCollectorMiddleware, redis_client=redis_client)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/api/v1/health")
async def health():
    return {"status": "ok", "service": settings.app_name}


@app.post("/api/v1/ingest")
async def ingest_log(body: IngestRequest, db: AsyncSession = Depends(get_db)):
    enforcer = FirewallEnforcer(redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(body.source_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP nguồn không hợp lệ.") from exc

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
    if finding.auto_blocked and not whitelisted:
        blocked, skipped = await enforcer.block_ip(
            db=db,
            ip=clean_ip,
            reason=f"{finding.rule_name} ({finding.matched_pattern})",
            trigger_type="Auto-Rule",
            attack_type=finding.attack_type,
            layer="Firewall iptables" if finding.attack_type == "DDoS" else "WAF Nginx",
            ttl_seconds=finding.ttl_minutes * 60,
        )
        finding.auto_blocked = blocked
        block_note = skipped
    elif whitelisted:
        block_note = f"IP {clean_ip} thuộc Whitelist nên được miễn trừ chặn."

    await redis_client.publish("sentinel:alerts", json.dumps(finding.to_dict()))
    return {"detected": True, "finding": finding.to_dict(), "block_note": block_note}


@app.post("/api/v1/fim-alert")
async def ingest_fim_alert(body: FimAlertRequest, db: AsyncSession = Depends(get_db)):
    row = (
        await db.execute(select(FimBaselineModel).where(FimBaselineModel.file_path == body.path))
    ).scalar_one_or_none()
    if row:
        row.current_sha256 = body.current_sha256
        row.status = body.status
        row.last_checked = datetime.now(timezone.utc)
    else:
        db.add(
            FimBaselineModel(
                file_path=body.path,
                service_name="Watched Host File",
                baseline_sha256=body.baseline_sha256,
                current_sha256=body.current_sha256,
                status=body.status,
            )
        )

    event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
    db.add(
        AttackEventModel(
            event_code=event_code,
            source_ip="127.0.0.1",
            origin="Host nội bộ · FIM Agent",
            method="FS_WRITE",
            endpoint=body.path,
            attack_type="FIM",
            severity="Critical",
            rule_id="RULE-FIM-01",
            rule_name="Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm",
            payload=f"baseline={body.baseline_sha256[:16]}... != current={body.current_sha256[:16]}...",
            matched_pattern=f"FIM_{body.status.upper()}",
            status="Logged",
            auto_blocked=False,
        )
    )
    await db.commit()
    await redis_client.publish(
        "sentinel:alerts",
        json.dumps({"event_code": event_code, "attack_type": "FIM", "path": body.path, "status": body.status}),
    )
    return {"ok": True, "event_code": event_code}


@app.get("/api/v1/events")
async def list_events(limit: int = 50, db: AsyncSession = Depends(get_db)):
    rows = (
        await db.execute(
            select(AttackEventModel).order_by(desc(AttackEventModel.occurred_at)).limit(limit)
        )
    ).scalars().all()
    return [
        {
            "id": r.event_code,
            "occurred_at": r.occurred_at.isoformat(),
            "source_ip": r.source_ip,
            "origin": r.origin,
            "method": r.method,
            "endpoint": r.endpoint,
            "attack_type": r.attack_type,
            "severity": r.severity,
            "rule_id": r.rule_id,
            "rule_name": r.rule_name,
            "payload": r.payload,
            "matched_pattern": r.matched_pattern,
            "status": r.status,
            "auto_blocked": r.auto_blocked,
        }
        for r in rows
    ]


@app.post("/api/v1/firewall/block")
async def block_ip(body: BlockIpRequest, db: AsyncSession = Depends(get_db)):
    enforcer = FirewallEnforcer(redis_client)
    try:
        blocked, skipped = await enforcer.block_ip(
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
        raise HTTPException(status_code=409, detail=skipped)
    return {"ok": True, "ip": body.ip}


@app.delete("/api/v1/firewall/block/{ip}")
async def unblock_ip(ip: str, db: AsyncSession = Depends(get_db)):
    enforcer = FirewallEnforcer(redis_client)
    try:
        await enforcer.unblock_ip(db=db, ip=ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc
    return {"ok": True, "ip": ip}


@app.post("/api/v1/firewall/whitelist")
async def add_whitelist(body: WhitelistRequest, db: AsyncSession = Depends(get_db)):
    enforcer = FirewallEnforcer(redis_client)
    try:
        clean_ip, _ = enforcer.validate_ip(body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Địa chỉ IP không hợp lệ.") from exc

    await redis_client.sadd("sentinel:whitelist", clean_ip)
    existing = await db.get(WhitelistIpModel, clean_ip)
    if not existing:
        db.add(WhitelistIpModel(ip=clean_ip, label=body.label))
        await db.commit()
    await enforcer.unblock_ip(db=db, ip=clean_ip)
    return {"ok": True, "ip": clean_ip}


@app.post("/api/v1/vulns/scan")
async def run_vuln_scan(db: AsyncSession = Depends(get_db)):
    findings = audit_python_dependencies()
    for item in findings:
        exists = (
            await db.execute(select(VulnFindingModel).where(VulnFindingModel.cve_id == item.cve_id))
        ).scalar_one_or_none()
        if not exists:
            db.add(
                VulnFindingModel(
                    cve_id=item.cve_id,
                    title=item.title,
                    component=item.component,
                    cvss=item.cvss,
                    severity=item.severity,
                    remediation=item.remediation,
                )
            )
    await db.commit()
    return {"scanned": True, "findings": [f.to_dict() for f in findings]}


@app.patch("/api/v1/rules/{rule_id}")
async def update_rule(rule_id: str, body: RulePatchRequest, db: AsyncSession = Depends(get_db)):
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


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    await websocket.accept()
    active_websockets.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        active_websockets.discard(websocket)
