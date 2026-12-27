import logging
import json
import os
import uuid
from datetime import (
    datetime,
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
    func,
    select,
)
from sqlalchemy.ext.asyncio import AsyncSession
from app.agent.fim_watcher import (
    compute_sha256,
    is_path_within_watch_roots,
    scan_fim_baselines_now,
)
from app.core.config import settings
from app.core.db import (
    AttackEventModel,
    FimBaselineModel,
    get_db,
)
from app import deps, runtime
from app.deps import (
    FimActionRequest,
    FimAddRequest,
    FimAlertRequest,
    _audit_details,
    _enforce_fim_alert_rate_limit,
    _publish_fim_sync,
    _safe_client_ip,
    _write_audit_log,
    require_admin_auth,
    require_analyst_auth,
    require_fim_or_admin_auth,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.post("/api/v1/fim-alert")
async def ingest_fim_alert(
    body: FimAlertRequest,
    db: AsyncSession = Depends(get_db),
    _auth: str | None = Depends(require_fim_or_admin_auth),
):
    await _enforce_fim_alert_rate_limit(_auth or "fim-local")
    allowed, real_path = is_path_within_watch_roots(body.path, settings.fim_watch_paths)
    if not allowed or not real_path:
        raise HTTPException(status_code=400, detail="Đường dẫn tệp FIM nằm ngoài phạm vi thư mục được cấu hình.")

    # Không tin hash hay status do agent gửi: máy chủ tự kiểm tra tệp thật và tự tính SHA-256 trên đĩa
    file_missing_on_disk = False
    server_hash = ""
    if os.path.islink(body.path) or not os.path.exists(real_path) or not os.path.isfile(real_path):
        file_missing_on_disk = True
    else:
        try:
            server_hash = compute_sha256(real_path)
        except OSError:
            file_missing_on_disk = True

    row = (
        await db.execute(select(FimBaselineModel).where(FimBaselineModel.file_path == real_path))
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row:
        if file_missing_on_disk:
            computed_status = "Missing"
        elif row.baseline_sha256:
            if server_hash == row.baseline_sha256:
                # Không bao giờ cho phép endpoint agent tự đặt Verified trở lại
                row.last_checked = now
                await db.commit()
                return {"ok": True, "deduplicated": True, "event_code": None}
            computed_status = "Modified"
        else:
            computed_status = "PendingApproval"

        if row.status == computed_status and row.current_sha256 == server_hash:
            row.last_checked = now
            await db.commit()
            return {"ok": True, "deduplicated": True, "event_code": None}

        # Không ghi đè baseline_sha256 gốc khi phát hiện sai lệch
        row.current_sha256 = server_hash
        row.status = computed_status
        row.last_checked = now
        baseline_prefix = row.baseline_sha256[:16] if row.baseline_sha256 else "NONE"
        final_status = computed_status
    else:
        total_fim = (await db.execute(select(func.count(FimBaselineModel.id)))).scalar_one()
        if total_fim >= settings.max_fim_baselines:
            raise HTTPException(status_code=409, detail="Đã đạt giới hạn tối đa số lượng tệp FIM được giám sát.")
        safe_status = "Missing" if (file_missing_on_disk or body.status == "Missing") and file_missing_on_disk else "PendingApproval"
        db.add(
            FimBaselineModel(
                file_path=real_path,
                service_name="Watched Host File",
                baseline_sha256="",
                current_sha256=server_hash,
                status=safe_status,
                changed_by="Chờ quản trị viên duyệt baseline" if safe_status == "PendingApproval" else None,
            )
        )
        baseline_prefix = "NONE"
        final_status = safe_status

    event_code = f"EVT-{uuid.uuid4().hex[:6].upper()}"
    current_prefix = server_hash[:16] if server_hash else "MISSING"
    db.add(
        AttackEventModel(
            event_code=event_code,
            source_ip="127.0.0.1",
            origin="Host nội bộ · FIM Agent",
            method="FS_CREATE" if final_status == "PendingApproval" else ("FS_DELETE" if final_status == "Missing" else "FS_WRITE"),
            endpoint=real_path,
            attack_type="FIM",
            severity="High" if final_status == "PendingApproval" else "Critical",
            rule_id="RULE-FIM-01",
            rule_name=(
                "Phát hiện tệp mới trong thư mục giám sát (chờ duyệt Baseline)"
                if final_status == "PendingApproval"
                else "Sai lệch mã băm SHA-256 tệp cấu hình nhạy cảm"
            ),
            payload=f"baseline={baseline_prefix}... != current={current_prefix}...",
            matched_pattern=f"FIM_{final_status.upper()}",
            status="Logged",
            auto_blocked=False,
        )
    )
    await db.commit()
    try:
        await runtime.redis_client.publish(
            "sentinel:alerts",
            json.dumps({"event_code": event_code, "attack_type": "FIM", "path": real_path, "status": final_status}),
        )
    except redis.RedisError:
        pass
    return {"ok": True, "event_code": event_code, "status": final_status}


@router.post("/api/v1/fim")
async def add_fim_file(
    body: FimAddRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    allowed, real_path = is_path_within_watch_roots(body.path, settings.fim_watch_paths)
    if not allowed:
        raise HTTPException(
            status_code=400,
            detail=f"Đường dẫn phải nằm trong các thư mục FIM được cấu hình: {', '.join(settings.fim_watch_paths)}",
        )
    if os.path.islink(body.path) or not os.path.exists(real_path) or not os.path.isfile(real_path):
        raise HTTPException(status_code=404, detail="Tệp không tồn tại trên hệ thống để tính SHA-256.")

    try:
        digest = compute_sha256(real_path)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Không thể đọc tệp để tính mã băm SHA-256.") from exc

    now = datetime.now(timezone.utc)
    existing = (
        await db.execute(select(FimBaselineModel).where(FimBaselineModel.file_path == real_path))
    ).scalar_one_or_none()
    if existing:
        if existing.status != "PendingApproval" and existing.baseline_sha256:
            raise HTTPException(status_code=409, detail="Tệp này đã nằm trong danh sách giám sát FIM.")
        existing.service_name = (body.service or "").strip() or existing.service_name
        existing.baseline_sha256 = digest
        existing.current_sha256 = digest
        existing.status = "Verified"
        existing.changed_by = None
        existing.last_checked = now
        row = existing
    else:
        total_fim = (await db.execute(select(func.count(FimBaselineModel.id)))).scalar_one()
        if total_fim >= settings.max_fim_baselines:
            raise HTTPException(status_code=409, detail="Đã đạt giới hạn tối đa số lượng tệp FIM được giám sát.")
        row = FimBaselineModel(
            file_path=real_path,
            service_name=(body.service or "").strip() or "Watched App Service",
            baseline_sha256=digest,
            current_sha256=digest,
            status="Verified",
            last_checked=now,
        )
        db.add(row)

    await db.commit()
    await db.refresh(row)
    await _publish_fim_sync(
        real_path,
        digest,
        getattr(getattr(request, "app", None), "state", None) and getattr(request.app.state, "fim_baselines", None),
    )
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "admin")),
        actor_role=str(_admin.get("role", "admin")),
        action="fim_add",
        target=real_path,
        ip_address=_safe_client_ip(request),
        details=_audit_details(_admin, {"fim_id": str(row.id), "service": row.service_name}),
    )

    return {"ok": True, "id": str(row.id), "path": real_path, "baseline_sha256": digest}


@router.post("/api/v1/fim/scan")
async def scan_fim_files(
    request: Request,
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_analyst_auth),
):
    baselines = getattr(request.app.state, "fim_baselines", None)
    if not isinstance(baselines, dict):
        baselines = deps.fim_baselines_state
        request.app.state.fim_baselines = baselines
    summary = await scan_fim_baselines_now(db, baselines, runtime.redis_client)
    return {"ok": True, **summary}


@router.post("/api/v1/fim/{fim_id}/restore")
async def handle_fim_action(
    fim_id: int,
    body: FimActionRequest,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_admin_auth),
):
    row = await db.get(FimBaselineModel, fim_id)
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy bản ghi FIM.")

    real_path = os.path.realpath(row.file_path)
    now = datetime.now(timezone.utc)

    if body.mode == "accept_new_baseline":
        allowed, verified_real = is_path_within_watch_roots(real_path, settings.fim_watch_paths)
        if not allowed:
            raise HTTPException(status_code=400, detail="Đường dẫn tệp FIM nằm ngoài phạm vi watch root hợp lệ.")
        if not os.path.exists(verified_real) or not os.path.isfile(verified_real):
            raise HTTPException(
                status_code=400,
                detail="Không thể chấp nhận baseline mới vì tệp không tồn tại trên đĩa.",
            )
        try:
            current_hash = compute_sha256(verified_real)
        except OSError as exc:
            raise HTTPException(status_code=400, detail="Không thể đọc tệp trên đĩa.") from exc

        row.baseline_sha256 = current_hash
        row.current_sha256 = current_hash
        row.status = "Verified"
        row.changed_by = None
        row.last_checked = now
        await db.commit()
        await _publish_fim_sync(
            row.file_path,
            current_hash,
            getattr(getattr(request, "app", None), "state", None) and getattr(request.app.state, "fim_baselines", None),
        )
        await _write_audit_log(
            db,
            actor=str(_admin.get("sub", "admin")),
            actor_role=str(_admin.get("role", "admin")),
            action="fim_accept_baseline",
            target=real_path,
            ip_address=_safe_client_ip(request),
            details=_audit_details(_admin, {"fim_id": fim_id}),
        )

        return {
            "ok": True,
            "id": fim_id,
            "status": row.status,
            "baseline_sha256": current_hash,
            "message": "Đã cập nhật mã băm hiện tại trên đĩa làm baseline mới và đồng bộ mọi worker.",
        }

    if row.status == "PendingApproval" or not row.baseline_sha256:
        raise HTTPException(
            status_code=400,
            detail="Tệp đang chờ duyệt baseline lần đầu; hãy chọn duyệt làm baseline mới.",
        )

    # Kiểm tra lại tệp thật trên đĩa (không giả mạo khôi phục nội dung khi không có bản sao lưu)
    if not os.path.exists(real_path) or not os.path.isfile(real_path):
        row.status = "Missing"
        row.current_sha256 = ""
        row.last_checked = now
        await db.commit()
        raise HTTPException(
            status_code=409,
            detail="Tệp hiện không tồn tại trên đĩa và hệ thống không lưu bản sao để tự khôi phục.",
        )

    try:
        disk_hash = compute_sha256(real_path)
    except OSError as exc:
        raise HTTPException(status_code=400, detail="Không thể đọc tệp trên đĩa để kiểm tra lại.") from exc

    row.current_sha256 = disk_hash
    row.last_checked = now
    if disk_hash == row.baseline_sha256:
        row.status = "Verified"
        row.changed_by = None
        await db.commit()
        await _publish_fim_sync(
            row.file_path,
            row.baseline_sha256,
            getattr(getattr(request, "app", None), "state", None) and getattr(request.app.state, "fim_baselines", None),
        )
        return {
            "ok": True,
            "matched": True,
            "id": fim_id,
            "status": row.status,
            "message": "Tệp trên đĩa đã khớp với mã băm baseline gốc.",
        }

    row.status = "Modified"
    await db.commit()
    raise HTTPException(
        status_code=409,
        detail="Tệp trên đĩa vẫn khác baseline gốc; hệ thống không lưu bản sao nội dung nên hãy khôi phục thủ công hoặc chấp nhận baseline mới.",
    )


