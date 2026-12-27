import logging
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
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.db import (
    VulnFindingModel,
    get_db,
)
from app.engine.vuln_scanner import (
    VulnScanError,
    audit_python_dependencies_async,
)
from app.deps import (
    _audit_details,
    _safe_client_ip,
    _write_audit_log,
    require_analyst_auth,
    vuln_scan_lock,
)
logger = logging.getLogger("appsec.api")

router = APIRouter()


@router.post("/api/v1/vulns/scan")
async def run_vuln_scan(
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_analyst_auth),
):
    if vuln_scan_lock.locked():
        raise HTTPException(status_code=409, detail="Đang có tiến trình quét lỗ hổng khác đang chạy.")

    async with vuln_scan_lock:
        try:
            findings = await audit_python_dependencies_async()
        except VulnScanError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc

        now = datetime.now(timezone.utc)
        existing_rows = (await db.execute(select(VulnFindingModel))).scalars().all()
        existing_by_key = {row.finding_key: row for row in existing_rows}

        seen_keys: set[str] = set()
        added_count = 0
        resolved_count = 0

        for item in findings:
            finding_key = f"{item.cve_id}::{item.component}"
            if finding_key in seen_keys:
                continue
            seen_keys.add(finding_key)

            existing = existing_by_key.get(finding_key)
            if existing:
                existing.title = item.title
                existing.cvss = item.cvss
                existing.severity = item.severity
                existing.remediation = item.remediation
                existing.last_seen_at = now
                if existing.status == "Resolved":
                    existing.status = "Open"
            else:
                added_count += 1
                db.add(
                    VulnFindingModel(
                        finding_key=finding_key,
                        cve_id=item.cve_id,
                        title=item.title,
                        component=item.component,
                        cvss=item.cvss,
                        severity=item.severity,
                        remediation=item.remediation,
                        status="Open",
                        detected_at=now,
                        last_seen_at=now,
                    )
                )

        for existing in existing_rows:
            if existing.finding_key not in seen_keys and existing.status == "Open":
                existing.status = "Resolved"
                resolved_count += 1

        await _write_audit_log(
            db,
            actor=str(_admin.get("sub", "analyst")),
            actor_role=str(_admin.get("role", "analyst")),
            action="vuln_scan",
            target="requirements.txt",
            ip_address=_safe_client_ip(request),
            details=_audit_details(_admin, {"added_count": added_count, "resolved_count": resolved_count}),
        )
        return {
            "scanned": True,
            "added_count": added_count,
            "resolved_count": resolved_count,
            "findings": [f.to_dict() for f in findings],
        }


@router.patch("/api/v1/vulns/{vuln_id}")
async def toggle_vuln_status(
    vuln_id: int,
    request: Request = None,  # type: ignore[assignment]
    db: AsyncSession = Depends(get_db),
    _admin: dict = Depends(require_analyst_auth),
):
    row = await db.get(VulnFindingModel, vuln_id)
    if not row:
        raise HTTPException(status_code=404, detail="Không tìm thấy lỗ hổng.")
    prev_status = row.status
    row.status = "Mitigated" if row.status == "Open" else "Open"
    await _write_audit_log(
        db,
        actor=str(_admin.get("sub", "analyst")),
        actor_role=str(_admin.get("role", "analyst")),
        action="vuln_status_toggle",
        target=str(row.id),
        ip_address=_safe_client_ip(request),
        details=_audit_details(
            _admin,
            {"cve_id": getattr(row, "cve_id", ""), "from": prev_status, "to": row.status},
        ),
    )
    return {"ok": True, "id": str(row.id), "status": row.status}


