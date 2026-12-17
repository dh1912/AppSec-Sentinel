import asyncio
import json
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from app.core.config import settings


class VulnScanError(RuntimeError):
    """Lỗi khi chạy hoặc phân tích kết quả từ công cụ quét lỗ hổng pip-audit."""


@dataclass
class VulnReportItem:
    cve_id: str
    title: str
    component: str
    cvss: float | None
    severity: str
    remediation: str
    detected_at: str

    def to_dict(self) -> dict:
        return asdict(self)


def _score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "Critical"
    if score >= 7.0:
        return "High"
    if score >= 4.0:
        return "Medium"
    if score > 0.0:
        return "Low"
    return "Unknown"


def _normalize_severity_label(raw: str | None) -> str | None:
    if not raw:
        return None
    val = raw.strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "moderate": "Medium",
        "medium": "Medium",
        "low": "Low",
    }
    return mapping.get(val)


def _extract_cvss_and_severity(vuln: dict) -> tuple[float | None, str]:
    cvss_score: float | None = None
    severity_label: str | None = None

    for key in ("cvss", "cvss_score", "score"):
        raw_val = vuln.get(key)
        if isinstance(raw_val, (int, float)) and 0.0 <= float(raw_val) <= 10.0:
            cvss_score = round(float(raw_val), 1)
            break

    raw_sev = vuln.get("severity")
    if isinstance(raw_sev, str):
        severity_label = _normalize_severity_label(raw_sev)
    elif isinstance(raw_sev, list):
        for entry in raw_sev:
            if not isinstance(entry, dict):
                continue
            score_val = entry.get("score")
            if isinstance(score_val, (int, float)) and 0.0 <= float(score_val) <= 10.0:
                cvss_score = round(float(score_val), 1)
                break
            if isinstance(score_val, str):
                try:
                    parsed = float(score_val)
                    if 0.0 <= parsed <= 10.0:
                        cvss_score = round(parsed, 1)
                        break
                except ValueError:
                    pass
            sev_val = _normalize_severity_label(str(entry.get("severity", "")))
            if sev_val and not severity_label:
                severity_label = sev_val

    if cvss_score is not None and not severity_label:
        severity_label = _score_to_severity(cvss_score)

    return cvss_score, (severity_label or "Unknown")


def _parse_pip_audit_output(raw_stdout: str, now_iso: str) -> list[VulnReportItem]:
    try:
        data = json.loads(raw_stdout)
    except json.JSONDecodeError as exc:
        raise VulnScanError("Dữ liệu JSON trả về từ pip-audit không hợp lệ.") from exc

    if not isinstance(data, dict) or not isinstance(data.get("dependencies"), list):
        raise VulnScanError("Cấu trúc kết quả từ pip-audit thiếu trường dependencies hợp lệ.")

    findings: list[VulnReportItem] = []
    for dep in data["dependencies"]:
        if not isinstance(dep, dict):
            continue
        dep_name = dep.get("name", "unknown-package")
        dep_ver = dep.get("version", "unknown")
        for vuln in dep.get("vulns") or []:
            if not isinstance(vuln, dict):
                continue
            fixes = vuln.get("fix_versions") or []
            fix_hint = (
                f"Nâng cấp {dep_name} lên phiên bản {', '.join(fixes)}"
                if fixes
                else "Kiểm tra bản vá mới nhất từ PyPI"
            )
            cvss, severity = _extract_cvss_and_severity(vuln)
            findings.append(
                VulnReportItem(
                    cve_id=vuln.get("id", "PYSEC-UNKNOWN"),
                    title=(vuln.get("description") or "Lỗ hổng gói phụ thuộc Python")[:240],
                    component=f"{dep_name}=={dep_ver}",
                    cvss=cvss,
                    severity=severity,
                    remediation=fix_hint,
                    detected_at=now_iso,
                )
            )
    return findings


def _check_app_security_config(now_iso: str) -> list[VulnReportItem]:
    findings: list[VulnReportItem] = []
    if "*" in settings.cors_allowed_origins:
        findings.append(
            VulnReportItem(
                cve_id="CONFIG-CORS-WILDCARD",
                title="Cấu hình CORS cho phép wildcard (*) làm tăng nguy cơ rò rỉ dữ liệu cross-origin",
                component="FastAPI CORSMiddleware (app/core/config.py)",
                cvss=None,
                severity="High",
                remediation="Giới hạn cors_allowed_origins theo danh sách tên miền chính thức.",
                detected_at=now_iso,
            )
        )
    return findings


def audit_python_dependencies(requirements_path: str = "requirements.txt") -> list[VulnReportItem]:
    """Phiên bản đồng bộ dùng cho script kiểm thử độc lập."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        proc = subprocess.run(
            ["pip-audit", "-r", requirements_path, "--format", "json"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VulnScanError("Quét pip-audit vượt quá thời gian chờ (20s) và đã bị dừng.") from exc
    except (FileNotFoundError, OSError, subprocess.SubprocessError) as exc:
        raise VulnScanError("Không thể khởi chạy pip-audit trên hệ thống.") from exc

    if proc.returncode not in (0, 1) or not proc.stdout.strip():
        err_detail = (proc.stderr or "").strip()[:200]
        raise VulnScanError(
            f"pip-audit thất bại (mã thoát {proc.returncode}){': ' + err_detail if err_detail else ''}."
        )

    findings = _parse_pip_audit_output(proc.stdout, now_iso)
    findings.extend(_check_app_security_config(now_iso))
    return findings


async def audit_python_dependencies_async(requirements_path: str = "requirements.txt") -> list[VulnReportItem]:
    """Chạy pip-audit bất đồng bộ không làm nghẽn event loop FastAPI."""
    now_iso = datetime.now(timezone.utc).isoformat()
    try:
        proc = await asyncio.create_subprocess_exec(
            "pip-audit",
            "-r",
            requirements_path,
            "--format",
            "json",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, OSError) as exc:
        raise VulnScanError("Không tìm thấy hoặc không thể khởi chạy pip-audit trong backend.") from exc

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=25.0)
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise VulnScanError("Quét pip-audit vượt quá thời gian chờ (25s) và đã bị dừng.") from exc

    stdout_text = stdout_bytes.decode("utf-8", errors="ignore").strip()
    stderr_text = stderr_bytes.decode("utf-8", errors="ignore").strip()
    if proc.returncode not in (0, 1) or not stdout_text:
        err_detail = stderr_text[:200]
        raise VulnScanError(
            f"pip-audit thất bại (mã thoát {proc.returncode}){': ' + err_detail if err_detail else ''}."
        )

    findings = _parse_pip_audit_output(stdout_text, now_iso)
    findings.extend(_check_app_security_config(now_iso))
    return findings
