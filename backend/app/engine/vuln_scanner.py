import asyncio
import json
import os
import subprocess
import tempfile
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
            primary_id = str(vuln.get("id") or "PYSEC-UNKNOWN").strip()
            aliases = [str(a).strip() for a in (vuln.get("aliases") or []) if str(a).strip()]
            cve_alias = next((a.upper() for a in aliases if a.upper().startswith("CVE-")), None)
            chosen_cve = cve_alias or primary_id
            raw_desc = (vuln.get("description") or "Lỗ hổng gói phụ thuộc Python").strip()
            if cve_alias and primary_id and primary_id != cve_alias and primary_id not in raw_desc:
                title_text = f"[{primary_id}] {raw_desc}"
            else:
                title_text = raw_desc

            findings.append(
                VulnReportItem(
                    cve_id=chosen_cve,
                    title=title_text[:240],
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


def _get_pip_audit_cache_dir() -> str:
    candidate = os.environ.get("PIP_AUDIT_CACHE_DIR") or os.path.join(tempfile.gettempdir(), "pip-audit-cache")
    try:
        os.makedirs(candidate, exist_ok=True)
        return candidate
    except OSError:
        fallback = os.path.join(tempfile.gettempdir(), "pip-audit-cache")
        os.makedirs(fallback, exist_ok=True)
        return fallback


def _build_pip_audit_cmd(cache_dir: str, requirements_path: str | None = None) -> list[str]:
    """Build the pip-audit CLI invocation shared by sync and async runners.

    When scanning the active runtime environment (requirements_path is None or the
    default 'requirements.txt'), use ``--local``. When a caller supplies a distinct
    requirements file path, audit that file directly via ``-r``.
    """
    cmd = [
        "pip-audit",
        "--format",
        "json",
        "--progress-spinner",
        "off",
        "--cache-dir",
        cache_dir,
    ]
    clean_req = (requirements_path or "").strip()
    if clean_req and clean_req != "requirements.txt":
        cmd.extend(["-r", clean_req])
    else:
        cmd.append("--local")
    return cmd


def _finalize_pip_audit_result(
    returncode: int | None,
    stdout_text: str,
    stderr_text: str,
    now_iso: str,
) -> list[VulnReportItem]:
    if returncode not in (0, 1) or not stdout_text.strip():
        err_detail = (stderr_text or "").strip()[:200]
        raise VulnScanError(
            f"pip-audit thất bại (mã thoát {returncode}){': ' + err_detail if err_detail else ''}."
        )
    findings = _parse_pip_audit_output(stdout_text, now_iso)
    findings.extend(_check_app_security_config(now_iso))
    return findings


def audit_python_dependencies(requirements_path: str | None = None) -> list[VulnReportItem]:
    """Phiên bản đồng bộ dùng cho script kiểm thử độc lập (audit môi trường hoặc requirements file)."""
    now_iso = datetime.now(timezone.utc).isoformat()
    timeout_sec = max(10, int(settings.vuln_scan_timeout_seconds))
    cmd = _build_pip_audit_cmd(_get_pip_audit_cache_dir(), requirements_path=requirements_path)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise VulnScanError(f"Quét pip-audit vượt quá thời gian chờ ({timeout_sec}s) và đã bị dừng.") from exc
    except (FileNotFoundError, OSError, subprocess.SubprocessError) as exc:
        raise VulnScanError("Không thể khởi chạy pip-audit trên hệ thống.") from exc

    return _finalize_pip_audit_result(proc.returncode, proc.stdout, proc.stderr, now_iso)


async def audit_python_dependencies_async(requirements_path: str | None = None) -> list[VulnReportItem]:
    """Chạy pip-audit bất đồng bộ trên môi trường đang cài hoặc requirements file chỉ định."""
    now_iso = datetime.now(timezone.utc).isoformat()
    timeout_sec = max(10, int(settings.vuln_scan_timeout_seconds))
    cmd = _build_pip_audit_cmd(_get_pip_audit_cache_dir(), requirements_path=requirements_path)
    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, OSError) as exc:
        raise VulnScanError("Không tìm thấy hoặc không thể khởi chạy pip-audit trong backend.") from exc

    try:
        stdout_bytes, stderr_bytes = await asyncio.wait_for(proc.communicate(), timeout=float(timeout_sec))
    except asyncio.TimeoutError as exc:
        proc.kill()
        await proc.wait()
        raise VulnScanError(f"Quét pip-audit vượt quá thời gian chờ ({timeout_sec}s) và đã bị dừng.") from exc

    stdout_text = stdout_bytes.decode("utf-8", errors="ignore").strip()
    stderr_text = stderr_bytes.decode("utf-8", errors="ignore").strip()
    return _finalize_pip_audit_result(proc.returncode, stdout_text, stderr_text, now_iso)
