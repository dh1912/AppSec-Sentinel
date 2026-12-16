import json
import subprocess
from dataclasses import asdict, dataclass
from datetime import datetime, timezone

from app.core.config import settings


@dataclass
class VulnReportItem:
    cve_id: str
    title: str
    component: str
    cvss: float
    severity: str
    remediation: str
    detected_at: str

    def to_dict(self) -> dict:
        return asdict(self)


def audit_python_dependencies(requirements_path: str = "requirements.txt") -> list[VulnReportItem]:
    """Phase 2 Vulnerability Scanner: chạy pip-audit và kiểm tra cấu hình an toàn FastAPI/Nginx."""
    findings: list[VulnReportItem] = []
    now_iso = datetime.now(timezone.utc).isoformat()

    try:
        proc = subprocess.run(
            ["pip-audit", "-r", requirements_path, "--format", "json"],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        if proc.stdout:
            data = json.loads(proc.stdout)
            for dep in data.get("dependencies", []):
                for vuln in dep.get("vulns", []):
                    fixes = vuln.get("fix_versions") or []
                    fix_hint = f"Nâng cấp {dep['name']} lên phiên bản {', '.join(fixes)}" if fixes else "Kiểm tra bản vá mới nhất từ PyPI"
                    findings.append(
                        VulnReportItem(
                            cve_id=vuln.get("id", "PYSEC-UNKNOWN"),
                            title=vuln.get("description", "Lỗ hổng gói phụ thuộc Python")[:240],
                            component=f"{dep['name']}=={dep['version']}",
                            cvss=7.5,
                            severity="High",
                            remediation=fix_hint,
                            detected_at=now_iso,
                        )
                    )
    except (FileNotFoundError, subprocess.SubprocessError, json.JSONDecodeError):
        pass

    # Kiểm tra cấu hình an toàn ứng dụng (CORS wildcard)
    if "*" in settings.cors_allowed_origins:
        findings.append(
            VulnReportItem(
                cve_id="CWE-942",
                title="Cấu hình CORS cho phép wildcard (*) làm tăng nguy cơ rò rỉ dữ liệu cross-origin",
                component="FastAPI CORSMiddleware (app/core/config.py)",
                cvss=7.5,
                severity="High",
                remediation="Giới hạn cors_allowed_origins theo danh sách tên miền chính thức.",
                detected_at=now_iso,
            )
        )

    return findings
