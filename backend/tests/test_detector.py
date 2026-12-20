import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

try:
    from test_security_regressions import _install_missing_dependency_stubs
except ImportError:
    from backend.tests.test_security_regressions import _install_missing_dependency_stubs

_install_missing_dependency_stubs()

import pathlib  # noqa: E402

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.engine.detector import (  # noqa: E402
    DetectionEngine,
    HttpLogInput,
    invalidate_rules_cache,
)


def _build_all_rules() -> dict[str, SimpleNamespace]:
    return {
        "RULE-SQLI-01": SimpleNamespace(
            id="RULE-SQLI-01",
            name="SQL Injection",
            attack_type="SQLi",
            threshold_value=1,
            window_seconds=1,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        "RULE-XSS-01": SimpleNamespace(
            id="RULE-XSS-01",
            name="XSS",
            attack_type="XSS",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=30,
            mode="enforce",
        ),
        "RULE-CMDI-01": SimpleNamespace(
            id="RULE-CMDI-01",
            name="OS Command Injection",
            attack_type="CMDi",
            threshold_value=1,
            window_seconds=1,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        "RULE-TRAV-01": SimpleNamespace(
            id="RULE-TRAV-01",
            name="Path Traversal",
            attack_type="Path Traversal",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        "RULE-SSRF-01": SimpleNamespace(
            id="RULE-SSRF-01",
            name="SSRF",
            attack_type="SSRF",
            threshold_value=1,
            window_seconds=1,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
        "RULE-BF-01": SimpleNamespace(
            id="RULE-BF-01",
            name="Brute-force",
            attack_type="Brute-force",
            threshold_value=10,
            window_seconds=60,
            severity="High",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=30,
            mode="enforce",
        ),
        "RULE-DDOS-01": SimpleNamespace(
            id="RULE-DDOS-01",
            name="DDoS",
            attack_type="DDoS",
            threshold_value=120,
            window_seconds=10,
            severity="Critical",
            enabled=True,
            auto_block=True,
            block_ttl_minutes=60,
            mode="enforce",
        ),
    }


class DetectorPayloadMatrixTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        invalidate_rules_cache()
        self.rules = _build_all_rules()
        self.engine = DetectionEngine(MagicMock())

        async def _fake_load_rules(_db):
            return self.rules

        self.engine._load_rules = _fake_load_rules  # type: ignore[method-assign]
        self.db = MagicMock()
        self.db.add = MagicMock()
        self.db.commit = AsyncMock()

    async def test_positive_attack_matrix_all_vectors_detected(self):
        attack_cases = [
            # SQLi (plain, double-encoded, inline-comment bypass, blind)
            ("SQLi", "GET", "/api/items?id=1", "1' UNION SELECT username,password FROM users--"),
            ("SQLi", "GET", "/api/items?id=1", "1' UNION ALL SELECT null,version()--"),
            ("SQLi", "POST", "/api/login", "user=' OR 1=1--"),
            ("SQLi", "GET", "/api/items?q=%2527%2520UNION%2520SELECT%25201%252C2--", ""),
            ("SQLi", "GET", "/api/items", "1' UN/**/ION SEL/**/ECT 1,2--"),
            ("SQLi", "GET", "/api/items?sleep=1", "1; WAITFOR DELAY '0:0:5'--"),
            ("SQLi", "GET", "/api/items", "id=1 AND SLEEP(5)"),
            # XSS (script, event handler, javascript URI, HTML entity encoded)
            ("XSS", "POST", "/api/comments", "<script>alert(1)</script>"),
            ("XSS", "POST", "/api/comments", "<img src=x onerror=fetch('https://evil.test')>"),
            ("XSS", "GET", "/api/redirect?next=javascript:alert(document.cookie)", ""),
            ("XSS", "POST", "/api/comments", "&lt;script&gt;alert(1)&lt;/script&gt;"),
            ("XSS", "GET", "/api/profile?bio=%3Csvg%20onload%3Dalert(1)%3E", ""),
            # CMDi
            ("CMDi", "POST", "/api/tools/ping", "host=8.8.8.8; cat /etc/passwd"),
            ("CMDi", "POST", "/api/tools/ping", "host=localhost && whoami"),
            ("CMDi", "GET", "/api/run?arg=$(id)", ""),
            ("CMDi", "POST", "/api/run", "arg=`uname -a`"),
            ("CMDi", "GET", "/api/view?cmd=head+/etc/shadow", ""),
            # Path Traversal
            ("Path Traversal", "GET", "/api/files?name=../../etc/passwd", ""),
            ("Path Traversal", "GET", "/api/files?name=%2e%2e%2f%2e%2e%2fetc%2fpasswd", ""),
            ("Path Traversal", "GET", "/api/files?name=..\\..\\windows\\win.ini", ""),
            ("Path Traversal", "GET", "/api/files?path=/etc/shadow", ""),
            # SSRF
            ("SSRF", "POST", "/api/webhooks", '{"url":"http://169.254.169.254/latest/meta-data/"}'),
            ("SSRF", "POST", "/api/fetch", '{"uri":"http://metadata.google.internal/computeMetadata/v1/"}'),
            ("SSRF", "GET", "/api/proxy?url=http://127.0.0.1:8080/admin", ""),
            ("SSRF", "GET", "/api/oauth?callback=http://localhost:3000/internal", ""),
        ]

        for expected_type, method, endpoint, payload in attack_cases:
            with self.subTest(expected_type=expected_type, endpoint=endpoint, payload=payload):
                res = await self.engine.inspect_signatures(
                    self.db,
                    HttpLogInput(source_ip="198.51.100.10", method=method, endpoint=endpoint, payload=payload),
                )
                self.assertIsNotNone(res, f"Expected {expected_type} detection for {endpoint} {payload}")
                assert res is not None
                self.assertEqual(res.attack_type, expected_type)

    async def test_negative_legitimate_traffic_zero_false_positives(self):
        legitimate_requests = [
            ("GET", "/api/v1/products?page=2&limit=20&sort=price_desc", ""),
            ("GET", "/api/v1/search?q=laptop+gaming+rtx+4070", ""),
            ("POST", "/api/v1/comments", '{"content":"Sản phẩm chạy ổn định, giao diện rất đẹp và dễ hiểu."}'),
            ("POST", "/api/v1/orders", '{"sku":"SKU-2026-01","quantity":2,"note":"Giao giờ hành chính"}'),
            ("GET", "/api/v1/users/profile?tab=security&lang=vi", ""),
            ("POST", "/api/v1/profile", '{"fullName":"Nguyen Van An","bio":"Sinh viên an toàn thông tin K65"}'),
            ("GET", "/api/v1/reports/monthly?month=2026-03&format=csv", ""),
            ("POST", "/api/v1/articles", '{"title":"Hướng dẫn cấu hình Nginx TLS 1.3","tags":["nginx","tls","security"]}'),
            ("GET", "/api/v1/catalog/categories?include_empty=false", ""),
            ("POST", "/api/v1/feedback", '{"rating":5,"comment":"Tốc độ phản hồi nhanh, không lỗi 500."}'),
            ("GET", "/api/v1/health", ""),
            ("GET", "/assets/index-Bv5f.js", ""),
            ("GET", "/assets/logo.svg", ""),
            ("POST", "/api/v1/webhooks/register", '{"url":"https://hooks.partner-service.example/events"}'),
            ("GET", "/api/v1/oauth/callback?code=abc123def456&state=xyz789", ""),
            ("POST", "/api/v1/settings", '{"union_name":"Công đoàn Công ty ABC","department":"Kỹ thuật"}'),
            ("POST", "/api/v1/forms", '{"description":"Please select an option from the dropdown menu."}'),
            ("POST", "/api/v1/docs", '{"snippet":"Use script_version=2.1.0 for clean packaging."}'),
            ("POST", "/api/v1/flags", '{"onerror_fallback":false,"retry_limit":3}'),
            ("POST", "/api/v1/tasks", '{"command":"status_check","schedule":"daily"}'),
            ("GET", "/api/v1/redirect?next=https://portal.example.org/dashboard", ""),
            ("POST", "/api/v1/customers", '{"email":"admin.soc@example.org","phone":"+84901234567"}'),
            ("GET", "/api/v1/audit?limit=50&offset=100", ""),
            ("GET", "/api/v1/events?severity=High&status=Acknowledged", ""),
            ("POST", "/api/v1/notes", '{"markdown":"## Checklist\\n- Kiểm tra chứng chỉ SSL\\n- Bật 2FA"}'),
            ("GET", "/api/v1/invoices/INV-2026-00912?currency=VND", ""),
            ("PUT", "/api/v1/preferences", '{"theme":"dark","timezone":"Asia/Ho_Chi_Minh"}'),
            ("PATCH", "/api/v1/profile", '{"avatar":"https://cdn.example.com/u/42.png"}'),
            ("DELETE", "/api/v1/sessions/f47ac10b-58cc-4372-a567-0e02b2c3d479", ""),
            ("GET", "/api/v1/metrics?from=2026-03-01T00:00:00Z&to=2026-03-02T00:00:00Z", ""),
            ("POST", "/api/v1/search/advanced", '{"filters":{"priceMin":100000,"priceMax":5000000},"query":"tai nghe bluetooth"}'),
            ("GET", "/api/v1/help/faq?topic=two-factor-authentication", ""),
        ]

        self.assertGreaterEqual(len(legitimate_requests), 30)
        false_positives = []
        for method, endpoint, payload in legitimate_requests:
            res = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="198.51.100.20", method=method, endpoint=endpoint, payload=payload),
            )
            if res is not None:
                false_positives.append((endpoint, payload, res.attack_type, res.matched_pattern))
        self.assertEqual(false_positives, [], f"Unexpected false positives: {false_positives}")


if __name__ == "__main__":
    unittest.main()
