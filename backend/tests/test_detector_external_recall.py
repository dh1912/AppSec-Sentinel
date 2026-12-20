"""Regression tests for controlled recall improvements with benign counter-examples."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from security_harness import BaseSecurityTestCase

from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache


def _default_rules():
    specs = [
        ("RULE-SQLI-01", "SQL Injection", "SQLi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-XSS-01", "Cross-Site Scripting", "XSS", "High", 30, 5, "enforce", True, True),
        ("RULE-CMDI-01", "OS Command Injection", "CMDi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-TRAV-01", "Path Traversal", "Path Traversal", "High", 60, 5, "enforce", True, True),
        ("RULE-SSRF-01", "Server-Side Request Forgery", "SSRF", "Critical", 60, 5, "enforce", True, True),
    ]
    return [
        SimpleNamespace(
            id=rid,
            name=name,
            attack_type=atype,
            threshold_value=1,
            window_seconds=1,
            severity=sev,
            enabled=True,
            auto_block=auto_block,
            block_request=block_request,
            block_ttl_minutes=ttl,
            mode=mode,
            anomaly_threshold=threshold,
        )
        for rid, name, atype, sev, ttl, threshold, mode, auto_block, block_request in specs
    ]


def _mock_db():
    scalars = MagicMock()
    scalars.all = _default_rules
    result = MagicMock()
    result.scalars = lambda: scalars
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    db.add = MagicMock()
    db.commit = AsyncMock()
    return db


class DetectorExternalRecallRegressionTests(BaseSecurityTestCase):
    def setUp(self):
        super().setUp()
        invalidate_rules_cache()
        self.engine = DetectionEngine(MagicMock())
        self.db = _mock_db()

    async def test_cmdi_substitution_and_arithmetic_detected_without_plain_echo_fp(self):
        attacks = [
            ";echo%20AGIYMZ$((69%2B52))$(echo%20AGIYMZ)AGIYMZ",
            "&&echo%20PVJXOS$((12%2B1))$(echo%20PVJXOS)PVJXOS",
            "|echo%20TJEGSE$((27%2B57))$(echo%20TJEGSE)TJEGSE",
            "%0aecho%20VVIEOJ$((30%2B78))$(echo%20VVIEOJ)VVIEOJ",
            "$(printf hello)",
        ]
        for payload in attacks:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="198.51.100.1", method="GET", endpoint="/search", payload=payload),
            )
            self.assertIsNotNone(hit, msg=f"Expected CMDi detection for {payload!r}")
            assert hit is not None
            self.assertEqual(hit.attack_type, "CMDi")

        benign = [
            "q=echo dot 5th generation speaker",
            '{"message":"The canyon echo was loud at sunset"}',
            "note=please check echo cancellation settings",
            "price=$120+(tax)",
        ]
        for payload in benign:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="203.0.113.1", method="GET", endpoint="/search", payload=payload),
            )
            self.assertIsNone(hit, msg=f"Unexpected FP on benign payload {payload!r}")

    async def test_sqli_tautology_and_blind_detected_without_english_keyword_fp(self):
        attacks = [
            "or 0=0 #",
            ")%20or%20('x'='x",
            "%20or%201=1",
            "or 'a'='a",
            "hi') or ('a'='a",
            "union all select @@version--",
            "; execute immediate 'sel' || 'ect us' || 'er'",
            "t'exec master..xp_cmdshell 'nslookup example.com'",
            "declare @q nvarchar (200) 0x730065006c00650063",
        ]
        for payload in attacks:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="198.51.100.2", method="GET", endpoint="/search", payload=payload),
            )
            self.assertIsNotNone(hit, msg=f"Expected SQLi detection for {payload!r}")
            assert hit is not None
            self.assertEqual(hit.attack_type, "SQLi")

        benign = [
            "q=please select a seat near the window",
            "note=drop by the office after lunch",
            "term=union station schedules and express train times",
            "query=update profile or delete old draft",
            "filter=a=1&b=2&sort=asc&limit=20",
            "msg=choose red or blue and press submit",
        ]
        for payload in benign:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="203.0.113.2", method="GET", endpoint="/search", payload=payload),
            )
            self.assertIsNone(hit, msg=f"Unexpected FP on benign payload {payload!r}")

    async def test_path_traversal_double_encoded_and_dotfiles_without_normal_path_fp(self):
        attacks = [
            "/%25%5c..%25%5c..%25%5c..%25%5c..%00",
            "/..\\..\\..\\windows\\win.ini",
            "/.bashrc",
            "/boot/grub/grub.conf",
        ]
        for payload in attacks:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="198.51.100.3", method="GET", endpoint="/files", payload=payload),
            )
            self.assertIsNotNone(hit, msg=f"Expected Path Traversal detection for {payload!r}")
            assert hit is not None
            self.assertEqual(hit.attack_type, "Path Traversal")

        benign = [
            "file=/assets/docs/manual.pdf",
            "path=/api/v1/users/profile",
            "q=overview...next section",
        ]
        for payload in benign:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="203.0.113.3", method="GET", endpoint="/files", payload=payload),
            )
            self.assertIsNone(hit, msg=f"Unexpected FP on benign payload {payload!r}")

    async def test_xss_css_legacy_schemes_and_utf7_without_benign_style_fp(self):
        attacks = [
            '<DIV STYLE="width: expression(alert(\'XSS\'));">',
            '<STYLE>BODY{-moz-binding:url("http://example.invalid/x.xml#xss")}</STYLE>',
            '<IMG STYLE="xss:expr/*XSS*/ession(alert(\'XSS\'))">',
            '<IMG SRC=\'vbscript:msgbox("XSS")\'>',
            '<OBJECT TYPE="text/x-scriptlet" DATA="http://example.invalid/x.html"></OBJECT>',
            '<HEAD></HEAD>+ADw-SCRIPT+AD4-alert(\'XSS\');+ADw-/SCRIPT+AD4-',
        ]
        for payload in attacks:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="198.51.100.4", method="GET", endpoint="/comment", payload=payload),
            )
            self.assertIsNotNone(hit, msg=f"Expected XSS detection for {payload!r}")
            assert hit is not None
            self.assertEqual(hit.attack_type, "XSS")

        benign = [
            '<div style="color: #333; font-size: 14px;">Hello world</div>',
            '{"bio":"Learning CSS expression patterns and safe styling"}',
            '<a href="https://example.org/docs">Read docs</a>',
        ]
        for payload in benign:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="203.0.113.4", method="GET", endpoint="/comment", payload=payload),
            )
            self.assertIsNone(hit, msg=f"Unexpected FP on benign payload {payload!r}")

    async def test_reported_false_positives_and_docs_prose_allowed(self):
        cases = [
            ("/api/v1/notes", '{"body":"I will execute immediate action and declare victory"}'),
            ("/api/v1/notes", '{"body":"Use $(( 1 + 2 )) to do arithmetic in bash"}'),
            ("/api/v1/files", "path=/home/user/.bashrc.backup.txt"),
            ("/api/v1/files", "path=/home/alice/.bash_profile.old"),
            ("/api/v1/files", "path=/home/bob/.bash_history.bak"),
            ("/api/v1/notes", '{"body":"Add your alias to ~/.bashrc for convenience."}'),
            ("/api/v1/notes", '{"body":"Always disable xp_cmdshell in SQL Server production."}'),
            ("/api/v1/notes", '{"body":"Avoid execute immediate without bind variables in PL/SQL."}'),
            ("/api/v1/notes", '{"body":"Review sp_executesql parameterization in the handbook."}'),
            ("/api/v1/notes", '{"body":"Restrict Oracle UTL_HTTP.REQUEST in hardened databases."}'),
            ("/api/v1/notes", '{"body":"Example SQLi: or 1=1 returns all rows if unescaped."}'),
            ("/api/v1/notes", '{"body":"We run mocha tests and compare with LiveScript history."}'),
            ("/api/v1/notes", '{"body":"Use printf or echo when documenting $(( 3 + 4 )) math."}'),
        ]
        for endpoint, payload in cases:
            hit = await self.engine.inspect_signatures(
                self.db,
                HttpLogInput(source_ip="203.0.113.9", method="POST", endpoint=endpoint, payload=payload),
            )
            self.assertIsNone(hit, msg=f"Unexpected FP on {endpoint} {payload!r} -> {hit}")
