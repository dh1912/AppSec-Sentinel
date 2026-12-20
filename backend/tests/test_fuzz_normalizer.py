"""Property-based fuzz tests (Hypothesis) for payload normalizer and URL/text sanitizers."""

import pathlib
import sys
import unittest

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import security_harness  # noqa: F401,E402
from app.core.security import canonicalize_request_target, redact_sensitive_text  # noqa: E402
from app.engine.detector import DetectionEngine  # noqa: E402

try:
    from hypothesis import given, settings as hyp_settings, strategies as st

    HAS_HYPOTHESIS = True
except ImportError:  # pragma: no cover
    HAS_HYPOTHESIS = False


class PayloadNormalizerFuzzTests(unittest.TestCase):
    def test_deterministic_edge_cases_never_crash(self) -> None:
        cases = [
            "",
            "\x00\x01\x02",
            "%" * 200,
            "%25" * 100,
            "\\u0041\\x42" * 100,
            "/*" * 150 + "UNION SELECT" + "*/" * 150,
            "[" * 3000 + '"x"' + "]" * 3000,
            "password=secret&token=abc123&u=https://example.com/?k=v",
            "https://example.com/a/../b//c?z=1&a=2&a=1",
        ]
        for raw in cases:
            norm = DetectionEngine.normalize_payload(raw)
            self.assertIsInstance(norm, str)
            redacted = redact_sensitive_text(raw)
            self.assertIsInstance(redacted, str)
            target = canonicalize_request_target(raw.split("?")[0] or "/", "")
            self.assertIsInstance(target, str)
            self.assertTrue(target.startswith("/"))

    @unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis is not installed in this environment")
    def test_hypothesis_fuzz_normalizer_and_canonicalizer(self) -> None:
        @given(raw=st.text(max_size=512))
        @hyp_settings(max_examples=200, deadline=None)
        def _check(raw: str) -> None:
            norm = DetectionEngine.normalize_payload(raw)
            self.assertIsInstance(norm, str)
            self.assertIsInstance(redact_sensitive_text(raw), str)
            p, _, q = raw.partition("?")
            canon = canonicalize_request_target(p or "/", q)
            self.assertTrue(canon.startswith("/"))

        _check()

    @unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis is not installed in this environment")
    def test_hypothesis_normalizer_is_idempotent_on_stable_inputs(self) -> None:
        @given(raw=st.text(alphabet=st.characters(blacklist_categories=("Cs",)), max_size=256))
        @hyp_settings(max_examples=200, deadline=None)
        def _check_idempotent(raw: str) -> None:
            once = DetectionEngine.normalize_payload(raw)
            twice = DetectionEngine.normalize_payload(once)
            self.assertNotIn("\x00", once)
            # Re-normalizing an already decoded payload without nested escapes/entities converges identically
            if "%" not in once and "&" not in once and "\\u" not in once and "\\x" not in once:
                self.assertEqual(twice, once)

        _check_idempotent()

    @unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis is not installed in this environment")
    def test_hypothesis_canonicalizer_is_idempotent_and_redactor_preserves_type(self) -> None:
        @given(
            path=st.text(max_size=160),
            query=st.text(max_size=160),
        )
        @hyp_settings(max_examples=200, deadline=None)
        def _check_canon(path: str, query: str) -> None:
            first = canonicalize_request_target(path or "/", query)
            p2, _, q2 = first.partition("?")
            second = canonicalize_request_target(p2 or "/", q2)
            self.assertTrue(first.startswith("/"))
            self.assertEqual(second, first)
            red = redact_sensitive_text(first)
            self.assertIsInstance(red, str)

        _check_canon()

    def test_deterministic_evasion_mutations_preserve_detection(self) -> None:
        """Apply nested URL-encode, case mix, SQL comments, full-width, HTML entities, null byte, and alt whitespace."""
        import asyncio
        import html
        import urllib.parse
        from types import SimpleNamespace
        from unittest.mock import AsyncMock, MagicMock

        from app.engine.detector import HttpLogInput, invalidate_rules_cache

        def _to_fullwidth(text: str) -> str:
            return "".join(chr(ord(c) + 0xFEE0) if 0x21 <= ord(c) <= 0x7E else c for c in text)

        def _mix_case(text: str) -> str:
            return "".join(c.upper() if i % 2 == 0 else c.lower() for i, c in enumerate(text))

        def _sql_comment_split(text: str) -> str:
            return text.replace(" ", "/**/")

        mutators = {
            "url_encode_once": lambda s: urllib.parse.quote(s, safe=""),
            "url_encode_double": lambda s: urllib.parse.quote(urllib.parse.quote(s, safe=""), safe=""),
            "mixed_case": _mix_case,
            "sql_comment_ws": _sql_comment_split,
            "fullwidth_unicode": _to_fullwidth,
            "html_entity": lambda s: html.escape(s, quote=True),
            "null_byte_prefix": lambda s: f"\x00{s}\x00",
            "alt_whitespace": lambda s: s.replace(" ", "\t"),
        }

        seeds = [
            ("RULE-SQLI-01", "SQLi", "id=1 UNION SELECT password FROM users"),
            ("RULE-XSS-01", "XSS", "<script>alert(1)</script>"),
            ("RULE-CMDI-01", "CMDi", "host=127.0.0.1; cat /etc/passwd"),
            ("RULE-TRAV-01", "Path Traversal", "file=../../../../etc/passwd"),
            ("RULE-SSRF-01", "SSRF", "url=http://169.254.169.254/latest/meta-data/"),
        ]

        rules = [
            SimpleNamespace(
                id=rid,
                name=atype,
                attack_type=atype,
                threshold_value=1,
                window_seconds=1,
                severity="Critical",
                enabled=True,
                auto_block=True,
                block_ttl_minutes=60,
                mode="enforce",
                anomaly_threshold=5,
            )
            for rid, atype, _ in seeds
        ]
        scalars = MagicMock()
        scalars.all = lambda: rules
        res = MagicMock()
        res.scalars = lambda: scalars
        db = MagicMock()
        db.execute = AsyncMock(return_value=res)
        db.add = MagicMock()
        db.commit = AsyncMock()

        invalidate_rules_cache()
        engine = DetectionEngine(MagicMock())

        async def _run_matrix() -> tuple[int, int, list[tuple[str, str]]]:
            total = 0
            detected = 0
            missed: list[tuple[str, str]] = []
            for _rid, atype, seed in seeds:
                for mname, mfunc in mutators.items():
                    if mname == "sql_comment_ws" and atype != "SQLi":
                        continue
                    total += 1
                    mutated = mfunc(seed)
                    finding = await engine.inspect_signatures(
                        db,
                        HttpLogInput(source_ip="198.51.100.77", method="GET", endpoint="/probe", payload=mutated),
                    )
                    if finding is not None:
                        detected += 1
                    else:
                        missed.append((f"{atype}:{mname}", mutated))
            return detected, total, missed

        detected, total, missed = asyncio.run(_run_matrix())
        survival_rate = detected / total if total else 0.0
        self.assertGreaterEqual(
            survival_rate,
            0.85,
            f"Mutation survival rate dropped to {survival_rate:.2%} ({detected}/{total}); missed={missed}",
        )

    @unittest.skipUnless(HAS_HYPOTHESIS, "hypothesis is not installed in this environment")
    def test_hypothesis_mutated_sqli_survives_normalization(self) -> None:
        @given(
            use_double_url=st.booleans(),
            inject_null=st.booleans(),
            use_upper=st.booleans(),
        )
        @hyp_settings(max_examples=60, deadline=None)
        def _check_mut(use_double_url: bool, inject_null: bool, use_upper: bool) -> None:
            import urllib.parse

            base = "UNION SELECT password FROM users"
            sample = base.upper() if use_upper else base.lower()
            if inject_null:
                sample = sample.replace("UNION", "UNI\x00ON")
            if use_double_url:
                sample = urllib.parse.quote(urllib.parse.quote(sample, safe=""), safe="")
            norm = DetectionEngine.normalize_payload(sample).lower()
            self.assertIn("union", norm)
            self.assertIn("select", norm)

        _check_mut()


if __name__ == "__main__":
    unittest.main()
