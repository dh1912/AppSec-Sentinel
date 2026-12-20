"""Unit and integration tests for MlClassifier and DetectionEngine ML integration."""

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

from security_harness import BaseSecurityTestCase

from app.core.config import Settings, settings
from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache
from app.engine.ml_classifier import MlClassifier


class _DummyProbaModel:
    def __init__(self, score: float = 0.9) -> None:
        self.score = score
        self.seen_inputs: list[str] = []

    def predict_proba(self, texts: list[str]) -> list[list[float]]:
        self.seen_inputs.extend(texts)
        return [[1.0 - self.score, self.score] for _ in texts]


def _make_rules() -> dict[str, SimpleNamespace]:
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
            block_request=True,
            block_ttl_minutes=60,
            mode="enforce",
            anomaly_threshold=5,
        ),
    }


def _make_db() -> MagicMock:
    db = MagicMock()
    db.add = MagicMock()
    db.commit = AsyncMock()
    return db


class MlClassifierUnitTests(BaseSecurityTestCase):
    def _write_temp_model(self, content: bytes = b"dummy-model-bytes") -> tuple[str, str]:
        fh = tempfile.NamedTemporaryFile(delete=False)
        try:
            fh.write(content)
            path = fh.name
        finally:
            fh.close()
        digest = hashlib.sha256(content).hexdigest()
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))
        return path, digest

    def test_valid_sha256_loads_and_scores(self) -> None:
        path, digest = self._write_temp_model()
        dummy = _DummyProbaModel(0.88)
        clf = MlClassifier(
            model_path=path,
            expected_sha256=digest,
            max_payload_chars=128,
            normalizer=lambda s: s.strip().lower(),
            loader=lambda _p: dummy,
        )
        self.assertTrue(clf.enabled)
        self.assertEqual(clf.disabled_reason, "")
        self.assertAlmostEqual(clf.predict_proba("  TEST Payload "), 0.88)
        self.assertEqual(dummy.seen_inputs, ["test payload"])

    def test_missing_or_invalid_sha256_refuses_to_load(self) -> None:
        path, _ = self._write_temp_model()
        loader_called = False

        def _boom_loader(_p):
            nonlocal loader_called
            loader_called = True
            return _DummyProbaModel(0.99)

        clf_empty = MlClassifier(model_path=path, expected_sha256="", loader=_boom_loader)
        self.assertFalse(clf_empty.enabled)
        self.assertEqual(clf_empty.disabled_reason, "missing_expected_sha256")
        self.assertFalse(loader_called)

        clf_bad_fmt = MlClassifier(model_path=path, expected_sha256="not-a-sha256", loader=_boom_loader)
        self.assertFalse(clf_bad_fmt.enabled)
        self.assertEqual(clf_bad_fmt.disabled_reason, "invalid_expected_sha256")
        self.assertFalse(loader_called)

    def test_sha256_mismatch_refuses_to_unpickle(self) -> None:
        path, _ = self._write_temp_model(b"tampered-artifact")
        loader_called = False

        def _boom_loader(_p):
            nonlocal loader_called
            loader_called = True
            return _DummyProbaModel(0.99)

        wrong_sha = "0" * 64
        clf = MlClassifier(model_path=path, expected_sha256=wrong_sha, loader=_boom_loader)
        self.assertFalse(clf.enabled)
        self.assertEqual(clf.disabled_reason, "sha256_mismatch")
        self.assertFalse(loader_called)
        self.assertEqual(clf.predict_proba("union select 1"), 0.0)

    def test_missing_file_fails_safely(self) -> None:
        clf = MlClassifier(model_path="/nonexistent/path/model.joblib", expected_sha256="a" * 64)
        self.assertFalse(clf.enabled)
        self.assertEqual(clf.disabled_reason, "model_file_missing")
        self.assertEqual(clf.predict_proba("anything"), 0.0)

    def test_loader_exception_fails_safely(self) -> None:
        path, digest = self._write_temp_model()

        def _failing_loader(_p):
            raise RuntimeError("corrupt pickle")

        clf = MlClassifier(model_path=path, expected_sha256=digest, loader=_failing_loader)
        self.assertFalse(clf.enabled)
        self.assertTrue(clf.disabled_reason.startswith("load_error:"))
        self.assertEqual(clf.predict_proba("payload"), 0.0)

    def test_empty_and_oversized_payloads(self) -> None:
        path, digest = self._write_temp_model()
        dummy = _DummyProbaModel(0.77)
        clf = MlClassifier(
            model_path=path,
            expected_sha256=digest,
            max_payload_chars=100,
            loader=lambda _p: dummy,
        )
        self.assertEqual(clf.predict_proba(""), 0.0)
        self.assertEqual(dummy.seen_inputs, [])

        huge = "A" * 5000
        self.assertAlmostEqual(clf.predict_proba(huge), 0.77)
        self.assertEqual(len(dummy.seen_inputs[0]), 100)

    def test_config_defaults_and_validation(self) -> None:
        cfg = Settings(app_env="development")
        self.assertFalse(cfg.ml_enabled)
        self.assertEqual(cfg.ml_mode, "detect_only")
        with self.assertRaises(ValueError):
            Settings(app_env="development", ml_mode="invalid")
        with self.assertRaises(ValueError):
            Settings(app_env="development", ml_review_threshold=0.9, ml_block_threshold=0.5)


class MlDetectorIntegrationTests(BaseSecurityTestCase):
    async def asyncSetUp(self) -> None:
        invalidate_rules_cache()
        self._old_ml_enabled = settings.ml_enabled
        self._old_ml_mode = settings.ml_mode
        self._old_ml_block = settings.ml_block_threshold
        self._old_ml_review = settings.ml_review_threshold
        settings.ml_block_threshold = 0.85
        settings.ml_review_threshold = 0.55
        settings.ml_mode = "detect_only"

    async def asyncTearDown(self) -> None:
        settings.ml_enabled = self._old_ml_enabled
        settings.ml_mode = self._old_ml_mode
        settings.ml_block_threshold = self._old_ml_block
        settings.ml_review_threshold = self._old_ml_review

    def _make_engine(self, score: float) -> tuple[DetectionEngine, MagicMock]:
        fake_clf = MagicMock(spec=MlClassifier)
        fake_clf.enabled = True
        fake_clf.predict_proba = MagicMock(return_value=score)
        engine = DetectionEngine(MagicMock(), ml_classifier=fake_clf)

        async def _fake_load_rules(_db):
            return _make_rules()

        engine._load_rules = _fake_load_rules  # type: ignore[method-assign]
        return engine, fake_clf

    async def test_ml_disabled_preserves_legacy_behavior(self) -> None:
        settings.ml_enabled = False
        engine, fake_clf = self._make_engine(0.99)
        db = _make_db()
        res = await engine.inspect_signatures(
            db,
            HttpLogInput("198.51.100.1", "GET", "/search", "harmless text"),
        )
        self.assertIsNone(res)
        fake_clf.predict_proba.assert_not_called()

    async def test_rule_hit_keeps_rule_behavior_and_records_ml_score(self) -> None:
        settings.ml_enabled = True
        engine, fake_clf = self._make_engine(0.93)
        db = _make_db()
        res = await engine.inspect_signatures(
            db,
            HttpLogInput("198.51.100.2", "GET", "/api/users?id=1", "1' UNION SELECT 1,2--"),
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.detection_source, "rule")
        self.assertEqual(res.rule_id, "RULE-SQLI-01")
        self.assertAlmostEqual(res.ml_score or 0.0, 0.93)
        self.assertTrue(res.should_auto_block)
        fake_clf.predict_proba.assert_called_once()

    async def test_rule_miss_above_block_threshold_creates_detect_only_ml_alert(self) -> None:
        settings.ml_enabled = True
        settings.ml_mode = "detect_only"
        engine, _ = self._make_engine(0.91)
        db = _make_db()
        res = await engine.inspect_signatures(
            db,
            HttpLogInput("198.51.100.3", "POST", "/api/query", "obfuscated novel payload"),
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.detection_source, "ml")
        self.assertEqual(res.rule_id, "ML-CLASSIFIER-01")
        self.assertEqual(res.attack_type, "ML-Anomaly")
        self.assertAlmostEqual(res.ml_score or 0.0, 0.91)
        self.assertFalse(res.should_auto_block)
        self.assertFalse(res.should_block_request)

    async def test_rule_miss_above_block_threshold_enforce_blocks_request(self) -> None:
        settings.ml_enabled = True
        settings.ml_mode = "enforce"
        engine, _ = self._make_engine(0.95)
        db = _make_db()
        res = await engine.inspect_signatures(
            db,
            HttpLogInput("198.51.100.4", "POST", "/api/query", "obfuscated novel payload"),
        )
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res.detection_source, "ml")
        self.assertFalse(res.should_auto_block)
        self.assertTrue(res.should_block_request)

    async def test_rule_miss_review_band_logs_only_and_returns_none(self) -> None:
        settings.ml_enabled = True
        engine, _ = self._make_engine(0.70)
        db = _make_db()
        with self.assertLogs("appsec.detector", level="INFO") as captured:
            res = await engine.inspect_signatures(
                db,
                HttpLogInput("198.51.100.5", "GET", "/search", "borderline suspicious input"),
            )
        self.assertIsNone(res)
        self.assertTrue(any("ML review candidate" in msg for msg in captured.output))
        db.add.assert_not_called()

    async def test_rule_miss_below_review_threshold_passes_through(self) -> None:
        settings.ml_enabled = True
        engine, _ = self._make_engine(0.12)
        db = _make_db()
        res = await engine.inspect_signatures(
            db,
            HttpLogInput("198.51.100.6", "GET", "/api/products", "category=books"),
        )
        self.assertIsNone(res)
        db.add.assert_not_called()


if __name__ == "__main__":
    unittest.main()
