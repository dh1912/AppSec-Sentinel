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
from app.engine.ml_classifier import (
    DEFAULT_ML_BLOCK_THRESHOLD,
    DEFAULT_ML_REVIEW_THRESHOLD,
    MlClassifier,
    init_ml_classifier_from_settings,
    reset_ml_classifier,
)
from app.engine.ml_features import FEATURE_NAMES, StructuralFeatureExtractor, count_url_decode_rounds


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
        self.assertAlmostEqual(cfg.ml_block_threshold, 0.98)
        self.assertAlmostEqual(cfg.ml_review_threshold, 0.68)
        self.assertAlmostEqual(cfg.ml_block_threshold, DEFAULT_ML_BLOCK_THRESHOLD)
        self.assertAlmostEqual(cfg.ml_review_threshold, DEFAULT_ML_REVIEW_THRESHOLD)
        with self.assertRaises(ValueError):
            Settings(app_env="development", ml_mode="invalid")
        with self.assertRaises(ValueError):
            Settings(app_env="development", ml_review_threshold=0.9, ml_block_threshold=0.5)

    def test_metadata_thresholds_loaded_only_when_sha256_matches(self) -> None:
        import json

        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = os.path.join(tmpdir, "payload_clf.joblib")
            meta_path = os.path.join(tmpdir, "payload_clf.meta.json")
            content = b"verified-model-bytes"
            with open(model_path, "wb") as fh:
                fh.write(content)
            digest = hashlib.sha256(content).hexdigest()
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "sha256": digest,
                        "block_threshold": 0.96,
                        "review_threshold": 0.66,
                    },
                    fh,
                )

            clf = MlClassifier(
                model_path=model_path,
                expected_sha256=digest,
                loader=lambda _p: _DummyProbaModel(0.97),
            )
            self.assertTrue(clf.enabled)
            self.assertEqual(clf.threshold_source, "meta")
            self.assertAlmostEqual(clf.block_threshold, 0.96)
            self.assertAlmostEqual(clf.review_threshold, 0.66)

            # Explicit override takes precedence over verified metadata.
            clf_ovr = MlClassifier(
                model_path=model_path,
                expected_sha256=digest,
                block_threshold_override=0.99,
                loader=lambda _p: _DummyProbaModel(0.97),
            )
            self.assertEqual(clf_ovr.threshold_source, "override")
            self.assertAlmostEqual(clf_ovr.block_threshold, 0.99)
            self.assertAlmostEqual(clf_ovr.review_threshold, 0.66)

            # Tampered / mismatched SHA-256 in metadata must be ignored in favor of safe defaults (0.98/0.68).
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "sha256": "0" * 64,
                        "block_threshold": 0.40,
                        "review_threshold": 0.20,
                    },
                    fh,
                )
            with self.assertLogs("appsec.ml", level="WARNING") as captured:
                clf_bad_meta = MlClassifier(
                    model_path=model_path,
                    expected_sha256=digest,
                    loader=lambda _p: _DummyProbaModel(0.97),
                )
            self.assertEqual(clf_bad_meta.threshold_source, "default")
            self.assertAlmostEqual(clf_bad_meta.block_threshold, 0.98)
            self.assertAlmostEqual(clf_bad_meta.review_threshold, 0.68)
            self.assertTrue(any("SHA-256 mismatch" in msg for msg in captured.output))

    def test_metadata_invalid_bounds_and_env_override(self) -> None:
        import json
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as tmpdir:
            model_path = os.path.join(tmpdir, "payload_clf.joblib")
            meta_path = os.path.join(tmpdir, "payload_clf.meta.json")
            content = b"model-bounds"
            with open(model_path, "wb") as fh:
                fh.write(content)
            digest = hashlib.sha256(content).hexdigest()
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "sha256": digest,
                        "block_threshold": 0.50,
                        "review_threshold": 0.90,
                    },
                    fh,
                )
            clf = MlClassifier(
                model_path=model_path,
                expected_sha256=digest,
                loader=lambda _p: _DummyProbaModel(0.80),
            )
            self.assertEqual(clf.threshold_source, "default")
            self.assertAlmostEqual(clf.block_threshold, 0.98)
            self.assertAlmostEqual(clf.review_threshold, 0.68)

            # Valid metadata + env override via init_ml_classifier_from_settings.
            with open(meta_path, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "sha256": digest,
                        "block_threshold": 0.95,
                        "review_threshold": 0.65,
                    },
                    fh,
                )
            old_enabled = settings.ml_enabled
            old_path = settings.ml_model_path
            old_sha = settings.ml_model_sha256
            old_block = settings.ml_block_threshold
            old_review = settings.ml_review_threshold
            try:
                settings.ml_enabled = True
                settings.ml_model_path = model_path
                settings.ml_model_sha256 = digest
                settings.ml_block_threshold = 0.92
                settings.ml_review_threshold = 0.68
                with patch.dict(os.environ, {"ML_BLOCK_THRESHOLD": "0.92"}, clear=False), patch(
                    "app.engine.ml_classifier._default_joblib_loader",
                    return_value=_DummyProbaModel(0.93),
                ):
                    os.environ.pop("ML_REVIEW_THRESHOLD", None)
                    loaded = init_ml_classifier_from_settings(normalizer=lambda s: s)
                assert loaded is not None
                self.assertEqual(loaded.threshold_source, "override")
                self.assertAlmostEqual(loaded.block_threshold, 0.92)
                self.assertAlmostEqual(loaded.review_threshold, 0.65)
            finally:
                settings.ml_enabled = old_enabled
                settings.ml_model_path = old_path
                settings.ml_model_sha256 = old_sha
                settings.ml_block_threshold = old_block
                settings.ml_review_threshold = old_review
                reset_ml_classifier()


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


class _FakeCoefRow(list):
    def __getitem__(self, key):
        res = super().__getitem__(key)
        return _FakeCoefRow(res) if isinstance(key, slice) else res

    def argsort(self):
        return sorted(range(len(self)), key=lambda i: self[i])


class MlFeaturesAndThresholdTests(BaseSecurityTestCase):
    def test_structural_extractor_distinguishes_prose_from_injection_syntax(self) -> None:
        ext = StructuralFeatureExtractor()
        self.assertEqual(ext.get_feature_names_out(), list(FEATURE_NAMES))
        self.assertEqual(len(FEATURE_NAMES), 12)

        empty_vec = ext.fit_transform([""])[0]
        self.assertEqual(empty_vec, [0.0] * 12)

        prose = "I will execute immediate action and declare victory in the meeting"
        attack = "1' UNION SELECT null,password FROM users--/*comment*/||$(id)"
        prose_vec, attack_vec = ext.transform([prose, attack])
        self.assertEqual(len(prose_vec), 12)
        self.assertEqual(len(attack_vec), 12)
        for val in prose_vec + attack_vec:
            self.assertGreaterEqual(val, 0.0)
            self.assertLessEqual(val, 1.0)

        idx = {name: i for i, name in enumerate(FEATURE_NAMES)}
        self.assertGreater(attack_vec[idx["special_ratio"]], prose_vec[idx["special_ratio"]])
        self.assertGreater(attack_vec[idx["operator_density"]], prose_vec[idx["operator_density"]])
        self.assertGreater(attack_vec[idx["quote_norm"]], prose_vec[idx["quote_norm"]])
        self.assertGreater(prose_vec[idx["whitespace_ratio"]], attack_vec[idx["whitespace_ratio"]])

    def test_count_url_decode_rounds(self) -> None:
        self.assertEqual(count_url_decode_rounds("plain text"), 0)
        self.assertEqual(count_url_decode_rounds("100% safe"), 0)
        self.assertEqual(count_url_decode_rounds("%27%20or%201=1"), 1)
        self.assertEqual(count_url_decode_rounds("%252e%252e%252fetc%252fpasswd"), 2)
        self.assertEqual(count_url_decode_rounds("%2525252525252f", max_rounds=3), 3)

    def test_train_ml_select_thresholds_prefers_zero_fpr_and_higher_tie_break(self) -> None:
        import importlib.util
        import pathlib

        script_path = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "train_ml.py"
        spec = importlib.util.spec_from_file_location("train_ml_module", script_path)
        assert spec is not None and spec.loader is not None
        train_ml = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(train_ml)

        # Benign samples max at 0.50, attacks min at 0.90 -> ties on F1=1.0 for 0.52..0.90;
        # conservative tie-break must pick the highest threshold (0.90).
        y_val = [0, 0, 0, 1, 1, 1]
        probs = [0.10, 0.25, 0.50, 0.90, 0.95, 0.99]
        block_thr, review_thr = train_ml._select_thresholds(y_val, probs, max_fpr=0.0)
        self.assertEqual(block_thr, 0.90)
        self.assertEqual(review_thr, 0.60)

        # When zero FPR is impossible, fallback picks the threshold with lowest FPR first.
        y_hard = [0, 0, 0, 0, 1, 1]
        probs_hard = [0.10, 0.20, 0.95, 0.99, 0.80, 0.99]
        # Above 0.96 -> 1 FP (0.25), 1 TP; at 0.80 -> 2 FP (0.50), 2 TP. Fallback minimizes FPR.
        fb_block, fb_review = train_ml._select_thresholds(y_hard, probs_hard, max_fpr=0.0)
        self.assertGreaterEqual(fb_block, 0.96)
        self.assertLessEqual(fb_review, fb_block)

    def test_get_top_ngrams_supports_feature_union_and_ignores_struct_tail(self) -> None:
        fh = tempfile.NamedTemporaryFile(delete=False)
        try:
            fh.write(b"fake-union")
            path = fh.name
        finally:
            fh.close()
        digest = hashlib.sha256(b"fake-union").hexdigest()
        self.addCleanup(lambda: os.path.exists(path) and os.unlink(path))

        fake_tfidf = SimpleNamespace(get_feature_names_out=lambda: ["uni", " the ", "sel"])
        fake_union = SimpleNamespace(transformer_list=[("tfidf", fake_tfidf), ("struct", object())])
        # Tail weight (99.0) belongs to structural feature and must NOT appear as an n-gram.
        fake_clf = SimpleNamespace(coef_=[_FakeCoefRow([2.5, -1.8, 3.1, 99.0])])
        fake_pipe = SimpleNamespace(
            named_steps={"features": fake_union, "clf": fake_clf},
            predict_proba=lambda texts: [[0.1, 0.9] for _ in texts],
        )
        clf = MlClassifier(model_path=path, expected_sha256=digest, loader=lambda _p: fake_pipe)
        top = clf.get_top_ngrams(top_n=2)
        self.assertEqual([x["ngram"] for x in top["attack"]], ["sel", "uni"])
        self.assertEqual([x["ngram"] for x in top["benign"]], [" the ", "uni"])


if __name__ == "__main__":
    unittest.main()
