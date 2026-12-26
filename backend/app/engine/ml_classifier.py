"""Optional SHA-256-verified ML payload classifier running alongside rule signatures.

Safety guarantees:
- Disabled by default (settings.ml_enabled == False).
- Verifies SHA-256 digest before calling joblib.load (joblib uses pickle).
- Fail-safe: missing file, missing/mismatched SHA-256, missing sklearn/joblib, or corrupt
  model disables ML and logs a warning instead of crashing the API.
- Truncates payload length before normalization and inference to bound CPU/memory cost.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import os
import pathlib
import re
from typing import Any, Callable

from app.core.config import settings

logger = logging.getLogger("appsec.ml")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[2]
DEFAULT_ML_BLOCK_THRESHOLD = 0.98
DEFAULT_ML_REVIEW_THRESHOLD = 0.68


def _parse_valid_threshold(value: Any) -> float | None:
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        return None
    parsed = float(value)
    if not math.isfinite(parsed) or not (0.0 <= parsed <= 1.0):
        return None
    return parsed


def compute_file_sha256(path: pathlib.Path) -> str:
    """Stream SHA-256 digest of a file in 64 KiB chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _resolve_model_path(raw_path: str) -> pathlib.Path:
    candidate = pathlib.Path(raw_path)
    if candidate.is_absolute():
        return candidate
    if candidate.exists():
        return candidate
    return _BACKEND_ROOT / candidate


def _default_joblib_loader(path: pathlib.Path) -> Any:
    import joblib

    return joblib.load(path)


class MlClassifier:
    """Wrapper enforcing SHA-256 verification, length bounding, and fail-safe degradation."""

    def __init__(
        self,
        model_path: str,
        expected_sha256: str,
        *,
        max_payload_chars: int = 4096,
        normalizer: Callable[[str], str] | None = None,
        loader: Callable[[pathlib.Path], Any] | None = None,
        default_block_threshold: float = DEFAULT_ML_BLOCK_THRESHOLD,
        default_review_threshold: float = DEFAULT_ML_REVIEW_THRESHOLD,
        block_threshold_override: float | None = None,
        review_threshold_override: float | None = None,
        metadata_path: pathlib.Path | str | None = None,
        auto_load: bool = True,
    ) -> None:
        self.model_path = _resolve_model_path(model_path) if model_path else pathlib.Path("")
        self.metadata_path = (
            pathlib.Path(metadata_path)
            if metadata_path is not None
            else (self.model_path.with_suffix(".meta.json") if str(self.model_path) else pathlib.Path(""))
        )
        self.expected_sha256 = (expected_sha256 or "").strip().lower()
        self.max_payload_chars = max(64, int(max_payload_chars))
        self._normalizer = normalizer
        self._loader = loader or _default_joblib_loader
        self._default_block_threshold = float(default_block_threshold)
        self._default_review_threshold = float(default_review_threshold)
        self._block_threshold_override: float | None = _parse_valid_threshold(block_threshold_override)
        self._review_threshold_override: float | None = _parse_valid_threshold(review_threshold_override)
        self._model: Any = None
        self.enabled: bool = False
        self.disabled_reason: str = "not_loaded"
        self.actual_sha256: str = ""
        self.meta_block_threshold: float | None = None
        self.meta_review_threshold: float | None = None
        self.block_threshold: float = self._default_block_threshold
        self.review_threshold: float = self._default_review_threshold
        self.threshold_source: str = "default"
        self._apply_resolved_thresholds()
        if auto_load:
            self.load()

    def _apply_resolved_thresholds(self) -> None:
        """Resolve effective thresholds: explicit override > verified metadata > fallback default."""
        used_meta = False
        used_override = False

        if self._block_threshold_override is not None:
            block_thr = self._block_threshold_override
            used_override = True
        elif self.meta_block_threshold is not None:
            block_thr = self.meta_block_threshold
            used_meta = True
        else:
            block_thr = self._default_block_threshold

        if self._review_threshold_override is not None:
            review_thr = self._review_threshold_override
            used_override = True
        elif self.meta_review_threshold is not None:
            review_thr = self.meta_review_threshold
            used_meta = True
        else:
            review_thr = self._default_review_threshold

        if review_thr > block_thr:
            logger.warning(
                "ML review threshold (%.2f) exceeded block threshold (%.2f); clamping review threshold to %.2f.",
                review_thr,
                block_thr,
                block_thr,
            )
            review_thr = block_thr

        self.block_threshold = block_thr
        self.review_threshold = review_thr
        if used_override:
            self.threshold_source = "override"
        elif used_meta:
            self.threshold_source = "meta"
        else:
            self.threshold_source = "default"

    def _load_verified_metadata_thresholds(self, actual_sha256: str) -> None:
        """Read thresholds from sibling .meta.json only when its sha256 matches the verified model."""
        self.meta_block_threshold = None
        self.meta_review_threshold = None
        if not str(self.metadata_path) or not self.metadata_path.is_file():
            return
        try:
            raw_meta = json.loads(self.metadata_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            logger.warning(
                "ML metadata ignored (%s): failed to read/parse %s.",
                exc,
                self.metadata_path,
            )
            return
        if not isinstance(raw_meta, dict):
            logger.warning("ML metadata ignored: %s is not a JSON object.", self.metadata_path)
            return
        meta_sha = str(raw_meta.get("sha256") or "").strip().lower()
        if not _SHA256_HEX_RE.match(meta_sha) or not hmac.compare_digest(
            meta_sha.encode("utf-8"), actual_sha256.encode("utf-8")
        ):
            logger.warning(
                "ML metadata SHA-256 mismatch for %s; ignoring meta thresholds and using fallback defaults.",
                self.metadata_path,
            )
            return
        meta_block = _parse_valid_threshold(raw_meta.get("block_threshold"))
        meta_review = _parse_valid_threshold(raw_meta.get("review_threshold"))
        if meta_block is None or meta_review is None:
            logger.warning(
                "ML metadata ignored: invalid threshold values in %s.",
                self.metadata_path,
            )
            return
        if meta_review > meta_block:
            logger.warning(
                "ML metadata ignored: review_threshold (%.2f) > block_threshold (%.2f) in %s.",
                meta_review,
                meta_block,
                self.metadata_path,
            )
            return
        self.meta_block_threshold = meta_block
        self.meta_review_threshold = meta_review

    def load(self) -> bool:
        """Verify model SHA-256 and load artifact fail-safely."""
        self._model = None
        self.enabled = False
        self.actual_sha256 = ""
        self.meta_block_threshold = None
        self.meta_review_threshold = None
        self._apply_resolved_thresholds()

        if not self.expected_sha256:
            self.disabled_reason = "missing_expected_sha256"
            logger.warning(
                "ML classifier disabled: ML_MODEL_SHA256 is empty (refusing to unpickle unverified file)."
            )
            return False

        if not _SHA256_HEX_RE.match(self.expected_sha256):
            self.disabled_reason = "invalid_expected_sha256"
            logger.warning("ML classifier disabled: ML_MODEL_SHA256 is not a valid 64-char hex digest.")
            return False

        if not str(self.model_path) or not self.model_path.is_file():
            self.disabled_reason = "model_file_missing"
            logger.warning("ML classifier disabled: model file not found at %s.", self.model_path)
            return False

        try:
            actual = compute_file_sha256(self.model_path)
        except OSError as exc:
            self.disabled_reason = "model_read_error"
            logger.warning("ML classifier disabled: failed to read %s (%s).", self.model_path, exc)
            return False

        self.actual_sha256 = actual
        if not hmac.compare_digest(actual.encode("utf-8"), self.expected_sha256.encode("utf-8")):
            self.disabled_reason = "sha256_mismatch"
            logger.warning(
                "ML classifier disabled: SHA-256 mismatch for %s (expected=%s..., actual=%s...).",
                self.model_path,
                self.expected_sha256[:12],
                actual[:12],
            )
            return False

        try:
            loaded = self._loader(self.model_path)
        except Exception as exc:
            self.disabled_reason = f"load_error:{type(exc).__name__}"
            logger.warning("ML classifier disabled: failed to load %s (%s).", self.model_path, exc)
            return False

        if not hasattr(loaded, "predict_proba"):
            self.disabled_reason = "missing_predict_proba"
            logger.warning("ML classifier disabled: loaded object lacks predict_proba().")
            return False

        self._model = loaded
        self.enabled = True
        self.disabled_reason = ""
        self._load_verified_metadata_thresholds(actual)
        self._apply_resolved_thresholds()
        logger.info(
            "ML classifier loaded from %s (sha256=%s..., block_threshold=%.2f, review_threshold=%.2f, source=%s).",
            self.model_path,
            actual[:12],
            self.block_threshold,
            self.review_threshold,
            self.threshold_source,
        )
        return True

    def _prepare_text(self, payload: str) -> str:
        raw = payload or ""
        if len(raw) > self.max_payload_chars:
            raw = raw[: self.max_payload_chars]
        if self._normalizer is not None:
            return self._normalizer(raw)
        return raw

    def predict_proba(self, payload: str) -> float:
        """Return attack probability in [0.0, 1.0]; fail-safe to 0.0 when disabled or on error."""
        if not self.enabled or self._model is None:
            return 0.0
        if not payload:
            return 0.0
        try:
            text = self._prepare_text(payload)
            if not text:
                return 0.0
            proba_row = self._model.predict_proba([text])[0]
            if len(proba_row) >= 2:
                prob = float(proba_row[1])
            else:
                prob = float(proba_row[0])
            if prob < 0.0:
                return 0.0
            if prob > 1.0:
                return 1.0
            return prob
        except Exception as exc:
            logger.warning("ML classifier inference failed (%s); returning 0.0.", exc)
            return 0.0

    def get_top_ngrams(self, top_n: int = 20) -> dict[str, list[dict[str, float | str]]]:
        """Return top positive/negative n-gram weights when the underlying model is linear."""
        if not self.enabled or self._model is None:
            return {"attack": [], "benign": []}
        try:
            steps = getattr(self._model, "named_steps", None)
            if not isinstance(steps, dict):
                return {"attack": [], "benign": []}
            vec = steps.get("tfidf")
            if vec is None and "features" in steps:
                for t_name, transformer in getattr(steps["features"], "transformer_list", ()):
                    if t_name == "tfidf":
                        vec = transformer
                        break
            clf = steps.get("clf")
            if vec is None or clf is None or not hasattr(clf, "coef_"):
                return {"attack": [], "benign": []}
            names = vec.get_feature_names_out()
            coefs = clf.coef_[0][: len(names)]
            pos_idx = coefs.argsort()[::-1][:top_n]
            neg_idx = coefs.argsort()[:top_n]
            return {
                "attack": [{"ngram": str(names[i]), "weight": round(float(coefs[i]), 4)} for i in pos_idx],
                "benign": [{"ngram": str(names[i]), "weight": round(float(coefs[i]), 4)} for i in neg_idx],
            }
        except Exception:
            return {"attack": [], "benign": []}


_singleton_classifier: MlClassifier | None = None


def init_ml_classifier_from_settings(normalizer: Callable[[str], str] | None = None) -> MlClassifier | None:
    """Initialize global ML classifier once when ML_ENABLED=true."""
    global _singleton_classifier
    if not settings.ml_enabled:
        _singleton_classifier = None
        return None
    if normalizer is None:
        from app.engine.detector import DetectionEngine

        normalizer = DetectionEngine.normalize_payload
    block_override = settings.ml_block_threshold if (os.environ.get("ML_BLOCK_THRESHOLD") or "").strip() else None
    review_override = settings.ml_review_threshold if (os.environ.get("ML_REVIEW_THRESHOLD") or "").strip() else None
    _singleton_classifier = MlClassifier(
        model_path=settings.ml_model_path,
        expected_sha256=settings.ml_model_sha256,
        max_payload_chars=settings.ml_max_payload_chars,
        normalizer=normalizer,
        default_block_threshold=settings.ml_block_threshold,
        default_review_threshold=settings.ml_review_threshold,
        block_threshold_override=block_override,
        review_threshold_override=review_override,
    )
    return _singleton_classifier


def get_ml_classifier() -> MlClassifier | None:
    """Return initialized ML classifier when ML_ENABLED=true (lazy-initializes if needed)."""
    if not settings.ml_enabled:
        return None
    if _singleton_classifier is None:
        return init_ml_classifier_from_settings()
    return _singleton_classifier


def reset_ml_classifier() -> None:
    global _singleton_classifier
    _singleton_classifier = None
