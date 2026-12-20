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
import logging
import pathlib
import re
from typing import Any, Callable

from app.core.config import settings

logger = logging.getLogger("appsec.ml")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[2]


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
        auto_load: bool = True,
    ) -> None:
        self.model_path = _resolve_model_path(model_path) if model_path else pathlib.Path("")
        self.expected_sha256 = (expected_sha256 or "").strip().lower()
        self.max_payload_chars = max(64, int(max_payload_chars))
        self._normalizer = normalizer
        self._loader = loader or _default_joblib_loader
        self._model: Any = None
        self.enabled: bool = False
        self.disabled_reason: str = "not_loaded"
        self.actual_sha256: str = ""
        if auto_load:
            self.load()

    def load(self) -> bool:
        """Verify model SHA-256 and load artifact fail-safely."""
        self._model = None
        self.enabled = False
        self.actual_sha256 = ""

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
        if not hmac.compare_digest(actual, self.expected_sha256):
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
        logger.info("ML classifier loaded from %s (sha256=%s...).", self.model_path, actual[:12])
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
            clf = steps.get("clf")
            if vec is None or clf is None or not hasattr(clf, "coef_"):
                return {"attack": [], "benign": []}
            names = vec.get_feature_names_out()
            coefs = clf.coef_[0]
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
    _singleton_classifier = MlClassifier(
        model_path=settings.ml_model_path,
        expected_sha256=settings.ml_model_sha256,
        max_payload_chars=settings.ml_max_payload_chars,
        normalizer=normalizer,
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
