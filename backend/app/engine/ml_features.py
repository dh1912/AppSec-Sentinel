"""Pure-stdlib structural payload features for AppSec Sentinel's ML classifier.

Designed to be pickle-safe for joblib serialization inside scikit-learn FeatureUnion
without requiring numpy/scikit-learn at import time.
"""

from __future__ import annotations

import math
import re
import urllib.parse
from collections import Counter
from typing import Any, Iterable

_SPECIAL_CHARS = frozenset("'\"`;|<>&()$[]{}%\\/=+-*#^~")
_PCT_ENCODED_RE = re.compile(r"%[0-9a-fA-F]{2}")
_OPERATOR_MARKERS = ("--", "/*", "*/", "||", "&&", "$(", "$((", "../", "..\\", "';", '";', "</", "{{", "${")
_WORD_RE = re.compile(r"[A-Za-z]{2,}")

FEATURE_NAMES: tuple[str, ...] = (
    "log_len",
    "special_ratio",
    "quote_norm",
    "pct_encoded_ratio",
    "digit_ratio",
    "upper_ratio",
    "whitespace_ratio",
    "operator_density",
    "angle_bracket_ratio",
    "word_count_norm",
    "avg_word_len_norm",
    "entropy_norm",
)


def count_url_decode_rounds(raw_text: str, max_rounds: int = 5) -> int:
    """Count how many URL-decode iterations modify raw_text (0..max_rounds)."""
    current = raw_text or ""
    if "%" not in current:
        return 0
    rounds = 0
    for _ in range(max_rounds):
        decoded = urllib.parse.unquote(current)
        if decoded == current:
            break
        rounds += 1
        current = decoded
    return rounds


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def extract_structural_vector(text: str) -> list[float]:
    """Extract 12 bounded structural features distinguishing prose from injection syntax."""
    s = text or ""
    n = len(s)
    if n == 0:
        return [0.0] * len(FEATURE_NAMES)

    specials = sum(1 for ch in s if ch in _SPECIAL_CHARS)
    quotes = s.count("'") + s.count('"')
    pct_hits = len(_PCT_ENCODED_RE.findall(s))
    digits = sum(1 for ch in s if ch.isdigit())
    uppers = sum(1 for ch in s if ch.isupper())
    spaces = sum(1 for ch in s if ch.isspace())
    op_hits = sum(s.count(tok) for tok in _OPERATOR_MARKERS)
    angles = s.count("<") + s.count(">")
    words = _WORD_RE.findall(s)
    avg_word = (sum(len(w) for w in words) / len(words)) if words else 0.0
    entropy = _shannon_entropy(s)

    return [
        round(min(math.log1p(n) / 8.0, 1.0), 6),
        round(specials / n, 6),
        round(min(quotes, 20) / 20.0, 6),
        round(min((pct_hits * 3) / n, 1.0), 6),
        round(digits / n, 6),
        round(uppers / n, 6),
        round(spaces / n, 6),
        round(min(op_hits / 8.0, 1.0), 6),
        round(angles / n, 6),
        round(min(len(words), 30) / 30.0, 6),
        round(min(avg_word / 12.0, 1.0), 6),
        round(min(entropy / 6.0, 1.0), 6),
    ]


class StructuralFeatureExtractor:
    """Minimal scikit-learn-compatible transformer returning structural payload features."""

    def fit(self, X: Iterable[str], y: Any = None) -> "StructuralFeatureExtractor":
        return self

    def transform(self, X: Iterable[str]) -> list[list[float]]:
        return [extract_structural_vector(item) for item in X]

    def fit_transform(self, X: Iterable[str], y: Any = None) -> list[list[float]]:
        return self.fit(X, y).transform(X)

    def get_feature_names_out(self, input_features: Any = None) -> list[str]:
        return list(FEATURE_NAMES)
