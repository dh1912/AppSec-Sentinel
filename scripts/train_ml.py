#!/usr/bin/env python3
"""Train and compare payload classifiers alongside AppSec Sentinel's rule engine.

Data split policy (strictly enforced):
- Train set:      backend/tests/eval/{attacks,benign}.json
- Validation set: backend/tests/holdout/{attacks,benign}.json (model comparison & threshold tuning)
- Blind holdout:  NEVER read by this script (reserved for final evaluation via scripts/eval_detector.py).

Exports:
- backend/models/payload_clf.joblib
- backend/models/payload_clf.joblib.sha256
- backend/models/payload_clf.meta.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import sys
import time
from datetime import datetime, timezone
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
BACKEND_ROOT = REPO_ROOT / "backend"
TESTS_ROOT = BACKEND_ROOT / "tests"

if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
if str(TESTS_ROOT) not in sys.path:
    sys.path.insert(0, str(TESTS_ROOT))

try:
    import sqlalchemy  # noqa: F401
except ModuleNotFoundError:
    import security_harness  # noqa: F401

from app.engine.detector import DetectionEngine  # noqa: E402

RANDOM_STATE = 42
MAX_PAYLOAD_CHARS = 4096


def _load_split(split_dir: pathlib.Path, max_chars: int = MAX_PAYLOAD_CHARS) -> tuple[list[str], list[int]]:
    attacks = json.loads((split_dir / "attacks.json").read_text(encoding="utf-8"))
    benign = json.loads((split_dir / "benign.json").read_text(encoding="utf-8"))
    texts: list[str] = []
    labels: list[int] = []
    for item in attacks:
        combined = f"{item.get('endpoint', '')} {item.get('payload', '')}".strip()[:max_chars]
        texts.append(DetectionEngine.normalize_payload(combined))
        labels.append(1)
    for item in benign:
        combined = f"{item.get('endpoint', '')} {item.get('payload', '')}".strip()[:max_chars]
        texts.append(DetectionEngine.normalize_payload(combined))
        labels.append(0)
    return texts, labels


def _compute_metrics(y_true: list[int], probs: list[float], threshold: float) -> dict[str, Any]:
    tp = fp = tn = fn = 0
    for truth, p in zip(y_true, probs):
        pred = 1 if p >= threshold else 0
        if truth == 1 and pred == 1:
            tp += 1
        elif truth == 0 and pred == 1:
            fp += 1
        elif truth == 0 and pred == 0:
            tn += 1
        else:
            fn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    return {
        "threshold": round(threshold, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "fp_rate": round(fpr, 4),
    }


def _select_thresholds(y_val: list[int], probs: list[float], max_fpr: float) -> tuple[float, float]:
    """Select block threshold maximizing F1 subject to validation FPR <= max_fpr (fallback: highest F1)."""
    candidates = [round(x / 100.0, 2) for x in range(30, 96, 5)]
    constrained: list[tuple[float, float, float]] = []
    unconstrained: list[tuple[float, float, float]] = []
    for thr in candidates:
        m = _compute_metrics(y_val, probs, thr)
        entry = (m["f1"], m["recall"], thr)
        unconstrained.append(entry)
        if m["fp_rate"] <= max_fpr:
            constrained.append(entry)
    pool = constrained if constrained else unconstrained
    best = max(pool, key=lambda t: (t[0], t[1], t[2]))
    block_thr = best[2]
    review_thr = max(0.30, round(block_thr - 0.25, 2))
    return block_thr, review_thr


def _extract_top_ngrams(pipeline: Any, top_n: int = 20) -> dict[str, list[dict[str, float | str]]]:
    try:
        vec = pipeline.named_steps.get("tfidf")
        clf = pipeline.named_steps.get("clf")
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


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser(description="Train AppSec Sentinel ML payload classifier.")
    parser.add_argument("--train-dir", type=pathlib.Path, default=TESTS_ROOT / "eval")
    parser.add_argument("--val-dir", type=pathlib.Path, default=TESTS_ROOT / "holdout")
    parser.add_argument("--out", type=pathlib.Path, default=BACKEND_ROOT / "models" / "payload_clf.joblib")
    parser.add_argument("--max-fpr", type=float, default=0.05)
    parser.add_argument("--max-chars", type=int, default=MAX_PAYLOAD_CHARS)
    parser.add_argument(
        "--model",
        choices=("auto", "logreg", "linear_svc", "random_forest"),
        default="auto",
        help="Model to export; 'auto' picks the best validation F1 (tie-break: lower FPR, prefer logreg).",
    )
    args = parser.parse_args()

    # Safety guard: refuse to train or tune on holdout_blind.
    for path in (args.train_dir, args.val_dir):
        if "holdout_blind" in path.parts:
            print("ERROR: refusing to train or tune thresholds on holdout_blind.", file=sys.stderr)
            return 2

    try:
        import joblib
        import sklearn
        from sklearn.calibration import CalibratedClassifierCV
        from sklearn.ensemble import RandomForestClassifier
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression
        from sklearn.pipeline import Pipeline
        from sklearn.svm import LinearSVC
    except ImportError as exc:
        print(
            f"ERROR: scikit-learn and joblib are required to train the ML classifier ({exc}). "
            "Install them with: pip install -r backend/requirements.txt",
            file=sys.stderr,
        )
        return 2

    X_train, y_train = _load_split(args.train_dir, max_chars=args.max_chars)
    X_val, y_val = _load_split(args.val_dir, max_chars=args.max_chars)
    print(f"Loaded train={len(X_train)} (attacks={sum(y_train)}, benign={len(y_train) - sum(y_train)})")
    print(f"Loaded val={len(X_val)} (attacks={sum(y_val)}, benign={len(y_val) - sum(y_val)})")

    candidates = {
        "logreg": Pipeline(
            [
                ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5))),
                (
                    "clf",
                    LogisticRegression(
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                        max_iter=1000,
                    ),
                ),
            ]
        ),
        "linear_svc": Pipeline(
            [
                ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5))),
                (
                    "clf",
                    CalibratedClassifierCV(
                        LinearSVC(class_weight="balanced", random_state=RANDOM_STATE),
                        cv=5,
                    ),
                ),
            ]
        ),
        "random_forest": Pipeline(
            [
                ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), max_features=5000)),
                (
                    "clf",
                    RandomForestClassifier(
                        n_estimators=200,
                        class_weight="balanced",
                        random_state=RANDOM_STATE,
                        n_jobs=-1,
                    ),
                ),
            ]
        ),
    }

    results: dict[str, dict[str, Any]] = {}
    fitted: dict[str, Any] = {}
    for name, pipe in candidates.items():
        t0 = time.perf_counter()
        pipe.fit(X_train, y_train)
        fit_s = round(time.perf_counter() - t0, 3)
        probs = [float(p) for p in pipe.predict_proba(X_val)[:, 1]]
        default_metrics = _compute_metrics(y_val, probs, 0.5)
        block_thr, review_thr = _select_thresholds(y_val, probs, max_fpr=args.max_fpr)
        tuned_metrics = _compute_metrics(y_val, probs, block_thr)
        fitted[name] = pipe
        results[name] = {
            "fit_seconds": fit_s,
            "default_0_5": default_metrics,
            "tuned": tuned_metrics,
            "block_threshold": block_thr,
            "review_threshold": review_thr,
        }
        print(
            f"[{name:<13}] fit={fit_s:.3f}s "
            f"val@0.5 F1={default_metrics['f1']:.4f} FPR={default_metrics['fp_rate']:.4f} | "
            f"tuned@{block_thr:.2f} P={tuned_metrics['precision']:.4f} R={tuned_metrics['recall']:.4f} "
            f"F1={tuned_metrics['f1']:.4f} FPR={tuned_metrics['fp_rate']:.4f}"
        )

    if args.model == "auto":
        preference = {"logreg": 3, "linear_svc": 2, "random_forest": 1}
        selected_name = max(
            results.keys(),
            key=lambda n: (
                results[n]["tuned"]["f1"],
                -results[n]["tuned"]["fp_rate"],
                preference[n],
            ),
        )
    else:
        selected_name = args.model

    selected_pipe = fitted[selected_name]
    selected_info = results[selected_name]

    args.out.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(selected_pipe, args.out, compress=3)
    digest = _sha256_file(args.out)
    sha_path = args.out.with_suffix(args.out.suffix + ".sha256")
    sha_path.write_text(f"{digest}  {args.out.name}\n", encoding="utf-8")

    top_ngrams = _extract_top_ngrams(fitted["logreg"], top_n=20)
    meta = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "joblib_version": joblib.__version__,
        "python_version": sys.version.split()[0],
        "random_state": RANDOM_STATE,
        "max_payload_chars": args.max_chars,
        "train_dir": str(args.train_dir.relative_to(REPO_ROOT)),
        "val_dir": str(args.val_dir.relative_to(REPO_ROOT)),
        "train_size": len(X_train),
        "train_attacks": sum(y_train),
        "train_benign": len(y_train) - sum(y_train),
        "val_size": len(X_val),
        "val_attacks": sum(y_val),
        "val_benign": len(y_val) - sum(y_val),
        "selected_model": selected_name,
        "model_path": str(args.out.relative_to(REPO_ROOT)),
        "sha256": digest,
        "block_threshold": selected_info["block_threshold"],
        "review_threshold": selected_info["review_threshold"],
        "validation_comparison": results,
        "logreg_top_20_ngrams": top_ngrams,
        "notes": (
            "Trained on small synthetic corpora (eval/holdout). "
            "Set ML_ENABLED=true, ML_MODEL_SHA256=<sha256>, and keep ML_MODE=detect_only until validated on real traffic."
        ),
    }
    meta_path = args.out.with_suffix(".meta.json")
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(f"Exported model: {args.out} (model={selected_name})")
    print(f"SHA-256:        {digest}")
    print(f"Metadata:       {meta_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
