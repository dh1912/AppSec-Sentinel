#!/usr/bin/env python3
"""Evaluate AppSec Sentinel DetectionEngine on an independent attack & benign corpus.

Computes overall and per-attack-type TP/FP/TN/FN/Precision/Recall/F1, exports a
summary CSV (--csv) plus detailed FN/FP samples CSV (--errors-csv), and exits 1
when recall drops below --min-recall or false-positive rate exceeds --max-fp-rate.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import pathlib
import sys
import time
from collections import defaultdict
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("APP_ENV", "development")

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
    # Reuse lightweight stdlib stubs when evaluating outside the full virtualenv
    import security_harness  # noqa: F401

from app.core.config import settings  # noqa: E402
from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache  # noqa: E402
from app.engine.ml_classifier import MlClassifier  # noqa: E402


def _build_default_rules() -> list[SimpleNamespace]:
    specs = [
        ("RULE-SQLI-01", "SQL Injection", "SQLi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-XSS-01", "Cross-Site Scripting", "XSS", "High", 30, 5, "enforce", True, True),
        ("RULE-CMDI-01", "OS Command Injection", "CMDi", "Critical", 60, 5, "enforce", True, True),
        ("RULE-TRAV-01", "Path Traversal", "Path Traversal", "High", 60, 5, "enforce", True, True),
        ("RULE-SSRF-01", "Server-Side Request Forgery", "SSRF", "Critical", 60, 5, "enforce", True, True),
        ("RULE-NOSQLI-01", "NoSQL Injection", "NoSQLi", "High", 60, 5, "detect_only", False, False),
        ("RULE-SSTI-01", "Server-Side Template Injection", "SSTI", "Critical", 60, 5, "detect_only", False, False),
        ("RULE-MALFORMED-01", "Malformed Input Guard", "Malformed-Input", "Medium", 15, 5, "enforce", False, True),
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


def _make_mock_db(rules: list[SimpleNamespace]) -> MagicMock:
    scalars = MagicMock()
    scalars.all = lambda: rules
    result = MagicMock()
    result.scalars = lambda: scalars
    db = MagicMock()
    db.execute = AsyncMock(return_value=result)
    db.add = MagicMock()
    db.commit = AsyncMock()
    return db


def _prf(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    return precision, recall, f1


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def _load_ml_classifier(model_path: pathlib.Path, sha256: str) -> MlClassifier:
    resolved_sha = (sha256 or "").strip().lower()
    if not resolved_sha:
        sha_file = model_path.with_suffix(model_path.suffix + ".sha256")
        if sha_file.is_file():
            resolved_sha = sha_file.read_text(encoding="utf-8").strip().split()[0]
    return MlClassifier(
        model_path=str(model_path),
        expected_sha256=resolved_sha,
        max_payload_chars=settings.ml_max_payload_chars,
        normalizer=DetectionEngine.normalize_payload,
    )


async def evaluate(
    attacks_path: pathlib.Path,
    benign_path: pathlib.Path,
    *,
    mode: str = "rule",
    ml_clf: MlClassifier | None = None,
    ml_threshold: float | None = None,
) -> dict:
    invalidate_rules_cache()
    attacks = json.loads(attacks_path.read_text(encoding="utf-8"))
    benign = json.loads(benign_path.read_text(encoding="utf-8"))

    redis_mock = MagicMock()
    engine = DetectionEngine(redis_mock, ml_classifier=ml_clf)
    db = _make_mock_db(_build_default_rules())
    clf_thr = getattr(ml_clf, "block_threshold", None) if ml_clf is not None and ml_clf.enabled else None
    default_thr = (
        float(clf_thr)
        if isinstance(clf_thr, (int, float)) and not isinstance(clf_thr, bool)
        else settings.ml_block_threshold
    )
    thr = default_thr if ml_threshold is None else ml_threshold

    old_ml_enabled = settings.ml_enabled
    old_ml_thr = settings.ml_block_threshold
    old_ml_mode = settings.ml_mode
    old_clf_thr = clf_thr
    settings.ml_enabled = mode == "hybrid" and ml_clf is not None and ml_clf.enabled
    settings.ml_block_threshold = thr
    settings.ml_mode = "detect_only"
    if ml_clf is not None and ml_threshold is not None and isinstance(old_clf_thr, (int, float)):
        ml_clf.block_threshold = thr

    tp = fp = tn = fn = 0
    strong_tp = strong_fn = weak_count = 0
    latencies_ms: list[float] = []
    ml_latencies_ms: list[float] = []
    by_type: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fn": 0, "fp": 0})
    fn_samples: list[dict] = []
    fp_samples: list[dict] = []
    attack_hits: list[bool] = []

    try:
        for item in attacks:
            event = HttpLogInput(
                source_ip="198.51.100.10",
                method=item.get("method", "GET"),
                endpoint=item.get("endpoint", "/"),
                payload=item.get("payload", ""),
            )
            t0 = time.perf_counter()
            if mode == "ml":
                assert ml_clf is not None
                combined = f"{event.endpoint or ''} {event.payload or ''}".strip()
                t_ml0 = time.perf_counter()
                prob = ml_clf.predict_proba(combined)
                ml_latencies_ms.append((time.perf_counter() - t_ml0) * 1000.0)
                detected = prob >= thr
            else:
                finding = await engine.inspect_signatures(db, event)
                detected = finding is not None
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            attack_hits.append(detected)

            atype = item.get("attack_type", "Unknown")
            is_weak = bool(item.get("weak_label", False))
            if is_weak:
                weak_count += 1
            if detected:
                tp += 1
                if not is_weak:
                    strong_tp += 1
                by_type[atype]["tp"] += 1
            else:
                fn += 1
                if not is_weak:
                    strong_fn += 1
                by_type[atype]["fn"] += 1
                fn_samples.append({**item, "error_kind": "FN", "triggered": ""})

        for item in benign:
            event = HttpLogInput(
                source_ip="203.0.113.10",
                method=item.get("method", "GET"),
                endpoint=item.get("endpoint", "/"),
                payload=item.get("payload", ""),
            )
            t0 = time.perf_counter()
            triggered = ""
            if mode == "ml":
                assert ml_clf is not None
                combined = f"{event.endpoint or ''} {event.payload or ''}".strip()
                t_ml0 = time.perf_counter()
                prob = ml_clf.predict_proba(combined)
                ml_latencies_ms.append((time.perf_counter() - t_ml0) * 1000.0)
                detected = prob >= thr
                triggered = f"ML ({prob:.3f})" if detected else ""
            else:
                finding = await engine.inspect_signatures(db, event)
                detected = finding is not None
                triggered = finding.attack_type if finding is not None else ""
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)
            if detected:
                fp += 1
                by_type[triggered or "ML-Anomaly"]["fp"] += 1
                fp_samples.append({**item, "error_kind": "FP", "attack_type": "", "triggered": triggered})
            else:
                tn += 1
    finally:
        settings.ml_enabled = old_ml_enabled
        settings.ml_block_threshold = old_ml_thr
        settings.ml_mode = old_ml_mode
        if ml_clf is not None and ml_threshold is not None and isinstance(old_clf_thr, (int, float)):
            ml_clf.block_threshold = float(old_clf_thr)

    precision, recall, f1 = _prf(tp, fp, fn)
    fp_rate = fp / len(benign) if benign else 0.0
    avg_ms = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    per_type_metrics: dict[str, dict[str, float | int]] = {}
    for atype, counts in sorted(by_type.items()):
        p_t, r_t, f1_t = _prf(counts["tp"], counts["fp"], counts["fn"])
        per_type_metrics[atype] = {
            "tp": counts["tp"],
            "fn": counts["fn"],
            "fp": counts["fp"],
            "precision": round(p_t, 4),
            "recall": round(r_t, 4),
            "f1": round(f1_t, 4),
        }

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "corpus": str(attacks_path.parent.name),
        "mode": mode,
        "total_attacks": len(attacks),
        "total_benign": len(benign),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "strong_total": strong_tp + strong_fn,
        "weak_total": weak_count,
        "strong_tp": strong_tp,
        "strong_fn": strong_fn,
        "strong_recall": round((strong_tp / (strong_tp + strong_fn)) if (strong_tp + strong_fn) else 0.0, 4),
        "f1": round(f1, 4),
        "fp_rate": round(fp_rate, 4),
        "avg_latency_ms": round(avg_ms, 3),
        "p50_latency_ms": round(_percentile(latencies_ms, 50), 3),
        "p95_latency_ms": round(_percentile(latencies_ms, 95), 3),
        "ml_p50_ms": round(_percentile(ml_latencies_ms, 50), 3) if ml_latencies_ms else None,
        "ml_p95_ms": round(_percentile(ml_latencies_ms, 95), 3) if ml_latencies_ms else None,
        "by_type": per_type_metrics,
        "fn_samples": fn_samples,
        "fp_samples": fp_samples,
        "attack_hits": attack_hits,
    }


def write_summary_csv(metrics: dict, csv_path: pathlib.Path, *, include_mode: bool = False) -> None:
    csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "timestamp",
        "corpus",
        "total_attacks",
        "total_benign",
        "tp",
        "fp",
        "tn",
        "fn",
        "precision",
        "recall",
        "f1",
        "fp_rate",
        "avg_latency_ms",
    ]
    if include_mode:
        fieldnames.insert(2, "mode")
    write_header = not csv_path.exists()
    with csv_path.open("a", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        if write_header:
            writer.writeheader()
        writer.writerow({k: metrics[k] for k in fieldnames})


def write_errors_csv(metrics: dict, errors_csv_path: pathlib.Path) -> None:
    errors_csv_path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "error_kind",
        "attack_type",
        "triggered",
        "weak_label",
        "weak_reason",
        "variant",
        "category",
        "method",
        "endpoint",
        "payload",
    ]
    rows = metrics["fn_samples"] + metrics["fp_samples"]
    with errors_csv_path.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: row.get(k, "") for k in fieldnames})


def _print_comparison(attacks_path: pathlib.Path, results: dict[str, dict], ml_clf: MlClassifier) -> None:
    attacks = json.loads(attacks_path.read_text(encoding="utf-8"))
    print("\n| Mode | TP | FP | TN | FN | Precision | Recall | F1 | FPR | Avg (ms) | p50 (ms) | p95 (ms) |")
    print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
    for mode_name in ("rule", "ml", "hybrid"):
        m = results[mode_name]
        print(
            f"| {mode_name} | {m['tp']} | {m['fp']} | {m['tn']} | {m['fn']} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} | {m['fp_rate']:.4f} | "
            f"{m['avg_latency_ms']:.3f} | {m['p50_latency_ms']:.3f} | {m['p95_latency_ms']:.3f} |"
        )

    rule_avg = results["rule"]["avg_latency_ms"]
    hybrid_avg = results["hybrid"]["avg_latency_ms"]
    print(f"\nML-added avg latency (hybrid - rule): {hybrid_avg - rule_avg:.3f} ms")
    if results["ml"]["ml_p50_ms"] is not None:
        print(f"ML-only inference latency: p50={results['ml']['ml_p50_ms']:.3f} ms, p95={results['ml']['ml_p95_ms']:.3f} ms")

    rule_hits = results["rule"]["attack_hits"]
    ml_hits = results["ml"]["attack_hits"]
    ml_only = [attacks[i] for i, (r_hit, m_hit) in enumerate(zip(rule_hits, ml_hits)) if not r_hit and m_hit]
    rule_only = [attacks[i] for i, (r_hit, m_hit) in enumerate(zip(rule_hits, ml_hits)) if r_hit and not m_hit]
    print(f"ML caught / Rule missed ({len(ml_only)}): {ml_only[:10]}")
    print(f"Rule caught / ML missed ({len(rule_only)}): {rule_only[:10]}")

    top_ngrams = ml_clf.get_top_ngrams(20)
    if top_ngrams["attack"]:
        print("Top 20 attack-weighted n-grams:", [f"{x['ngram']}:{x['weight']}" for x in top_ngrams["attack"]])
    if top_ngrams["benign"]:
        print("Top 20 benign-weighted n-grams:", [f"{x['ngram']}:{x['weight']}" for x in top_ngrams["benign"]])


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate AppSec Sentinel WAF detector on independent eval corpus.")
    parser.add_argument(
        "--corpus",
        choices=("eval", "holdout", "holdout_blind", "external"),
        default="eval",
        help="Select dataset directory under backend/tests/ (overridden if --attacks/--benign are set).",
    )
    parser.add_argument("--mode", choices=("rule", "ml", "hybrid"), default="rule")
    parser.add_argument("--compare", action="store_true", help="Run rule, ml, and hybrid modes and print comparison table.")
    parser.add_argument("--model-path", type=pathlib.Path, default=BACKEND_ROOT / "models" / "payload_clf.joblib")
    parser.add_argument("--model-sha256", type=str, default="")
    parser.add_argument("--ml-threshold", type=float, default=None)
    parser.add_argument("--attacks", type=pathlib.Path, default=None)
    parser.add_argument("--benign", type=pathlib.Path, default=None)
    parser.add_argument("--csv", type=pathlib.Path, default=None)
    parser.add_argument("--errors-csv", type=pathlib.Path, default=None)
    parser.add_argument("--min-recall", type=float, default=0.98)
    parser.add_argument("--max-fp-rate", type=float, default=0.02)
    args = parser.parse_args()

    corpus_dir_map = {
        "eval": BACKEND_ROOT / "tests" / "eval",
        "holdout": BACKEND_ROOT / "tests" / "holdout",
        "holdout_blind": BACKEND_ROOT / "tests" / "holdout_blind",
        "external": BACKEND_ROOT / "tests" / "eval_external",
    }
    corpus_dir = corpus_dir_map[args.corpus]
    attacks_path = args.attacks or (corpus_dir / "attacks.json")
    benign_path = args.benign or (corpus_dir / "benign.json")
    csv_path = args.csv or (
        REPO_ROOT / "docs" / "benchmarks" / (
            "detector_eval_v2.csv"
            if args.corpus == "eval"
            else "detector_holdout_blind.csv"
            if args.corpus == "holdout_blind"
            else f"detector_eval_{args.corpus}.csv"
        )
    )
    if not attacks_path.exists() or not benign_path.exists():
        hint = (
            " Run `python3 scripts/fetch_external_corpus.py` first."
            if args.corpus == "external"
            else ""
        )
        print(
            f"ERROR: corpus files not found ({attacks_path}, {benign_path}).{hint}",
            file=sys.stderr,
        )
        return 2

    needs_ml = args.compare or args.mode in ("ml", "hybrid")
    ml_clf: MlClassifier | None = None
    if needs_ml:
        ml_clf = _load_ml_classifier(args.model_path, args.model_sha256)
        if not ml_clf.enabled:
            print(
                f"ERROR: ML classifier unavailable (reason={ml_clf.disabled_reason}, path={args.model_path}). "
                "Train the model first with `python3 scripts/train_ml.py`.",
                file=sys.stderr,
            )
            return 2

    if args.compare:
        assert ml_clf is not None
        results: dict[str, dict] = {}
        for m_name in ("rule", "ml", "hybrid"):
            m = asyncio.run(
                evaluate(
                    attacks_path,
                    benign_path,
                    mode=m_name,
                    ml_clf=ml_clf,
                    ml_threshold=args.ml_threshold,
                )
            )
            results[m_name] = m
            write_summary_csv(m, csv_path, include_mode=True)
        _print_comparison(attacks_path, results, ml_clf)
        return 0

    errors_csv = args.errors_csv or csv_path.with_name(f"{csv_path.stem}_errors.csv")
    metrics = asyncio.run(
        evaluate(
            attacks_path,
            benign_path,
            mode=args.mode,
            ml_clf=ml_clf,
            ml_threshold=args.ml_threshold,
        )
    )
    write_summary_csv(metrics, csv_path, include_mode=args.mode != "rule")
    write_errors_csv(metrics, errors_csv)

    print(
        f"Detector Eval ({metrics['corpus']}, mode={metrics['mode']}): "
        f"TP={metrics['tp']} FP={metrics['fp']} TN={metrics['tn']} FN={metrics['fn']} "
        f"Precision={metrics['precision']:.4f} Recall={metrics['recall']:.4f} F1={metrics['f1']:.4f} "
        f"FPR={metrics['fp_rate']:.4f} AvgLatency={metrics['avg_latency_ms']:.3f}ms"
    )
    if metrics["weak_total"]:
        print(
            f"Strong-label recall (excluding {metrics['weak_total']} weak_label entries): "
            f"{metrics['strong_tp']}/{metrics['strong_total']} = {metrics['strong_recall']:.4f}"
        )
    print("Per-type metrics:")
    for atype, m in metrics["by_type"].items():
        print(
            f"  - {atype:<15} TP={m['tp']:>3} FN={m['fn']:>3} FP={m['fp']:>3} "
            f"P={m['precision']:.4f} R={m['recall']:.4f} F1={m['f1']:.4f}"
        )
    if metrics["fn_samples"]:
        print(f"False negatives ({len(metrics['fn_samples'])}) saved to {errors_csv}; sample: {metrics['fn_samples'][:5]}")
    if metrics["fp_samples"]:
        print(f"False positives ({len(metrics['fp_samples'])}) saved to {errors_csv}; sample: {metrics['fp_samples'][:5]}")

    failed = False
    if metrics["recall"] < args.min_recall:
        print(
            f"FAIL: recall {metrics['recall']:.4f} is below required threshold {args.min_recall:.4f}",
            file=sys.stderr,
        )
        failed = True
    if metrics["fp_rate"] > args.max_fp_rate:
        print(
            f"FAIL: fp_rate {metrics['fp_rate']:.4f} exceeds maximum allowed threshold {args.max_fp_rate:.4f}",
            file=sys.stderr,
        )
        failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
