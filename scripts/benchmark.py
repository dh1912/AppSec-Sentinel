#!/usr/bin/env python3
"""
Benchmark đo độ trễ phát hiện và thông lượng (RPS) cho AppSec Sentinel.
Hỗ trợ 2 chế độ:
  - engine: Benchmark trực tiếp DetectionEngine trong tiến trình Python (không cần DB/Redis).
  - api: Benchmark HTTP thực tế tới endpoint /api/v1/ingest hoặc endpoint bảo vệ qua httpx.AsyncClient.
"""

import argparse
import asyncio
import csv
import math
import os
import pathlib
import sys
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

os.environ.setdefault("APP_ENV", "development")

ROOT_DIR = pathlib.Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

SAMPLE_CASES = [
    ("benign", "GET", "/api/v1/products?page=1&sort=price", ""),
    ("benign", "POST", "/api/v1/comments", '{"content":"Sản phẩm dùng ổn định"}'),
    ("sqli", "GET", "/api/v1/search?q=1", "1' UNION SELECT username,password FROM users--"),
    ("xss", "POST", "/api/v1/feedback", "<script>alert(1)</script>"),
    ("cmdi", "POST", "/api/v1/ping", "host=8.8.8.8; cat /etc/passwd"),
    ("traversal", "GET", "/api/v1/files?name=../../etc/passwd", ""),
    ("ssrf", "POST", "/api/v1/webhook", '{"url":"http://169.254.169.254/latest/meta-data/"}'),
]


def percentile(sorted_vals: list[float], p: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, math.ceil((p / 100.0) * len(sorted_vals)) - 1))
    return sorted_vals[idx]


async def run_engine_benchmark(total_requests: int) -> list[dict]:
    from tests.test_security_regressions import _install_missing_dependency_stubs

    _install_missing_dependency_stubs()
    from app.engine.detector import DetectionEngine, HttpLogInput, invalidate_rules_cache

    invalidate_rules_cache()
    rules = {
        "RULE-SQLI-01": SimpleNamespace(id="RULE-SQLI-01", name="SQLi", attack_type="SQLi", threshold_value=1, window_seconds=1, severity="Critical", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce"),
        "RULE-XSS-01": SimpleNamespace(id="RULE-XSS-01", name="XSS", attack_type="XSS", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=30, mode="enforce"),
        "RULE-CMDI-01": SimpleNamespace(id="RULE-CMDI-01", name="CMDi", attack_type="CMDi", threshold_value=1, window_seconds=1, severity="Critical", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce"),
        "RULE-TRAV-01": SimpleNamespace(id="RULE-TRAV-01", name="Traversal", attack_type="Path Traversal", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce"),
        "RULE-SSRF-01": SimpleNamespace(id="RULE-SSRF-01", name="SSRF", attack_type="SSRF", threshold_value=1, window_seconds=1, severity="High", enabled=True, auto_block=True, block_ttl_minutes=60, mode="enforce"),
    }
    engine = DetectionEngine(MagicMock())

    async def _fake_rules(_db):
        return rules

    engine._load_rules = _fake_rules  # type: ignore[method-assign]
    db = MagicMock()
    db.add = MagicMock()
    db.commit = AsyncMock()

    results: list[dict] = []
    for i in range(total_requests):
        kind, method, endpoint, payload = SAMPLE_CASES[i % len(SAMPLE_CASES)]
        t0 = time.perf_counter()
        finding = await engine.inspect_signatures(
            db,
            HttpLogInput(source_ip="198.51.100.50", method=method, endpoint=endpoint, payload=payload),
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        results.append(
            {
                "index": i + 1,
                "case": kind,
                "detected": finding is not None,
                "attack_type": finding.attack_type if finding else "none",
                "latency_ms": round(elapsed_ms, 4),
            }
        )
    return results


async def run_api_benchmark(
    base_url: str,
    token: str,
    total_requests: int,
    concurrency: int,
    username: str = "admin",
    password: str = "",
) -> list[dict]:
    import httpx

    results: list[dict] = []

    async with httpx.AsyncClient(base_url=base_url, timeout=10.0, verify=False) as client:
        active_token = token
        if not active_token and password:
            login_resp = await client.post(
                "/api/v1/auth/login",
                json={"username": username, "password": password},
            )
            login_resp.raise_for_status()
            active_token = login_resp.json()["token"]
        if not active_token:
            raise SystemExit("Chế độ api yêu cầu truyền --token hoặc --password.")

        sem = asyncio.Semaphore(concurrency)
        headers = {"Authorization": f"Bearer {active_token}", "Content-Type": "application/json"}

        async def _one(i: int):
            kind, method, endpoint, payload = SAMPLE_CASES[i % len(SAMPLE_CASES)]
            async with sem:
                t0 = time.perf_counter()
                resp = await client.post(
                    "/api/v1/ingest",
                    headers=headers,
                    json={"method": method, "endpoint": endpoint, "payload": payload or "ok"},
                )
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                detected = resp.json().get("detected", False) if resp.status_code == 200 else False
                results.append(
                    {
                        "index": i + 1,
                        "case": kind,
                        "detected": detected,
                        "attack_type": str(resp.status_code),
                        "latency_ms": round(elapsed_ms, 4),
                    }
                )

        await asyncio.gather(*(_one(i) for i in range(total_requests)))
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="AppSec Sentinel Detection & API Benchmark")
    parser.add_argument("--mode", choices=("engine", "api"), default="engine")
    parser.add_argument("--requests", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--base-url", default="http://127.0.0.1:8000")
    parser.add_argument("--token", default="")
    parser.add_argument("--username", default="admin")
    parser.add_argument("--password", default="")
    parser.add_argument("--csv", default="benchmark_results.csv")
    args = parser.parse_args()

    t_start = time.perf_counter()
    if args.mode == "engine":
        rows = asyncio.run(run_engine_benchmark(args.requests))
    else:
        rows = asyncio.run(
            run_api_benchmark(
                args.base_url,
                args.token,
                args.requests,
                args.concurrency,
                username=args.username,
                password=args.password,
            )
        )
    total_sec = max(1e-6, time.perf_counter() - t_start)

    latencies = sorted(r["latency_ms"] for r in rows)
    rps = len(rows) / total_sec

    with open(args.csv, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=["index", "case", "detected", "attack_type", "latency_ms"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"Mode: {args.mode} | Requests: {len(rows)} | Total: {total_sec:.3f}s | Throughput: {rps:.1f} req/s")
    print(
        f"Latency (ms) -> p50: {percentile(latencies, 50):.3f} | "
        f"p95: {percentile(latencies, 95):.3f} | p99: {percentile(latencies, 99):.3f}"
    )
    print(f"CSV exported to: {args.csv}")


if __name__ == "__main__":
    main()
