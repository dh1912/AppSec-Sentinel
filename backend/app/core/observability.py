"""Observability helpers: structured JSON logs with request_id and zero-dependency Prometheus metrics."""

from __future__ import annotations

import contextvars
import json
import logging
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import text

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar("request_id", default="-")


def new_request_id(incoming: str | None = None) -> str:
    """Reuse safe incoming X-Request-ID or generate a fresh UUID hex identifier."""
    clean = (incoming or "").strip()
    if clean and len(clean) <= 64 and clean.replace("-", "").replace("_", "").isalnum():
        return clean
    return uuid.uuid4().hex


class JsonLogFormatter(logging.Formatter):
    """Emit single-line structured JSON logs including correlation request_id."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "request_id": request_id_var.get("-"),
            "message": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(log_format: str = "text") -> None:
    """Configure root logger formatter to structured JSON when LOG_FORMAT=json."""
    if (log_format or "").strip().lower() != "json":
        return
    root = logging.getLogger()
    formatter = JsonLogFormatter()
    if not root.handlers:
        stream_handler: logging.Handler = logging.StreamHandler()
        stream_handler.setFormatter(formatter)
        root.addHandler(stream_handler)
    else:
        for handler in root.handlers:
            handler.setFormatter(formatter)


class MetricsRegistry:
    """Thread-safe Prometheus text exposition collector with zero external dependencies."""

    _LATENCY_BUCKETS_MS = (1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.http_requests_total: int = 0
        self.waf_blocks_total: int = 0
        self.waf_errors_total: int = 0
        self.detector_latency_count: int = 0
        self.detector_latency_sum_ms: float = 0.0
        self.detector_latency_buckets: dict[float, int] = {b: 0 for b in self._LATENCY_BUCKETS_MS}

    def inc_request(self) -> None:
        with self._lock:
            self.http_requests_total += 1

    def inc_waf_block(self) -> None:
        with self._lock:
            self.waf_blocks_total += 1

    def inc_waf_error(self) -> None:
        with self._lock:
            self.waf_errors_total += 1

    def observe_detector_latency_ms(self, elapsed_ms: float) -> None:
        with self._lock:
            self.detector_latency_count += 1
            self.detector_latency_sum_ms += max(0.0, float(elapsed_ms))
            for bound in self._LATENCY_BUCKETS_MS:
                if elapsed_ms <= bound:
                    self.detector_latency_buckets[bound] += 1

    def reset(self) -> None:
        with self._lock:
            self.http_requests_total = 0
            self.waf_blocks_total = 0
            self.waf_errors_total = 0
            self.detector_latency_count = 0
            self.detector_latency_sum_ms = 0.0
            self.detector_latency_buckets = {b: 0 for b in self._LATENCY_BUCKETS_MS}

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP sentinel_http_requests_total Total HTTP requests handled.",
                "# TYPE sentinel_http_requests_total counter",
                f"sentinel_http_requests_total {self.http_requests_total}",
                "# HELP sentinel_waf_blocks_total Total requests blocked by WAF.",
                "# TYPE sentinel_waf_blocks_total counter",
                f"sentinel_waf_blocks_total {self.waf_blocks_total}",
                "# HELP sentinel_waf_errors_total Total unexpected WAF detector errors.",
                "# TYPE sentinel_waf_errors_total counter",
                f"sentinel_waf_errors_total {self.waf_errors_total}",
                "# HELP sentinel_detector_latency_ms Detector signature scan latency in milliseconds.",
                "# TYPE sentinel_detector_latency_ms histogram",
            ]
            for bound in self._LATENCY_BUCKETS_MS:
                lines.append(
                    f'sentinel_detector_latency_ms_bucket{{le="{bound:g}"}} {self.detector_latency_buckets[bound]}'
                )
            lines.append(f'sentinel_detector_latency_ms_bucket{{le="+Inf"}} {self.detector_latency_count}')
            lines.append(f"sentinel_detector_latency_ms_sum {self.detector_latency_sum_ms:.3f}")
            lines.append(f"sentinel_detector_latency_ms_count {self.detector_latency_count}")
            return "\n".join(lines) + "\n"


metrics = MetricsRegistry()


async def check_component_health(db_session_factory: Any, redis_client: Any, fim_watch_paths: list[str]) -> dict[str, Any]:
    """Run independent health probes for PostgreSQL, Redis, and FIM watch roots."""
    checks: dict[str, dict[str, Any]] = {}
    overall_ok = True

    # Postgres probe
    try:
        async with db_session_factory() as db:
            await db.execute(text("SELECT 1"))
        checks["postgres"] = {"status": "ok"}
    except Exception as exc:  # noqa: BLE001 - health probe reports degraded status rather than crashing
        overall_ok = False
        checks["postgres"] = {"status": "error", "error": type(exc).__name__}

    # Redis probe
    try:
        pong = await redis_client.ping()
        checks["redis"] = {"status": "ok" if pong else "error"}
        if not pong:
            overall_ok = False
    except Exception as exc:  # noqa: BLE001 - health probe reports degraded status rather than crashing
        overall_ok = False
        checks["redis"] = {"status": "error", "error": type(exc).__name__}

    # FIM watch roots probe
    existing_roots = [p for p in fim_watch_paths if os.path.exists(p)]
    fim_ok = len(existing_roots) > 0 if fim_watch_paths else True
    if not fim_ok:
        overall_ok = False
    checks["fim"] = {
        "status": "ok" if fim_ok else "degraded",
        "configured_roots": len(fim_watch_paths),
        "accessible_roots": len(existing_roots),
    }

    return {
        "status": "ok" if overall_ok else "degraded",
        "components": checks,
    }
