"""Verify Grafana dashboard and Prometheus alert rules only reference emitted sentinel_* metrics."""

from __future__ import annotations

import json
import pathlib
import re
import sys
import unittest

BACKEND_ROOT = pathlib.Path(__file__).resolve().parents[1]
REPO_ROOT = BACKEND_ROOT.parent
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

import security_harness  # noqa: F401,E402
from app.core.observability import MetricsRegistry  # noqa: E402

METRIC_RE = re.compile(r"\bsentinel_[a-z0-9_]+\b")


def _extract_emitted_metrics(prometheus_text: str) -> set[str]:
    emitted: set[str] = set()
    for line in prometheus_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        name = stripped.split("{", 1)[0].split(" ", 1)[0].strip()
        if name.startswith("sentinel_"):
            emitted.add(name)
    return emitted


def _extract_grafana_metrics(dashboard_path: pathlib.Path) -> set[str]:
    data = json.loads(dashboard_path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for panel in data.get("panels", []):
        for target in panel.get("targets", []):
            expr = target.get("expr", "")
            found.update(METRIC_RE.findall(expr))
    return found


def _extract_alert_metrics(alerts_path: pathlib.Path) -> set[str]:
    # Lightweight YAML expr extractor avoiding external PyYAML requirement in minimal environments.
    text = alerts_path.read_text(encoding="utf-8")
    found: set[str] = set()
    for line in text.splitlines():
        if "sentinel_" in line:
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            found.update(METRIC_RE.findall(stripped))
    return found


class ObservabilityMetricsSyncTests(unittest.TestCase):
    def test_grafana_and_prometheus_alerts_match_emitted_metrics(self) -> None:
        registry = MetricsRegistry()
        registry.inc_request()
        registry.inc_waf_block()
        registry.inc_waf_error()
        registry.observe_detector_latency_ms(3.5)
        emitted = _extract_emitted_metrics(registry.render_prometheus())
        self.assertGreaterEqual(len(emitted), 5)

        grafana_path = REPO_ROOT / "docs" / "observability" / "grafana-dashboard.json"
        alerts_path = REPO_ROOT / "docs" / "observability" / "prometheus-alerts.yml"
        self.assertTrue(grafana_path.exists(), f"Missing Grafana dashboard: {grafana_path}")
        self.assertTrue(alerts_path.exists(), f"Missing Prometheus alerts: {alerts_path}")

        grafana_metrics = _extract_grafana_metrics(grafana_path)
        alert_metrics = _extract_alert_metrics(alerts_path)

        self.assertGreater(len(grafana_metrics), 0, "Expected Grafana dashboard to reference sentinel_* metrics")
        self.assertGreater(len(alert_metrics), 0, "Expected Prometheus alerts to reference sentinel_* metrics")

        missing_grafana = sorted(grafana_metrics - emitted)
        missing_alerts = sorted(alert_metrics - emitted)
        self.assertEqual(missing_grafana, [], f"Grafana references unemitted metrics: {missing_grafana}")
        self.assertEqual(missing_alerts, [], f"Prometheus alerts reference unemitted metrics: {missing_alerts}")


if __name__ == "__main__":
    unittest.main()
