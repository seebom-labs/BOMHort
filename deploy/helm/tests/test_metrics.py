"""Helm template tests for Prometheus metrics resources (#460)."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class MetricsHelmTest(unittest.TestCase):
    def render(self, values=None):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_metrics_disabled_by_default(self):
        rendered = self.render()
        self.assertNotIn("kind: ServiceMonitor", rendered)
        self.assertNotIn("kind: PodMonitor", rendered)
        self.assertNotIn("kind: PrometheusRule", rendered)

    def test_metrics_null_safe(self):
        rendered = self.render({"metrics": None})
        self.assertNotIn("kind: ServiceMonitor", rendered)

    def test_metrics_resources_enabled(self):
        rendered = self.render({
            "metrics": {
                "enabled": True,
                "port": 9091,
                "serviceMonitor": {"enabled": True, "interval": "15s"},
                "podMonitor": {"enabled": True},
                "prometheusRule": {"enabled": True},
            }
        })
        self.assertIn("kind: ServiceMonitor", rendered)
        self.assertIn("interval: 15s", rendered)
        self.assertIn("kind: PodMonitor", rendered)
        self.assertIn("kind: PrometheusRule", rendered)
        self.assertIn("BOMHortIngestionQueueBacklog", rendered)
        self.assertIn("name: metrics", rendered)
        self.assertIn("containerPort: 9091", rendered)
        self.assertIn("METRICS_PORT", rendered)


if __name__ == "__main__":
    unittest.main()
