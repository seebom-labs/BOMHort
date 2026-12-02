"""Helm template tests for API Gateway shutdown and pod grace settings."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class APIGatewayShutdownTemplatesTest(unittest.TestCase):
    def helm(self, values):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            return subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )

    def test_default_timeout_and_termination_grace_are_wired(self):
        result = self.helm({})
        self.assertEqual(result.returncode, 0, result.stderr)
        gateway = next(doc for doc in result.stdout.split("\n---\n")
                       if "deployment-api-gateway.yaml" in doc)
        self.assertIn("terminationGracePeriodSeconds: 60", gateway)
        self.assertIn('- name: SHUTDOWN_TIMEOUT_SECONDS\n              value: "30"', gateway)

    def test_custom_timeout_requires_and_renders_larger_grace(self):
        result = self.helm({"apiGateway": {
            "shutdownTimeoutSeconds": 45,
            "terminationGracePeriodSeconds": 75,
        }})
        self.assertEqual(result.returncode, 0, result.stderr)
        gateway = next(doc for doc in result.stdout.split("\n---\n")
                       if "deployment-api-gateway.yaml" in doc)
        self.assertIn("terminationGracePeriodSeconds: 75", gateway)
        self.assertIn('- name: SHUTDOWN_TIMEOUT_SECONDS\n              value: "45"', gateway)

    def test_too_short_grace_period_fails_render(self):
        result = self.helm({"apiGateway": {
            "shutdownTimeoutSeconds": 45,
            "terminationGracePeriodSeconds": 60,
        }})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be at least shutdownTimeoutSeconds + 30", result.stderr)


if __name__ == "__main__":
    unittest.main()
