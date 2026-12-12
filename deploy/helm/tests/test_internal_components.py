"""Helm template tests for internalComponents (internal-components.json, #514).

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class InternalComponentsTest(unittest.TestCase):
    def render(self, values=None, success=True):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
            return result.stdout
        self.assertNotEqual(result.returncode, 0, "expected helm template to fail")
        return result.stderr

    def test_default_configmap_and_env(self):
        rendered = self.render()
        self.assertIn("name: test-internal-components", rendered)
        self.assertIn('INTERNAL_COMPONENTS_FILE: "/data/config/internal-components.json"', rendered)
        self.assertIn("mountPath: /data/config/internal-components.json", rendered)

    def test_custom_rules_render(self):
        custom = json.dumps({
            "description": "Acme internal packages",
            "rules": [
                {"purl_pattern": "pkg:golang/github.com/acme/*", "license": "LicenseRef-Acme-Proprietary", "vulnerability_lookup": False},
                {"purl_pattern": "pkg:npm/@acme/*"},
            ],
        })
        rendered = self.render({"internalComponents": {"custom": custom}})
        self.assertIn("pkg:golang/github.com/acme/*", rendered)
        self.assertIn("LicenseRef-Acme-Proprietary", rendered)

    def test_invalid_custom_rules_fail_render(self):
        invalid_cases = [
            {"unknown": 1},
            {"rules": "not-an-array"},
            {"rules": [{"purl_pattern": "github.com/acme/*"}]},
            {"rules": [{"purl_pattern": "pkg:npm/@acme/*", "extra": True}]},
            {"rules": [{"purl_pattern": "pkg:npm/@acme/*", "vulnerability_lookup": "yes"}]},
        ]
        for payload in invalid_cases:
            with self.subTest(payload=payload):
                err = self.render({"internalComponents": {"custom": json.dumps(payload)}}, success=False)
                self.assertIn("internalComponents.custom", err)

    def test_existing_configmap_and_custom_mutually_exclusive(self):
        err = self.render({
            "internalComponents": {
                "existingConfigMap": "my-internal-rules",
                "custom": '{"rules":[]}',
            }
        }, success=False)
        self.assertIn("mutually exclusive", err)

    def test_existing_configmap_skips_chart_configmap(self):
        rendered = self.render({"internalComponents": {"existingConfigMap": "my-internal-rules"}})
        self.assertNotIn("name: test-internal-components", rendered)
        self.assertIn("name: my-internal-rules", rendered)


if __name__ == "__main__":
    unittest.main()
