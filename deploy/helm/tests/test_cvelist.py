"""Helm template tests for cvelistV5 enrichment in cve-refresher."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"
CRONJOB = "bomhort/templates/cronjob-cve-refresher.yaml"


class CVEListTemplatesTest(unittest.TestCase):
    def render(self, values=None):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc.split("# Source: ", 1)[1].split("\n", 1)[0]: doc
                for doc in result.stdout.split("\n---\n") if "# Source: " in doc}

    def env(self, name, value):
        return f'- name: {name}\n                  value: "{value}"'

    def test_defaults_enable_cvelist(self):
        job = self.render()[CRONJOB]
        self.assertIn(self.env("SKIP_CVELIST", "false"), job)
        self.assertNotIn("CVELIST_SOURCE", job)

    def test_disable_and_mirror_source(self):
        job = self.render({"cveRefresher": {"cveList": {
            "enabled": False,
            "source": "file:///mirror/cvelistV5",
        }}})[CRONJOB]
        self.assertIn(self.env("SKIP_CVELIST", "true"), job)
        self.assertIn(self.env("CVELIST_SOURCE", "file:///mirror/cvelistV5"), job)


if __name__ == "__main__":
    unittest.main()
