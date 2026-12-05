"""Helm template tests for the cve-refresher's cvelistV5 sync settings.

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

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

    def test_defaults_enable_cvelist_without_source_override(self):
        job = self.render()[CRONJOB]
        self.assertIn(self.env("SKIP_CVELIST", "false"), job)
        self.assertNotIn("CVELIST_SOURCE", job)

    def test_disable_and_airgap_mirror(self):
        job = self.render({"cveRefresher": {"cvelist": {
            "enabled": False,
            "source": "file:///mirror/cvelistV5",
        }}})[CRONJOB]
        self.assertIn(self.env("SKIP_CVELIST", "true"), job)
        self.assertIn(self.env("CVELIST_SOURCE", "file:///mirror/cvelistV5"), job)

    def test_only_the_refresher_gets_cvelist_settings(self):
        for source, doc in self.render().items():
            if source == CRONJOB:
                continue
            self.assertNotIn("CVELIST", doc, f"cvelist settings leaked into {source}")


if __name__ == "__main__":
    unittest.main()
