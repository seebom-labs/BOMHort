"""Helm template tests for the cve-refresher's CISA KEV catalogue sync (#410).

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


class KevCatalogTemplatesTest(unittest.TestCase):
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

    def test_defaults_enable_kev_with_upstream_url(self):
        job = self.render()[CRONJOB]
        self.assertIn(self.env("SKIP_KEV", "false"), job)
        self.assertNotIn("KEV_FEED_URL", job)

    def test_disable_and_mirror_override(self):
        job = self.render({"cveRefresher": {"kev": {
            "enabled": False,
            "feedUrl": "file:///mirror/known_exploited_vulnerabilities.json",
        }}})[CRONJOB]
        self.assertIn(self.env("SKIP_KEV", "true"), job)
        self.assertIn(
            self.env("KEV_FEED_URL", "file:///mirror/known_exploited_vulnerabilities.json"),
            job,
        )

    def test_only_the_refresher_gets_kev_settings(self):
        for source, doc in self.render().items():
            if source == CRONJOB:
                continue
            # Match the env entry, not the bare word: the migrations ConfigMap
            # mentions SKIP_KEV in a SQL comment.
            self.assertNotIn("- name: SKIP_KEV", doc, f"KEV settings leaked into {source}")
            self.assertNotIn("- name: KEV_FEED_URL", doc, f"KEV settings leaked into {source}")


if __name__ == "__main__":
    unittest.main()
