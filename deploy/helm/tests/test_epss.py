"""Helm template tests for the cve-refresher's EPSS download (#64).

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


class EPSSTemplatesTest(unittest.TestCase):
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

    def test_defaults_enable_the_upstream_feed(self):
        job = self.render()[CRONJOB]
        self.assertIn(self.env("SKIP_EPSS", "false"), job)
        # No URL rendered: the binary's upstream default applies.
        self.assertNotIn("EPSS_FEED_URL", job)

    def test_disable_and_mirror(self):
        job = self.render({"cveRefresher": {"epss": {
            "enabled": False,
            "url": "file:///mirror/epss_scores-current.csv.gz",
        }}})[CRONJOB]
        self.assertIn(self.env("SKIP_EPSS", "true"), job)
        self.assertIn(self.env("EPSS_FEED_URL", "file:///mirror/epss_scores-current.csv.gz"), job)

    def test_null_value_renders_nothing(self):
        job = self.render({"cveRefresher": {"epss": None}})[CRONJOB]
        self.assertNotIn("SKIP_EPSS", job)
        self.assertNotIn("EPSS_FEED_URL", job)

    def test_only_the_refresher_gets_the_settings(self):
        for source, doc in self.render().items():
            if source != CRONJOB:
                self.assertNotIn("SKIP_EPSS", doc, source)
                self.assertNotIn("EPSS_FEED_URL", doc, source)


if __name__ == "__main__":
    unittest.main()
