"""Helm template tests for the cve-refresher's OpenSSF Scorecard sync.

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


class ScorecardTemplatesTest(unittest.TestCase):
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

    def env(self, value):
        return f'- name: SKIP_SCORECARD\n                  value: "{value}"'

    def test_enabled_by_default(self):
        self.assertIn(self.env("false"), self.render()[CRONJOB])

    def test_disabled(self):
        job = self.render({"cveRefresher": {"scorecard": {"enabled": False}}})[CRONJOB]
        self.assertIn(self.env("true"), job)

    def test_values_without_scorecard_still_render(self):
        # `helm upgrade --reuse-values` from a release before the setting
        # existed has no cveRefresher.scorecard; null removes the default the
        # same way. The variable is left out and the refresher's default
        # (enabled) applies, as for exploitRefs.
        job = self.render({"cveRefresher": {"scorecard": None}})[CRONJOB]
        self.assertNotIn("SKIP_SCORECARD", job)
        self.assertIn("- name: SKIP_EXPLOIT_REFS", job)

    def test_only_the_refresher_gets_the_setting(self):
        for source, doc in self.render().items():
            if source == CRONJOB:
                continue
            self.assertNotIn("SKIP_SCORECARD", doc, f"scorecard setting leaked into {source}")


if __name__ == "__main__":
    unittest.main()
