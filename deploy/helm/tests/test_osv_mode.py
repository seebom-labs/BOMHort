"""Helm template tests for local OSV scanning (#547).

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"
CONFIGMAP = "bomhort/templates/configmap.yaml"


class OSVModeTemplatesTest(unittest.TestCase):
    def helm(self, values):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values))
            return subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )

    def render(self, values=None):
        result = self.helm(values or {})
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc.split("# Source: ", 1)[1].split("\n", 1)[0]: doc
                for doc in result.stdout.split("\n---\n") if "# Source: " in doc}

    def test_remote_by_default_without_snapshot_settings(self):
        cm = self.render()[CONFIGMAP]
        self.assertIn('OSV_MODE: "remote"', cm)
        self.assertNotIn("OSV_SNAPSHOT_", cm)

    def test_local_mode_renders_the_snapshot_settings(self):
        cm = self.render({"osv": {"mode": "local", "snapshot": {
            "s3Bucket": "fleet",
            "ecosystems": ["Debian", "Rocky Linux", "npm"],
            "source": "https://osv-mirror.internal",
            "maxAge": "72h",
        }}})[CONFIGMAP]
        for line in [
            'OSV_MODE: "local"',
            'OSV_SNAPSHOT_S3_BUCKET: "fleet"',
            'OSV_SNAPSHOT_S3_PREFIX: "_bomhort/osv-snapshots/"',
            'OSV_SNAPSHOT_ECOSYSTEMS: "Debian,Rocky Linux,npm"',
            'OSV_SNAPSHOT_SOURCE: "https://osv-mirror.internal"',
            'OSV_SNAPSHOT_MAX_AGE: "72h"',
            'OSV_SNAPSHOT_DIR: "/tmp/bomhort-osv"',
        ]:
            self.assertIn(line, cm)

    def test_local_mode_without_a_store_is_refused(self):
        # Pods share no filesystem; a node-local volume is not a way out.
        result = self.helm({"osv": {"mode": "local"}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("osv.snapshot.s3Bucket", result.stderr)

    def test_unknown_mode_is_refused(self):
        result = self.helm({"osv": {"mode": "mirror"}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("osv.mode must be remote or local", result.stderr)

    def test_values_from_an_older_chart_mean_remote(self):
        # helm upgrade --reuse-values from a chart without the osv block.
        cm = self.render({"osv": None})[CONFIGMAP]
        self.assertIn('OSV_MODE: "remote"', cm)


if __name__ == "__main__":
    unittest.main()
