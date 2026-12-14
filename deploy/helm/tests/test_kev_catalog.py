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
    def render_raw(self, values=None):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            return subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )

    def render(self, values=None):
        result = self.render_raw(values)
        self.assertEqual(result.returncode, 0, result.stderr)
        return {doc.split("# Source: ", 1)[1].split("\n", 1)[0]: doc
                for doc in result.stdout.split("\n---\n") if "# Source: " in doc}

    def env(self, name, value):
        return f'- name: {name}\n                  value: "{value}"'

    def test_defaults_enable_kev_with_upstream_url(self):
        job = self.render()[CRONJOB]
        self.assertIn(self.env("SKIP_KEV", "false"), job)
        self.assertNotIn("KEV_FEED_URL", job)
        self.assertNotIn("kev-mirror", job)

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

    def test_existing_claim_mounts_readonly_pvc_and_defaults_file_url(self):
        job = self.render({"cveRefresher": {"kev": {
            "existingClaim": "kev-mirror-pvc",
            "mountPath": "/mirror/kev",
            "fileName": "kev.json",
        }}})[CRONJOB]
        self.assertIn(self.env("KEV_FEED_URL", "file:///mirror/kev/kev.json"), job)
        self.assertIn(
            '- name: kev-mirror\n                  mountPath: "/mirror/kev"\n                  readOnly: true',
            job,
        )
        self.assertIn("persistentVolumeClaim:", job)
        self.assertIn('claimName: "kev-mirror-pvc"', job)
        self.assertIn("readOnly: true", job)

    def test_existing_claim_respects_explicit_feed_url(self):
        job = self.render({"cveRefresher": {"kev": {
            "existingClaim": "kev-mirror-pvc",
            "feedUrl": "file:///data/kev/custom.json",
        }}})[CRONJOB]
        self.assertIn(self.env("KEV_FEED_URL", "file:///data/kev/custom.json"), job)
        self.assertIn("persistentVolumeClaim:", job)
        self.assertIn('claimName: "kev-mirror-pvc"', job)
        self.assertIn(
            '- name: kev-mirror\n                  mountPath: "/data/kev"\n                  readOnly: true',
            job,
        )

    def test_relative_mount_path_is_rejected(self):
        result = self.render_raw({"cveRefresher": {"kev": {
            "existingClaim": "kev-pvc",
            "mountPath": "relative/kev",
        }}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("absolute path", result.stderr)

    def test_filename_with_slash_is_rejected(self):
        result = self.render_raw({"cveRefresher": {"kev": {
            "existingClaim": "kev-pvc",
            "fileName": "sub/kev.json",
        }}})
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("plain file name", result.stderr)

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
