"""Verify optional live crypto policy configuration."""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class CryptoPolicyTemplatesTest(unittest.TestCase):
    def render(self, policy):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.json"
            path.write_text(json.dumps({"cryptoPolicy": policy}))
            return subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(path)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )

    def test_existing_configmap_is_mounted_as_live_directory(self):
        result = self.render({"enabled": True, "existingConfigMap": "crypto-rules"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CRYPTO_POLICY_FILE: "/data/config/crypto-policy/crypto-policy.json"', result.stdout)
        deployment = re.search(r"# Source: bomhort/templates/deployment-api-gateway.yaml\n(.*?)(?=\n---|\Z)", result.stdout, re.DOTALL).group(1)
        mount = deployment.split("- name: crypto-policy\n", 1)[1].split("- name:", 1)[0]
        self.assertIn("mountPath: /data/config/crypto-policy", mount)
        self.assertNotIn("subPath", mount)
        self.assertIn("name: crypto-rules", deployment)

    def test_remote_and_secret(self):
        result = self.render({"enabled": True, "source": "https://example.test/policy", "tokenSecretName": "crypto-token"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CRYPTO_POLICY_SOURCE: "https://example.test/policy"', result.stdout)
        self.assertIn("name: CRYPTO_POLICY_SOURCE_TOKEN", result.stdout)
        self.assertIn("name: crypto-token", result.stdout)
        self.assertNotIn("mountPath: /data/config/crypto-policy", result.stdout)

    def test_refresh_interval_preserves_zero(self):
        result = self.render({"enabled": True, "source": "https://example.test/policy", "refreshInterval": 0})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CRYPTO_POLICY_REFRESH_INTERVAL: "0s"', result.stdout)

    def test_invalid_refresh_interval_is_not_silently_defaulted(self):
        result = self.render({"enabled": True, "source": "https://example.test/policy", "refreshInterval": "not-a-duration"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CRYPTO_POLICY_REFRESH_INTERVAL: "not-a-duration"', result.stdout)

    def test_exactly_one_source_required(self):
        for policy in (
            {"enabled": True},
            {"enabled": True, "existingConfigMap": "rules", "source": "https://example.test/policy"},
        ):
            result = self.render(policy)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("exactly one", result.stderr)

    def test_external_library_catalogue(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "values.json"
            path.write_text(json.dumps({"cryptoLibraries": {"existingConfigMap": "catalogue"}}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(path)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('CRYPTO_LIBRARIES_FILE: "/data/config/crypto-libraries/crypto-libraries.json"', result.stdout)
        self.assertIn("name: catalogue", result.stdout)
        self.assertIn("mountPath: /data/config/crypto-libraries", result.stdout)
