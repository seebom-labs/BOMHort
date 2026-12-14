"""Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm)."""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class RemediationPolicyTest(unittest.TestCase):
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
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        return result.stdout if success else result.stderr

    def test_default_policy_configmap_and_env(self):
        rendered = self.render()
        self.assertIn("name: test-remediation-policy", rendered)
        self.assertIn('REMEDIATION_POLICY_FILE: "/data/config/remediation-policy.json"', rendered)
        self.assertIn('"critical": 14', rendered)
        # Verify the api-gateway Deployment mounts the remediation-policy volume.
        docs = {
            doc.split("# Source: ", 1)[1].split("\n", 1)[0]: doc
            for doc in rendered.split("\n---\n") if "# Source: " in doc
        }
        gateway = docs["bomhort/templates/deployment-api-gateway.yaml"]
        self.assertIn("name: remediation-policy", gateway)
        self.assertIn("mountPath: /data/config/remediation-policy.json", gateway)
        self.assertIn("subPath: remediation-policy.json", gateway)
        self.assertIn("name: test-remediation-policy", gateway)

    def test_custom_policy_renders(self):
        custom = json.dumps({
            "sla_days": {"critical": 7, "high": 14, "medium": 60, "low": 120},
            "clock_starts_at": "discovered_at",
        })
        rendered = self.render({"remediationPolicy": {"custom": custom}})
        self.assertIn('"critical": 7', rendered)

    def test_max_sla_and_grace_days_accepted(self):
        custom = json.dumps({
            "sla_days": {"critical": 3650, "high": 3650, "medium": 3650, "low": 3650},
            "under_investigation_grace_days": 3650,
            "clock_starts_at": "discovered_at",
        })
        rendered = self.render({"remediationPolicy": {"custom": custom}})
        self.assertIn('"low": 3650', rendered)
        self.assertIn('"under_investigation_grace_days": 3650', rendered)

    def test_invalid_custom_policy_fails_render(self):
        cases = [
            ("zero sla_days", {"sla_days": {"critical": 0, "high": 14, "medium": 60, "low": 120}}, "sla_days.critical"),
            ("over max sla_days", {"sla_days": {"critical": 14, "high": 30, "medium": 90, "low": 36500}}, "sla_days.low"),
            ("19-digit sla_days", {"sla_days": {"critical": 14, "high": 30, "medium": 90, "low": 9999999999999999999}}, "sla_days.low"),
            ("string sla_days", {"sla_days": {"critical": "7", "high": 14, "medium": 60, "low": 120}}, "sla_days.critical"),
            ("bad clock_starts_at", {"clock_starts_at": "published_at"}, "clock_starts_at"),
            ("bad paused_by_vex_status", {"paused_by_vex_status": ["bogus"]}, "paused_by_vex_status"),
            ("negative grace_days", {"under_investigation_grace_days": -1}, "under_investigation_grace_days"),
            ("over max grace_days", {"under_investigation_grace_days": 3651}, "under_investigation_grace_days"),
            ("unknown key", {"under_investigation_grace_day": 5}, "unknown key"),
        ]
        for label, payload, want in cases:
            with self.subTest(label):
                err = self.render({"remediationPolicy": {"custom": json.dumps(payload)}}, success=False)
                self.assertIn(want, err)

    def test_existing_configmap_and_custom_mutually_exclusive(self):
        err = self.render({
            "remediationPolicy": {
                "existingConfigMap": "my-policy",
                "custom": '{"sla_days":{"critical":7,"high":14,"medium":60,"low":120}}',
            }
        }, success=False)
        self.assertIn("mutually exclusive", err)

    def test_existing_configmap_skips_chart_configmap(self):
        rendered = self.render({"remediationPolicy": {"existingConfigMap": "my-policy"}})
        self.assertNotIn("name: test-remediation-policy", rendered)
        self.assertIn("name: my-policy", rendered)


if __name__ == "__main__":
    unittest.main()

