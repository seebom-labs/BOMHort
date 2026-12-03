"""Run with python3 -m unittest discover -s deploy/helm/tests -p "test_notification_rules.py" -v (requires helm)."""

import json
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class NotificationRulesTemplatesTest(unittest.TestCase):
    def render(self, values=None, args=(), success=True):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file), *args],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, result.stdout)
        return result.stdout if success else result.stderr

    def rules_doc(self, rendered):
        match = re.search(
            r"^  notification-rules\.json: \|-\n((?:    .*\n|\n)+)",
            rendered, re.MULTILINE,
        )
        self.assertIsNotNone(match, rendered)
        return json.loads(textwrap.dedent(match.group(1)))

    def workloads(self, rendered):
        result = {}
        patterns = {
            "parsing-worker": r"# Source: bomhort/templates/deployment-parsing-worker\.yaml\n(.*?)(?=\n---|\Z)",
            "cve-refresher": r"# Source: bomhort/templates/cronjob-cve-refresher\.yaml\n(.*?)(?=\n---|\Z)",
        }
        for name, pattern in patterns.items():
            match = re.search(pattern, rendered, re.DOTALL)
            self.assertIsNotNone(match, f"missing manifest for {name}")
            result[name] = match.group(1)
        return result

    def assert_live_reload(self, rendered):
        """Pods reload notification rules automatically via a directory mount
        without subPath and without pod-restarting checksum annotations."""
        self.assertNotIn("checksum/notification-rules", rendered)
        for name, manifest in self.workloads(rendered).items():
            mount = manifest.split("- name: notification-rules\n", 1)[1].split("- name:", 1)[0]
            self.assertIn("mountPath: /data/config/notification-rules\n", mount, name)
            self.assertNotIn("subPath", mount, name)

    def config(self, rendered):
        return dict(re.findall(r'^  (NOTIFICATION_[A-Z_]+): "(.*)"$', rendered, re.MULTILINE))

    def test_defaults_and_example_values_are_disabled(self):
        for filename in (
            None,
            "examples/kind/values-kind.yaml",
            "examples/kubernetes/values-production.yaml",
            "examples/kubernetes/values-minimal.yaml",
        ):
            with self.subTest(filename=filename):
                output = self.render(args=("-f", str(ROOT / filename)) if filename else ())
                self.assertNotIn("configmap-notification-rules.yaml", output)
                self.assertNotIn("name: notification-rules", output)
                self.assertEqual(self.config(output), {
                    "NOTIFICATION_RULES_FILE": "/data/config/notification-rules/notification-rules.json",
                    "NOTIFICATION_RULES_SOURCE": "",
                    "NOTIFICATION_RULES_REFRESH_INTERVAL": "60s",
                    "NOTIFICATION_DRY_RUN": "false",
                    "NOTIFICATION_ALLOW_INSECURE_HTTP": "false",
                })

    def test_enabled_empty_renders_empty_rules_configmap(self):
        output = self.render({"notificationRules": {"enabled": True}})
        self.assertEqual(self.rules_doc(output), {"rules": []})
        self.assert_live_reload(output)

    def test_custom_map_json_string_and_set_file(self):
        doc = {
            "rules": [
                {
                    "name": "prod-critical",
                    "events": ["finding.new"],
                    "filter": {"severity": ["CRITICAL"], "project": ["payments-*"]},
                    "targets": [{"type": "slack", "url_env": "SLACK_SEC_WEBHOOK"}],
                }
            ]
        }
        for custom in (doc, json.dumps(doc)):
            output = self.render({"notificationRules": {"enabled": True, "custom": custom}})
            self.assertEqual(self.rules_doc(output), doc)
            self.assert_live_reload(output)
        with tempfile.TemporaryDirectory() as directory:
            filename = Path(directory) / "notification-rules.json"
            filename.write_text(json.dumps(doc))
            output = self.render(
                {"notificationRules": {"enabled": True}},
                args=("--set-file", f"notificationRules.custom={filename.as_posix()}"),
            )
            self.assertEqual(self.rules_doc(output), doc)

    def test_updating_rules_changes_only_configmap(self):
        v1 = {"rules": [{"name": "r1", "events": ["finding.new"], "targets": [{"type": "slack", "url_env": "U"}]}]}
        v2 = {"rules": [{"name": "r1", "events": ["finding.new", "finding.kev"], "targets": [{"type": "slack", "url_env": "U"}]}]}
        first = self.render({"notificationRules": {"enabled": True, "custom": v1}})
        second = self.render({"notificationRules": {"enabled": True, "custom": v2}})
        self.assertNotEqual(self.rules_doc(first), self.rules_doc(second))
        self.assertEqual(self.workloads(first), self.workloads(second))

    def test_secrets_secret_name_injected_via_envfrom_on_worker_and_refresher(self):
        output = self.render({"notificationRules": {
            "enabled": True,
            "secretsSecretName": "bomhort-notify-secrets",
            "dryRun": True,
            "allowInsecureHTTP": True,
        }})
        self.assertEqual(self.config(output)["NOTIFICATION_DRY_RUN"], "true")
        self.assertEqual(self.config(output)["NOTIFICATION_ALLOW_INSECURE_HTTP"], "true")
        for name, manifest in self.workloads(output).items():
            self.assertRegex(manifest, r"- secretRef:\s+name: bomhort-notify-secrets", name)
        api_match = re.search(
            r"# Source: bomhort/templates/deployment-api-gateway\.yaml\n(.*?)(?=\n---|\Z)",
            output, re.DOTALL,
        )
        self.assertIsNotNone(api_match)
        self.assertNotIn("bomhort-notify-secrets", api_match.group(1))

    def test_disabled_ignores_source_and_secrets(self):
        output = self.render({"notificationRules": {
            "enabled": False,
            "source": "https://example.org/rules.json",
            "sourceTokenSecret": {"name": "rules-token"},
            "secretsSecretName": "notify-secrets",
        }})
        self.assertNotIn("configmap-notification-rules.yaml", output)
        self.assertNotIn("name: notification-rules", output)
        self.assertNotIn("rules-token", output)
        self.assertNotIn("notify-secrets", output)
        self.assertEqual(self.config(output)["NOTIFICATION_RULES_SOURCE"], "")

    def test_existing_configmap_works_without_custom_conflict(self):
        for extra in ({}, {"custom": {}}, {"custom": ""}):
            with self.subTest(extra=extra):
                output = self.render({"notificationRules": {
                    "enabled": True,
                    "existingConfigMap": "org-notify-rules",
                    "existingConfigMapKey": "alerts.json",
                    **extra,
                }})
                self.assertNotIn("configmap-notification-rules.yaml", output)
                for name, manifest in self.workloads(output).items():
                    self.assertIn("name: org-notify-rules", manifest, name)
                    self.assertRegex(
                        manifest,
                        r"- key: alerts\.json\s+path: notification-rules\.json",
                        name,
                    )

    def test_remote_source_and_token_secret_in_workloads(self):
        for source in (
            "https://example.org/security/notification-rules.json",
            "s3://security-bucket/notification-rules.json",
        ):
            with self.subTest(source=source):
                output = self.render({"notificationRules": {
                    "enabled": True,
                    "source": source,
                    "refreshInterval": "5m",
                    "sourceTokenSecret": {"name": "notify-token", "key": "bearer"},
                }})
                self.assertNotIn("configmap-notification-rules.yaml", output)
                self.assertNotIn("name: notification-rules", output)
                self.assertEqual(self.config(output)["NOTIFICATION_RULES_SOURCE"], source)
                self.assertEqual(self.config(output)["NOTIFICATION_RULES_REFRESH_INTERVAL"], "5m")
                for name, manifest in self.workloads(output).items():
                    env = manifest.split("- name: NOTIFICATION_RULES_SOURCE_TOKEN\n", 1)[1].split("- name:", 1)[0]
                    self.assertIn("name: notify-token", env, name)
                    self.assertIn("key: bearer", env, name)

    def test_custom_mount_path_legacy_path_and_collisions(self):
        output = self.render({"notificationRules": {"enabled": True, "mountPath": "/custom/notify.json"}})
        self.assertEqual(self.config(output)["NOTIFICATION_RULES_FILE"], "/custom/notify.json")
        self.assertEqual(output.count("mountPath: /custom\n"), 2)
        self.assertNotIn("subPath: notification-rules.json", output)
        self.assertGreaterEqual(
            len(re.findall(r"- key: notification-rules\.json\s+path: notify\.json", output)),
            2,
        )

        legacy = self.render({"notificationRules": {"enabled": True, "mountPath": "/data/config/notification-rules.json"}})
        self.assertEqual(
            self.config(legacy)["NOTIFICATION_RULES_FILE"],
            "/data/config/notification-rules/notification-rules.json",
        )
        self.assert_live_reload(legacy)

        for bad_path in (
            "/data/config/notify.json",
            "/data/sboms/notify.json",
            "/data/config/license-exceptions/notify.json",
            "/data/config/private-vulnerabilities/notify.json",
            "/notify.json",
        ):
            with self.subTest(bad_path=bad_path):
                err = self.render({"notificationRules": {"enabled": True, "mountPath": bad_path}}, success=False)
                self.assertIn("notificationRules.mountPath", err)

    def test_refresh_interval(self):
        for value, expected in ((0, "0"), ("0", "0"), ("90s", "90s"), ("1h30m", "1h30m")):
            with self.subTest(value=value):
                output = self.render({"notificationRules": {"enabled": True, "refreshInterval": value}})
                self.assertEqual(self.config(output)["NOTIFICATION_RULES_REFRESH_INTERVAL"], expected)
        for bad in ("soon", "60", "-1s", "1d"):
            with self.subTest(bad=bad):
                err = self.render({"notificationRules": {"enabled": True, "refreshInterval": bad}}, success=False)
                self.assertIn("notificationRules.refreshInterval", err)

    def test_invalid_settings_are_rejected(self):
        for values in (
            {"enabled": True, "source": "http://example.org/x.json"},
            {"enabled": True, "source": "file:///etc/passwd"},
            {"enabled": True, "source": "https://example.org/x.json", "existingConfigMap": "x"},
            {"enabled": True, "source": "https://example.org/x.json", "custom": {"rules": []}},
            {"enabled": True, "existingConfigMap": "x", "custom": {"rules": []}},
            {"enabled": True, "sourceTokenSecret": {"name": "token-without-source"}},
        ):
            with self.subTest(values=values):
                err = self.render({"notificationRules": values}, success=False)
                self.assertIn("notificationRules.", err)

        for bad_custom in ("{", "null", "{}", "[]", "42", {"foo": "bar"}, {"rules": "bad"}, 42, False):
            with self.subTest(bad_custom=bad_custom):
                err = self.render({"notificationRules": {"enabled": True, "custom": bad_custom}}, success=False)
                self.assertRegex(err, r"notificationRules\.custom|mustFromJson")


if __name__ == "__main__":
    unittest.main()
