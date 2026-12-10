"""Helm template tests for clickhouse.userPasswordSecret.

Verifies that enabling clickhouse.userPasswordSecret:
- keeps {{ .Release.Name }}-secret rendered for GITHUB_TOKEN and S3 keys so
  backend workloads referencing it via envFrom do not fail with
  CreateContainerConfigError,
- omits CLICKHOUSE_PASSWORD from {{ .Release.Name }}-secret, and
- wires CLICKHOUSE_PASSWORD from userPasswordSecret into every ClickHouse
  client workload (api-gateway, parsing-worker, ingestion-watcher,
  cve-refresher, migrate job, and data-migration job).

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"

SECRET = "bomhort/templates/secret.yaml"
WORKLOADS = [
    ("bomhort/templates/deployment-api-gateway.yaml", "CLICKHOUSE_PASSWORD"),
    ("bomhort/templates/deployment-parsing-worker.yaml", "CLICKHOUSE_PASSWORD"),
    ("bomhort/templates/cronjob-ingestion-watcher.yaml", "CLICKHOUSE_PASSWORD"),
    ("bomhort/templates/cronjob-cve-refresher.yaml", "CLICKHOUSE_PASSWORD"),
    ("bomhort/templates/job-migrate.yaml", "CH_PASSWORD"),
]


class ClickHousePasswordSecretTest(unittest.TestCase):
    def render(self, values=None):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        docs = {}
        for doc in result.stdout.split("\n---\n"):
            if "# Source: " not in doc:
                continue
            source = doc.split("# Source: ", 1)[1].split("\n", 1)[0]
            docs[source] = docs.get(source, "") + "\n---\n" + doc
        return docs

    def test_default_includes_clickhouse_password_in_release_secret(self):
        docs = self.render()
        self.assertIn(SECRET, docs)
        self.assertIn("name: test-secret", docs[SECRET])
        self.assertIn("CLICKHOUSE_PASSWORD:", docs[SECRET])
        self.assertIn("GITHUB_TOKEN:", docs[SECRET])

    def test_external_secret_keeps_release_secret_without_clickhouse_password(self):
        docs = self.render({
            "clickhouse": {
                "userPasswordSecret": {
                    "enabled": True,
                    "secretName": "ext-ch-creds",
                    "key": "ch-pass",
                },
            },
            "github": {"token": "ghp_example"},
        })
        self.assertIn(SECRET, docs)
        self.assertIn("name: test-secret", docs[SECRET])
        self.assertNotIn("CLICKHOUSE_PASSWORD:", docs[SECRET])
        self.assertIn("GITHUB_TOKEN:", docs[SECRET])
        self.assertIn("S3_ACCESS_KEY:", docs[SECRET])

    def test_all_clickhouse_workloads_wire_external_password_secret(self):
        for s3_external in (False, True):
            values = {
                "clickhouse": {
                    "userPasswordSecret": {
                        "enabled": True,
                        "secretName": "ext-ch-creds",
                        "key": "ch-pass",
                    },
                },
                "s3": {"credentialsSecret": {"enabled": s3_external}},
            }
            docs = self.render(values)
            for path, env_name in WORKLOADS:
                with self.subTest(workload=path, s3_external=s3_external):
                    doc = docs[path]
                    self.assertIn(f"- name: {env_name}", doc)
                    self.assertIn("name: ext-ch-creds", doc)
                    self.assertIn("key: ch-pass", doc)
                    self.assertEqual(doc.count("env:"), 1, doc)

    def test_data_migration_job_wires_external_password_secret(self):
        docs = self.render({
            "clickhouse": {
                "userPasswordSecret": {
                    "enabled": True,
                    "secretName": "ext-ch-creds",
                    "key": "ch-pass",
                },
            },
            "dataMigration": {
                "enabled": True,
                "source": {
                    "host": "old-ch",
                    "database": "seebom",
                    "passwordSecret": {
                        "secretName": "old-ch-creds",
                        "key": "old-pass",
                    },
                },
            },
        })
        doc = docs["bomhort/templates/job-data-migration.yaml"]
        self.assertIn("- name: NEW_CH_PASSWORD", doc)
        self.assertIn("name: ext-ch-creds", doc)
        self.assertIn("key: ch-pass", doc)
        self.assertEqual(doc.count("env:"), 1, doc)


if __name__ == "__main__":
    unittest.main()
