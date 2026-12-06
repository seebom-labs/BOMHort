"""Helm template tests for the ownership dimensions (#131, #138, #57).

Run with python3 -m unittest discover -s deploy/helm/tests -v (requires helm).
"""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"
COMPOSE = ROOT / "docker-compose.yml"


def compose_service(name):
    """The text of one service block in docker-compose.yml."""
    match = re.search(
        r"^  %s:\n(.*?)(?=^  \S|^\S|\Z)" % re.escape(name),
        COMPOSE.read_text(), re.M | re.S,
    )
    assert match, "service %s not found in docker-compose.yml" % name
    return match.group(1)


class OwnershipTemplatesTest(unittest.TestCase):
    def render(self, values=None):
        with tempfile.TemporaryDirectory() as directory:
            values_file = Path(directory) / "values.json"
            values_file.write_text(json.dumps(values or {}))
            result = subprocess.run(
                ["helm", "template", "test", str(CHART), "-f", str(values_file)],
                cwd=ROOT, text=True, capture_output=True, check=False,
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_defaults_are_empty_and_derivation_is_off(self):
        out = self.render()
        self.assertIn('CLUSTER_NAME: ""', out)
        self.assertIn('NAMESPACE: ""', out)
        self.assertIn('PROJECT: ""', out)
        # Derivation must be opt-in: an empty layout changes nothing about how
        # existing deployments label their data.
        self.assertIn('INGEST_PATH_LAYOUT: ""', out)

    def test_values_are_forwarded(self):
        out = self.render({"ownership": {
            "cluster": "prod-eu",
            "namespace": "payments",
            "project": "payment-service",
            "pathLayout": "cluster/namespace/project",
        }})
        self.assertIn('CLUSTER_NAME: "prod-eu"', out)
        self.assertIn('NAMESPACE: "payments"', out)
        self.assertIn('PROJECT: "payment-service"', out)
        self.assertIn('INGEST_PATH_LAYOUT: "cluster/namespace/project"', out)

    def test_partial_values_leave_the_rest_empty(self):
        out = self.render({"ownership": {"namespace": "team-a"}})
        self.assertIn('NAMESPACE: "team-a"', out)
        self.assertIn('CLUSTER_NAME: ""', out)
        self.assertIn('PROJECT: ""', out)

    def test_configmap_data_keys_are_unique(self):
        """ORIGIN was added twice, once by #455 and once by #457.

        kubectl keeps the last value without a word, so nothing failed, but
        YAML tools that reject duplicate keys refuse the whole manifest:
        `kubectl kustomize` stops at "mapping key already defined". Check
        every ConfigMap the chart renders, not only the ownership keys.
        """
        out = self.render({"ownership": {"origin": "ci"}})
        for doc in out.split("\n---"):
            if "\nkind: ConfigMap\n" not in doc:
                continue
            name = re.search(r"^  name: (\S+)", doc, re.M).group(1)
            data = re.search(r"^data:\n(.*?)(?=^\S|\Z)", doc, re.M | re.S)
            if not data:
                continue
            keys = re.findall(r"^  ([^\s:#][^:]*):", data.group(1), re.M)
            duplicates = sorted(k for k, n in Counter(keys).items() if n > 1)
            with self.subTest(configmap=name):
                self.assertEqual(duplicates, [], "duplicate data keys in %s" % name)
        self.assertEqual(out.count('ORIGIN: "ci"'), 1)

    def test_every_workload_sees_the_config(self):
        """All three binaries read these vars, so all must consume the ConfigMap.

        The watcher stamps the dimensions onto queue rows, the worker copies
        them onto every data row, and the gateway uses them as the upload
        defaults — a workload missing the envFrom would silently write
        unlabelled data.
        """
        out = self.render({"ownership": {"cluster": "prod-eu"}})
        for name in ("test-ingestion-watcher",
                     "test-parsing-worker",
                     "test-api-gateway"):
            docs = [d for d in out.split("---")
                    if ("name: %s\n" % name) in d and "kind: Service" not in d]
            self.assertTrue(docs, "no workload manifest rendered for %s" % name)
            self.assertTrue(
                any("test-config" in d for d in docs),
                "%s does not consume the config ConfigMap" % name,
            )


class ComposeOwnershipTest(unittest.TestCase):
    """docker-compose.yml must hand the ownership defaults to the services
    that read them, like the chart's ConfigMap does.

    ORIGIN (#455) was documented in .env.example but never passed to a
    container, so setting it had no effect under Compose.
    """

    VARS = ("CLUSTER_NAME", "NAMESPACE", "PROJECT", "PARENT", "ORIGIN",
            "INGEST_PATH_LAYOUT", "TAGS")

    def test_gateway_and_watcher_receive_every_ownership_default(self):
        # The watcher stamps these onto queue rows; the gateway uses them as
        # the upload defaults.
        for service in ("api-gateway", "ingestion-watcher"):
            block = compose_service(service)
            for var in self.VARS:
                with self.subTest(service=service, var=var):
                    self.assertIn("%s: ${%s:-}" % (var, var), block)


class MigrationConfigMapTest(unittest.TestCase):
    """The chart ships its own copy of db/migrations; drift means a
    Kubernetes deployment silently never applies a migration.

    013 and 014 were missing from the chart before #138/#57 landed, so this
    guards the whole directory rather than just the new file.
    """

    def test_every_db_migration_is_shipped_in_the_chart(self):
        db = sorted(p.name for p in (ROOT / "db/migrations").glob("*.sql"))
        chart = sorted(p.name for p in (CHART / "migrations").glob("*.sql"))
        missing = [m for m in db if m not in chart]
        self.assertEqual(missing, [], "missing from the Helm chart: %s" % missing)

    def test_shipped_migrations_are_byte_identical(self):
        for path in (ROOT / "db/migrations").glob("*.sql"):
            shipped = CHART / "migrations" / path.name
            self.assertTrue(shipped.exists(), "%s not shipped" % path.name)
            self.assertEqual(
                path.read_bytes(), shipped.read_bytes(),
                "%s differs between db/migrations and the Helm chart" % path.name,
            )


if __name__ == "__main__":
    unittest.main()


