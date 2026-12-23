"""Keep CBOM integration tests in the ClickHouse version matrix."""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[3]
CI = ROOT / ".github/workflows/ci.yml"


class CBOMCITest(unittest.TestCase):
    def test_integration_selectors_and_isolated_databases(self):
        ci = CI.read_text()
        job = ci.split("  query-smoke:", 1)[1].split("\n  frontend:", 1)[0]
        self.assertIn("image: ${{ matrix.clickhouse.image }}", job)
        databases = ("bomhort", "bomhort_crypto_test", "bomhort_cbom_worker_test", "bomhort_repair_worker_test")
        loop_match = re.search(r"for db in ([^;\n]+); do", job)
        self.assertIsNotNone(loop_match, "missing migration database loop")
        configured_dbs = loop_match.group(1).split()
        for db in databases:
            self.assertIn(db, configured_dbs)
        self.assertIn('--database "$db"', job)

        crypto_step = job.split("- name: Run CBOM ClickHouse integration tests", 1)[1].split("\n      - name:", 1)[0]
        worker_step = job.split("- name: Run CBOM worker integration tests", 1)[1].split("\n      - name:", 1)[0]
        clickhouse = re.findall(r"go test ./internal/clickhouse/ .*?-run '([^']+)'", crypto_step)
        worker = re.findall(r"go test ./cmd/parsing-worker/ .*?-run '([^']+)'", worker_step)
        names = []
        for path in (ROOT / "backend/internal/clickhouse").glob("crypto*integration_test.go"):
            names.extend(re.findall(r"^func (Test\w+Integration)\(", path.read_text(), re.M))
        self.assertTrue(names)
        for name in names:
            with self.subTest(name=name):
                self.assertTrue(any(re.search(pattern, name) for pattern in clickhouse))
        for name in ("TestProcessCBOMIntegration", "TestCryptoRepairVerifiedSourceIntegration"):
            self.assertTrue(any(re.search(pattern, name) for pattern in worker), name)
        self.assertIn("CLICKHOUSE_HOST: 127.0.0.1", crypto_step)
        self.assertIn("CLICKHOUSE_DATABASE: bomhort_crypto_test", crypto_step)
        self.assertIn('CLICKHOUSE_CRYPTO_REPAIR_DISPOSABLE: "1"', crypto_step)
        self.assertIn("CLICKHOUSE_HOST: 127.0.0.1", worker_step)
        self.assertRegex(worker_step, r"CLICKHOUSE_DATABASE=bomhort_cbom_worker_test go test .*TestProcessCBOMIntegration")
        self.assertRegex(worker_step, r"CLICKHOUSE_DATABASE=bomhort_repair_worker_test go test .*TestCryptoRepairVerifiedSourceIntegration")


if __name__ == "__main__":
    unittest.main()
