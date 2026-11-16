"""Helm template tests for the document size limit."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class DocumentSizeTest(unittest.TestCase):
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

    def test_default_is_50(self):
        self.assertIn('MAX_DOCUMENT_SIZE_MB: "50"', self.render())

    def test_zero_means_unlimited_and_is_kept(self):
        rendered = self.render({"parsingWorker": {"maxDocumentSizeMB": 0}})
        self.assertIn('MAX_DOCUMENT_SIZE_MB: "0"', rendered)


if __name__ == "__main__":
    unittest.main()
