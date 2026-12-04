"""Helm template tests for API gateway CORS configuration (#136)."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "deploy/helm/bomhort"


class CorsConfigurationTest(unittest.TestCase):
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

    def test_default_cors_configuration(self):
        rendered = self.render()
        self.assertIn('CORS_ALLOWED_ORIGINS: "*"', rendered)
        self.assertIn('CORS_ALLOWED_METHODS: ""', rendered)
        self.assertIn('CORS_ALLOWED_HEADERS: ""', rendered)
        self.assertIn('CORS_ALLOW_CREDENTIALS: "false"', rendered)
        self.assertIn('CORS_MAX_AGE: "86400"', rendered)

    def test_custom_cors_configuration(self):
        values = {
            "apiGateway": {
                "cors": {
                    "allowedOrigins": "https://dashboard.example.com",
                    "allowedMethods": "GET,POST,PATCH,OPTIONS",
                    "allowedHeaders": "Content-Type,Authorization,X-API-Key",
                    "allowCredentials": True,
                    "maxAge": 3600,
                }
            }
        }
        rendered = self.render(values)
        self.assertIn('CORS_ALLOWED_ORIGINS: "https://dashboard.example.com"', rendered)
        self.assertIn('CORS_ALLOWED_METHODS: "GET,POST,PATCH,OPTIONS"', rendered)
        self.assertIn('CORS_ALLOWED_HEADERS: "Content-Type,Authorization,X-API-Key"', rendered)
        self.assertIn('CORS_ALLOW_CREDENTIALS: "true"', rendered)
        self.assertIn('CORS_MAX_AGE: "3600"', rendered)

    def test_cors_max_age_zero_disables_caching(self):
        values = {
            "apiGateway": {
                "cors": {
                    "maxAge": 0,
                }
            }
        }
        rendered = self.render(values)
        self.assertIn('CORS_MAX_AGE: "0"', rendered)


if __name__ == "__main__":
    unittest.main()
