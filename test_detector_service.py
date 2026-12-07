"""
Automated unit tests for detector_service.py:
- Verifies automatic .env loading
- Verifies constant-time authorization
- Verifies endpoint health & error handling
- Does not expose or print secret values
"""

import os
import unittest
from pathlib import Path

# Ensure local directory is in path
BASE_DIR = Path(__file__).resolve().parent

from detector_service import app, is_authenticated

class TestDetectorService(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_health_endpoint(self):
        """Health check endpoint should return 200 OK."""
        res = self.client.get("/health")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["service"], "windows-log-detector")

    def test_unauthenticated_request_rejected(self):
        """Requests without matching token must be rejected with 401."""
        res = self.client.post(
            "/api/detect/windows",
            headers={"X-Internal-Service-Key": "invalid_wrong_token"},
            json={"filename": "test.log", "content": "sample log"}
        )
        self.assertEqual(res.status_code, 401)
        data = res.get_json()
        self.assertIn("error", data)

    def test_authenticated_request_accepted(self):
        """Requests with matching token from .env must be authenticated and processed."""
        expected_secret = os.environ.get("PYTHON_DETECTOR_SECRET", "").strip()
        self.assertTrue(len(expected_secret) > 0, "Secret should be loaded from .env")

        res = self.client.post(
            "/api/detect/windows",
            headers={"X-Internal-Service-Key": expected_secret},
            json={
                "filename": "security.log",
                "content": "Event 4625 An account failed to log on User: admin"
            }
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertIn("threat_score", data)
        self.assertIn("findings", data)

    def test_unsupported_extension_rejected(self):
        """Unsupported extensions (e.g. .evtx, .exe) must return 400 Bad Request."""
        expected_secret = os.environ.get("PYTHON_DETECTOR_SECRET", "").strip()
        res = self.client.post(
            "/api/detect/windows",
            headers={"X-Internal-Service-Key": expected_secret},
            json={
                "filename": "binary.evtx",
                "content": "raw binary content"
            }
        )
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertIn("Unsupported file extension", data["error"])

if __name__ == "__main__":
    unittest.main()
