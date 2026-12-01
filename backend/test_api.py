
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

import database
from api import app


class TestAPI(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_patch = patch.object(
            database,
            "DB_PATH",
            Path(self.temp_dir.name) / "test_api.db"
        )

        self.db_patch.start()
        database.init_db()

        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_home(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "running")

    def test_invalid_url(self):
        response = self.client.post(
            "/scan",
            json={"url": "invalid-url"}
        )

        self.assertEqual(response.status_code, 422)

    def test_private_url(self):
        response = self.client.post(
            "/scan",
            json={"url": "http://127.0.0.1"}
        )

        self.assertEqual(response.status_code, 400)

    def test_empty_history(self):
        response = self.client.get("/history")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["total"], 0)

    @patch("api.validate_public_url")
    @patch("api.scan_website")
    def test_successful_scan(self, mock_scan, mock_validate):

        mock_validate.return_value = "https://example.com/"

        mock_scan.return_value = {
            "url": "https://example.com/",
            "title": "Example Domain",
            "scan_status": "success",
            "https": True,
            "status_code": 200,
            "domain_age": {
                "domain_age_days": 1000
            },
            "cookie_categories": {},
            "third_party_categories": {},
            "privacy_policy_analysis": {
                "policy_found": True,
                "policy_text_length": 1500,
                "policy_findings": [
                    "data_collection",
                    "data_sharing",
                    "cookies"
                ]
            }
        }

        response = self.client.post(
            "/scan",
            json={"url": "https://example.com"}
        )

        self.assertEqual(response.status_code, 200)

        data = response.json()

        self.assertEqual(data["overall_trust_score"], 90)
        self.assertEqual(data["assessment_coverage"], 100)
        self.assertIn("scan_id", data)

        history = self.client.get("/history").json()

        self.assertEqual(history["total"], 1)
        self.assertEqual(
            history["scans"][0]["overall_trust_score"], 90
        )


if __name__ == "__main__":
    unittest.main()
