
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

import database


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_patch = patch.object(
            database,
            "DB_PATH",
            Path(self.temp_dir.name) / "test.db"
        )

        self.db_patch.start()
        database.init_db()

    def tearDown(self):
        self.db_patch.stop()
        self.temp_dir.cleanup()

    def test_empty_history(self):
        self.assertEqual(database.get_scan_history(), [])

    def test_save_scan(self):
        data = {
            "url": "https://example.com",
            "title": "Example Domain",
            "scan_status": "success",
            "fraud_risk_score": 0,
            "privacy_risk_score": 0,
            "transparency_score": None,
            "overall_trust_score": None,
            "overall_trust_level": "Not Available",
            "assessment_coverage": 67
        }

        scan_id = database.save_scan(data)
        history = database.get_scan_history()

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["id"], scan_id)
        self.assertEqual(history[0]["assessment_coverage"], 67)
        self.assertIsNone(history[0]["overall_trust_score"])

    def test_url_privacy(self):
        database.save_scan({
            "url": "https://example.com/account?token=test"
        })

        history = database.get_scan_history()

        self.assertEqual(
            history[0]["url"],
            "https://example.com"
        )

    def test_history_limit(self):
        for i in range(5):
            database.save_scan({
                "url": "https://example.com"
            })

        self.assertEqual(
            len(database.get_scan_history(2)), 2
        )


if __name__ == "__main__":
    unittest.main()

