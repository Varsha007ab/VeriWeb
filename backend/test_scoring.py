
import unittest

from scanner import (
    calculate_fraud_risk,
    calculate_privacy_risk,
    calculate_transparency_score,
    calculate_overall_trust,
    classify_cookie,
    classify_third_party
)


class TestScoring(unittest.TestCase):

    def setUp(self):
        self.data = {
            "scan_status": "success",
            "https": True,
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

    def test_fraud_risk(self):
        result = calculate_fraud_risk(self.data)
        self.assertEqual(result["fraud_risk_score"], 0)

    def test_missing_domain_age(self):
        self.data["domain_age"] = {}
        result = calculate_fraud_risk(self.data)
        self.assertIsNone(result["fraud_risk_score"])

    def test_privacy_risk(self):
        result = calculate_privacy_risk(self.data)
        self.assertEqual(result["privacy_risk_score"], 0)

    def test_tracking_risk(self):
        self.data["cookie_categories"] = {
            "_ga": "analytics",
            "_fbp": "advertising"
        }
        self.data["third_party_categories"] = {
            "doubleclick.net": "advertising"
        }

        result = calculate_privacy_risk(self.data)
        self.assertEqual(result["privacy_risk_score"], 25)

    def test_transparency(self):
        result = calculate_transparency_score(self.data)
        self.assertEqual(
            result["privacy_transparency_score"], 60
        )

    def test_overall_trust(self):
        result = calculate_overall_trust(self.data)
        self.assertEqual(result["overall_trust_score"], 90)
        self.assertEqual(result["assessment_coverage"], 100)

    def test_missing_policy(self):
        self.data["privacy_policy_analysis"] = {
            "policy_found": False
        }

        result = calculate_overall_trust(self.data)

        self.assertIsNone(result["overall_trust_score"])
        self.assertEqual(result["assessment_coverage"], 67)

    def test_blocked_scan(self):
        result = calculate_overall_trust({
            "scan_status": "blocked"
        })

        self.assertIsNone(result["overall_trust_score"])
        self.assertEqual(result["assessment_coverage"], 0)

    def test_cookie_classification(self):
        self.assertEqual(classify_cookie("_ga"), "analytics")
        self.assertEqual(classify_cookie("_fbp"), "advertising")
        self.assertEqual(classify_cookie("sessionid"), "session")
        self.assertEqual(classify_cookie("my_game"), "unknown")

    def test_domain_classification(self):
        self.assertEqual(
            classify_third_party("google-analytics.com"),
            "analytics"
        )

        self.assertEqual(
            classify_third_party("fake-google-analytics.com"),
            "unknown"
        )


if __name__ == "__main__":
    unittest.main()
