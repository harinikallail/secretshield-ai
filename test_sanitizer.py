import unittest
import json

from sanitizer import sanitize_findings


class TestSanitizer(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "file": "/private/confidential/project.py",
            "line": 42,
            "type": "private_company_api_key",
            "method": "Regex",
            "entropy": 4.0,
            "value": "SYNTHETIC_PRIVATE_VALUE",
            "source": "SYNTHETIC_PRIVATE_SOURCE"
        }

    def test_raw_secret_excluded(self):
        result = sanitize_findings([self.finding])
        self.assertNotIn(
            self.finding["value"],
            json.dumps(result)
        )

    def test_filename_excluded(self):
        result = sanitize_findings([self.finding])
        self.assertNotIn(
            self.finding["file"],
            json.dumps(result)
        )

    def test_variable_name_excluded(self):
        result = sanitize_findings([self.finding])
        self.assertNotIn(
            self.finding["type"],
            json.dumps(result)
        )

    def test_source_code_excluded(self):
        result = sanitize_findings([self.finding])
        self.assertNotIn(
            self.finding["source"],
            json.dumps(result)
        )

    def test_category_normalization(self):
        result = sanitize_findings([self.finding])
        self.assertEqual(
            result["findings"][0]["category"],
            "API key"
        )

    def test_aggregation(self):
        result = sanitize_findings([
            self.finding,
            self.finding.copy()
        ])

        self.assertEqual(result["total_findings"], 2)
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(
            result["findings"][0]["count"], 2
        )

    def test_empty_findings(self):
        result = sanitize_findings([])

        self.assertEqual(result, {
            "total_findings": 0,
            "findings": []
        })

    def test_allowed_fields(self):
        result = sanitize_findings([self.finding])

        self.assertEqual(
            set(result.keys()),
            {"total_findings", "findings"}
        )

        self.assertEqual(
            set(result["findings"][0].keys()),
            {"category", "risk", "count"}
        )

    def test_allowed_risk(self):
        result = sanitize_findings([self.finding])

        self.assertIn(
            result["findings"][0]["risk"],
            {"Critical", "High", "Medium"}
        )


if __name__ == "__main__":
    unittest.main()
