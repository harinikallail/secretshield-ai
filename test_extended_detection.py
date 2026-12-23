import unittest

from scanner import scan_text


class TestExtendedDetection(unittest.TestCase):

    def test_json_credential(self):
        code = '{"api_key": "demo123"}'
        findings = scan_text(code, "sample.json")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["method"], "Regex")

    def test_python_comment(self):
        code = '# api_key = "demo123"'
        findings = scan_text(code, "sample.py")

        self.assertEqual(len(findings), 1)

    def test_javascript_comment(self):
        code = '// apiKey = "demo123"'
        findings = scan_text(code, "sample.js")

        self.assertEqual(len(findings), 1)

    def test_yaml_credential(self):
        code = 'api_key: "demo123"'
        findings = scan_text(code, "sample.yaml")

        self.assertEqual(len(findings), 1)

    def test_harmless_comment(self):
        code = '# Load configuration from environment'
        findings = scan_text(code, "sample.py")

        self.assertEqual(findings, [])

    def test_json_redaction(self):
        code = '{"password": "demo123"}'
        findings = scan_text(code, "sample.json")

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["value"], "[REDACTED]"
        )


if __name__ == "__main__":
    unittest.main()
