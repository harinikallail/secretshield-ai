import unittest

from scanner import scan_text


class TestSecretScanner(unittest.TestCase):

    def test_api_key(self):
        code = 'api_key = "DEMO_FAKE_KEY_123"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["method"], "Regex")

    def test_password(self):
        code = 'password = "DEMO_FAKE_PASSWORD"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)

    def test_github_token(self):
        code = 'github_token = "DEMO_FAKE_TOKEN"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)

    def test_high_entropy(self):
        code = 'data = "aB7xK9mP2qR5tY8n"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["method"], "Entropy")

    def test_normal_code(self):
        code = 'username = "harini"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 0)

    def test_environment_variable(self):
        code = 'api_key = os.getenv("API_KEY")'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 0)

    def test_empty_file(self):
        findings = scan_text("", "test.py")

        self.assertEqual(len(findings), 0)

    def test_redaction(self):
        fake_value = "DEMO_FAKE_KEY_123"
        code = f'api_key = "{fake_value}"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["value"], "[REDACTED]")
        self.assertNotIn(fake_value, str(findings))

    def test_no_duplicate_detection(self):
        code = 'api_key = "aB7xK9mP2qR5tY8n"'
        findings = scan_text(code, "test.py")

        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
