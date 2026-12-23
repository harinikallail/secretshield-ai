import unittest
import json

from unittest.mock import patch, MagicMock

from ai_advisor import generate_security_report


class TestAIAdvisor(unittest.TestCase):

    def setUp(self):
        self.finding = {
            "file": "/private/confidential/app.py",
            "line": 42,
            "type": "private_company_api_key",
            "method": "Regex",
            "entropy": 4.0,
            "value": "SYNTHETIC_PRIVATE_CREDENTIAL",
            "source": "SYNTHETIC_PRIVATE_SOURCE"
        }

    @patch("ai_advisor.Groq")
    @patch("ai_advisor.dotenv_values")
    def test_sanitized_api_request(
        self, mock_env, mock_groq
    ):
        mock_env.return_value = {
            "GROQ_API_KEY": "FAKE_TEST_KEY"
        }

        mock_client = mock_groq.return_value

        mock_response = MagicMock()
        mock_response.choices[0].message.content = (
            "Mock security report"
        )

        mock_client.chat.completions.create.return_value = (
            mock_response
        )

        report = generate_security_report(
            [self.finding]
        )

        mock_client.chat.completions.create.assert_called_once()

        request = (
            mock_client.chat.completions.create
            .call_args.kwargs
        )

        payload = json.dumps(request)

        for field in ["value", "source", "file", "type"]:
            self.assertNotIn(
                self.finding[field],
                payload
            )

        user_message = request["messages"][1]["content"]

        safe_data = json.loads(
            user_message.split("\n", 1)[1]
        )

        self.assertEqual(safe_data, {
            "total_findings": 1,
            "findings": [{
                "category": "API key",
                "risk": "High",
                "count": 1
            }]
        })

        self.assertEqual(
            report,
            "Mock security report"
        )

    @patch("ai_advisor.Groq")
    @patch("ai_advisor.dotenv_values")
    def test_empty_findings_no_api_call(
        self, mock_env, mock_groq
    ):
        report = generate_security_report([])

        mock_env.assert_not_called()
        mock_groq.assert_not_called()

        self.assertIn(
            "No potential secrets detected",
            report
        )

    @patch("ai_advisor.Groq")
    @patch("ai_advisor.dotenv_values")
    def test_missing_api_key(
        self, mock_env, mock_groq
    ):
        mock_env.return_value = {}

        report = generate_security_report(
            [self.finding]
        )

        mock_groq.assert_not_called()

        self.assertEqual(
            report,
            "Groq API key is not configured."
        )


if __name__ == "__main__":
    unittest.main()
