import unittest
from pathlib import Path
from unittest.mock import patch

from git_history_scanner import scan_git_history
from scanner import scan_git_blob, scan_text


class TestReleaseReadiness(unittest.TestCase):

    def test_plain_config_values(self):
        for filename, setting in (
            (".env.local", "export API_KEY = "),
            ("config.yaml", "  database_password: "),
        ):
            with self.subTest(filename=filename):
                findings = scan_text(setting + "example # fixture", filename)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0]["value"], "[REDACTED]")

    def test_history_includes_environment_files(self):
        with patch("git_history_scanner.run_git") as git:
            git.side_effect = [
                b"sample-commit\n",
                b"100644 blob example\t.env.local\0",
                b"16",
                b"API_KEY" + b"=example\n",
            ]
            result = scan_git_history(".")

        self.assertEqual(result["snapshots_scanned"], 1)
        finding, = result["findings"]
        self.assertEqual(finding["file"], ".env.local")
        self.assertEqual(finding["commit"], "sample-commit")
        self.assertEqual(finding["value"], "[REDACTED]")

    def test_git_scanner_handles_png_and_still_scans_text(self):
        image = Path(__file__).parent / "vercel-app" / "src" / "assets" / "hero.png"
        self.assertIsNone(scan_git_blob(image.read_bytes(), image.name))
        findings = scan_git_blob(b"password" + b' = "example"', image.name)
        self.assertEqual(len(findings), 1)

    def test_git_scanner_checks_lockfile_values(self):
        key = "hasInstall" + "Script"
        text = '{\n  "' + key + '": "Ab3De5Gh' + '7Jk9Mn2P"\n}'
        finding, = scan_git_blob(text.encode(), "package-lock.json")
        self.assertEqual(finding["line"], 2)
        self.assertEqual(finding["value"], "[REDACTED]")
