import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from scanner import scan_project
from git_history_scanner import scan_git_history


class TestGitHistoryScanner(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.repo = Path(self.temp.name)

        self.git("init")
        self.git("config", "user.name", "Test User")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")

        self.fake_key = "DEMO_FAKE_HISTORY_KEY_123"

        self.file = self.repo / "app.py"

        self.file.write_text(
            f'api_key = "{self.fake_key}"\n',
            encoding="utf-8"
        )

        self.git("add", "app.py")
        self.git("commit", "-m", "Initial commit")

        self.old_commit = self.git("rev-parse", "HEAD")

        self.file.write_text(
            'import os\napi_key = os.getenv("API_KEY")\n',
            encoding="utf-8"
        )

        self.git("add", "app.py")
        self.git("commit", "-m", "Remove fake credential")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args],
            stderr=subprocess.PIPE,
            text=True,
            timeout=30
        ).strip()

    def test_commit_discovery(self):
        result = scan_git_history(self.repo)
        self.assertEqual(result["commits_selected"], 2)

    def test_snapshot_scanning(self):
        result = scan_git_history(self.repo)
        self.assertEqual(result["snapshots_scanned"], 2)

    def test_historical_detection(self):
        result = scan_git_history(self.repo)
        self.assertEqual(len(result["findings"]), 1)

    def test_commit_attribution(self):
        result = scan_git_history(self.repo)
        finding = result["findings"][0]

        self.assertEqual(finding["commit"], self.old_commit)
        self.assertEqual(finding["file"], "app.py")
        self.assertEqual(finding["line"], 1)

    def test_redaction(self):
        result = scan_git_history(self.repo)

        self.assertNotIn(self.fake_key, json.dumps(result))
        self.assertEqual(
            result["findings"][0]["value"],
            "[REDACTED]"
        )

    def test_clean_current_code(self):
        files, findings = scan_project(self.repo)

        self.assertEqual(len(files), 1)
        self.assertEqual(len(findings), 0)

    def test_commit_limit(self):
        with patch("git_history_scanner.MAX_COMMITS", 1):
            result = scan_git_history(self.repo)

        self.assertTrue(result["truncated"])
        self.assertEqual(result["commits_selected"], 1)

    def test_repository_integrity(self):
        before_head = self.git("rev-parse", "HEAD")
        before_status = self.git("status", "--porcelain")
        before_content = self.file.read_bytes()

        scan_git_history(self.repo)

        self.assertEqual(
            before_head, self.git("rev-parse", "HEAD")
        )
        self.assertEqual(
            before_status, self.git("status", "--porcelain")
        )
        self.assertEqual(
            before_content, self.file.read_bytes()
        )


if __name__ == "__main__":
    unittest.main()
