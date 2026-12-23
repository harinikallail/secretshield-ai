import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from pre_commit_scanner import scan_staged_files


class TestPreCommitScanner(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.repo = Path(self.temp.name)

        self.git("init")

        self.fake_key = "DEMO_FAKE_PRECOMMIT_KEY_123"

        self.unsafe_code = (
            f'api_key = "{self.fake_key}"\n'
        )

        self.safe_code = (
            'import os\n'
            'api_key = os.getenv("API_KEY")\n'
        )

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args],
            stderr=subprocess.PIPE,
            text=True,
            timeout=30
        ).strip()

    def stage_file(self, filename, content):
        path = self.repo / filename

        path.write_text(
            content,
            encoding="utf-8"
        )

        self.git("add", "-f", "--", filename)

    def test_unsafe_credential(self):
        self.stage_file("app.py", self.unsafe_code)

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["files_scanned"], 1)

    def test_safe_code(self):
        self.stage_file("app.py", self.safe_code)

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 0)

    def test_staged_content(self):
        self.stage_file("app.py", self.unsafe_code)

        (self.repo / "app.py").write_text(
            self.safe_code,
            encoding="utf-8"
        )

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 1)

    def test_restaged_correction(self):
        self.stage_file("app.py", self.unsafe_code)
        self.stage_file("app.py", self.safe_code)

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 0)

    def test_environment_file(self):
        self.stage_file(".env", "API_KEY=DEMO_FAKE_KEY\n")

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(
            result["findings"][0]["method"],
            "Policy"
        )

    def test_environment_template(self):
        self.stage_file(".env.example", "API_KEY=\n")

        result = scan_staged_files(self.repo)

        self.assertEqual(len(result["findings"]), 0)
        self.assertEqual(result["files_scanned"], 1)

    def test_redaction(self):
        self.stage_file("app.py", self.unsafe_code)

        result = scan_staged_files(self.repo)

        self.assertNotIn(
            self.fake_key,
            json.dumps(result)
        )

        self.assertEqual(
            result["findings"][0]["value"],
            "[REDACTED]"
        )

    def test_unsupported_format(self):
        self.stage_file("sample.bin", "Demo content")

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_skipped"], 1)
        self.assertEqual(result["files_scanned"], 0)

    def test_empty_staging_area(self):
        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_scanned"], 0)
        self.assertEqual(len(result["findings"]), 0)

    def test_file_size_limit(self):
        self.stage_file("app.py", self.safe_code)

        with patch("pre_commit_scanner.MAX_FILE_SIZE", 10):
            with self.assertRaises(ValueError):
                scan_staged_files(self.repo)


if __name__ == "__main__":
    unittest.main()
