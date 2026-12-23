import hashlib
import json
import os
import subprocess
import tempfile
import unittest

from pathlib import Path
from unittest.mock import patch

from ci_scanner import scan_repository


class TestCIScanner(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.original_dir = Path.cwd()
        self.repo = Path(self.temp.name)

        os.chdir(self.repo)
        self.addCleanup(os.chdir, self.original_dir)

        self.git("init", "-q")
        self.git("config", "user.name", "Test User")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")

        self.config = {
            "version": 1,
            "entries": []
        }

        self.write_baseline()

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args],
            stderr=subprocess.PIPE
        )

    def write_baseline(self):
        raw = json.dumps(self.config).encode("utf-8")

        Path("security_allowlist.json").write_bytes(raw)

        self.baseline_hash = hashlib.sha256(
            raw
        ).hexdigest()

    def commit(self):
        self.git("add", "--all")
        self.git("commit", "-q", "-m", "Test commit")

    def scan(self):
        with patch(
            "ci_scanner.TRUSTED_BASELINE_SHA256",
            self.baseline_hash
        ):
            return scan_repository()

    def test_clean_repository(self):
        Path("app.py").write_text(
            'print("Hello")\n'
        )
        self.commit()

        result = self.scan()

        self.assertEqual(result["findings"], [])
        self.assertEqual(result["files_scanned"], 1)

    def test_credential_detection(self):
        Path("app.py").write_text(
            'api_key = "DEMO_FAKE_CI_KEY"\n'
        )
        self.commit()

        result = self.scan()

        self.assertEqual(len(result["findings"]), 1)

    def test_credential_redaction(self):
        Path("app.py").write_text(
            'password = "DEMO_FAKE_CI_PASSWORD"\n'
        )
        self.commit()

        result = self.scan()

        self.assertEqual(
            result["findings"][0]["value"],
            "[REDACTED]"
        )

        self.assertNotIn(
            "DEMO_FAKE_CI_PASSWORD",
            str(result)
        )

    def test_environment_file_rejected(self):
        Path(".env").write_text(
            "DEMO_SETTING=example\n"
        )
        self.commit()

        with self.assertRaises(ValueError):
            self.scan()

    def test_baseline_tampering_rejected(self):
        Path("security_allowlist.json").write_text(
            '{"version": 1, "entries": []}\n'
        )
        self.commit()

        with self.assertRaises(ValueError):
            self.scan()

    def test_reviewed_exception(self):
        content = b'api_key = "DEMO_FAKE_APPROVED"\n'

        Path("sample.py").write_bytes(content)

        self.config["entries"] = [{
            "path": "sample.py",
            "sha256": hashlib.sha256(content).hexdigest(),
            "reason": "Synthetic test credential"
        }]

        self.write_baseline()
        self.commit()

        result = self.scan()

        self.assertEqual(result["files_allowlisted"], 1)
        self.assertEqual(result["findings"], [])

    def test_modified_exception_detected(self):
        content = b'api_key = "DEMO_FAKE_APPROVED"\n'

        self.config["entries"] = [{
            "path": "sample.py",
            "sha256": hashlib.sha256(content).hexdigest(),
            "reason": "Synthetic test credential"
        }]

        self.write_baseline()

        Path("sample.py").write_text(
            'api_key = "DEMO_FAKE_MODIFIED"\n'
        )
        self.commit()

        result = self.scan()

        self.assertEqual(result["files_allowlisted"], 0)
        self.assertEqual(len(result["findings"]), 1)


if __name__ == "__main__":
    unittest.main()
