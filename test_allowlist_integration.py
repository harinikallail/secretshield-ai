import hashlib
import json
import subprocess
import tempfile
import unittest

from pathlib import Path
from pre_commit_scanner import scan_staged_files


class TestAllowlistIntegration(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

        self.repo = Path(self.temp.name)

        self.git("init", "-q")
        self.git("config", "user.name", "Test User")
        self.git("config", "user.email", "test@example.com")
        self.git("config", "commit.gpgsign", "false")
        self.git("config", "core.hooksPath", "/dev/null")

        self.filename = "sample.py"

        self.content = (
            b'api_key = "DEMO_FAKE_INTEGRATION_KEY"\n'
        )

        self.write_allowlist(
            self.filename,
            self.content
        )

        self.git("add", "security_allowlist.json")
        self.git("commit", "-qm", "Reviewed baseline")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-C", str(self.repo), *args],
            stderr=subprocess.PIPE
        )

    def write_allowlist(self, filename, content):
        config = {
            "version": 1,
            "entries": [{
                "path": filename,
                "sha256": hashlib.sha256(
                    content
                ).hexdigest(),
                "reason": "Synthetic test fixture"
            }]
        }

        (self.repo / "security_allowlist.json").write_text(
            json.dumps(config),
            encoding="utf-8"
        )

    def stage(self, filename, content):
        (self.repo / filename).write_bytes(content)
        self.git("add", "-f", "--", filename)

    def test_approved_file(self):
        self.stage(self.filename, self.content)

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_allowlisted"], 1)
        self.assertEqual(len(result["findings"]), 0)

    def test_modified_file(self):
        modified = self.content + b"# Changed\n"
        self.stage(self.filename, modified)

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_allowlisted"], 0)
        self.assertGreater(len(result["findings"]), 0)

    def test_copied_file(self):
        self.stage("copied.py", self.content)

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_allowlisted"], 0)
        self.assertGreater(len(result["findings"]), 0)

    def test_staged_allowlist_manipulation(self):
        self.write_allowlist("unapproved.py", self.content)

        self.git("add", "security_allowlist.json")
        self.stage("unapproved.py", self.content)

        with self.assertRaisesRegex(
            ValueError,
            "Allowlist changes require"
        ):
            scan_staged_files(self.repo)

    def test_uncommitted_allowlist_manipulation(self):
        self.write_allowlist("unapproved.py", self.content)
        self.stage("unapproved.py", self.content)

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_allowlisted"], 0)
        self.assertGreater(len(result["findings"]), 0)

    def test_environment_file_blocked(self):
        self.stage(".env", self.content)

        result = scan_staged_files(self.repo)

        self.assertEqual(result["files_allowlisted"], 0)

        self.assertTrue(any(
            f["method"] == "Policy"
            for f in result["findings"]
        ))

    def test_no_trusted_baseline(self):
        with tempfile.TemporaryDirectory() as folder:
            repo = Path(folder)

            subprocess.check_call(
                ["git", "-C", folder, "init", "-q"]
            )

            config = (
                self.repo / "security_allowlist.json"
            ).read_bytes()

            (repo / "security_allowlist.json").write_bytes(
                config
            )

            subprocess.check_call(
                ["git", "-C", folder, "add", "."]
            )

            with self.assertRaisesRegex(
                ValueError,
                "Allowlist changes require"
            ):
                scan_staged_files(repo)

    def test_malformed_committed_allowlist(self):
        self.stage(
            "security_allowlist.json",
            b"invalid JSON"
        )

        self.git("commit", "-qm", "Invalid test baseline")

        self.stage(self.filename, self.content)

        with self.assertRaises(ValueError):
            scan_staged_files(self.repo)


    def test_allowlist_deletion(self):
        self.git("rm", "security_allowlist.json")

        with self.assertRaisesRegex(
            ValueError,
            "Allowlist changes require"
        ):
            scan_staged_files(self.repo)

    def test_allowlist_rename(self):
        self.git(
            "mv",
            "security_allowlist.json",
            "renamed.json"
        )

        with self.assertRaisesRegex(
            ValueError,
            "Allowlist changes require"
        ):
            scan_staged_files(self.repo)

    def test_allowlist_only_modification(self):
        self.write_allowlist(
            "unapproved.py",
            self.content
        )

        self.git("add", "security_allowlist.json")

        with self.assertRaisesRegex(
            ValueError,
            "Allowlist changes require"
        ):
            scan_staged_files(self.repo)


if __name__ == "__main__":
    unittest.main()
