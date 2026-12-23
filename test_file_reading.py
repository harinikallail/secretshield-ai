import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from scanner import scan_file, scan_project
from file_discovery import MAX_FILE_SIZE


class TestFileReading(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def test_valid_file(self):
        path = self.folder / "sample.py"
        path.write_text('password = "DEMO_FAKE_PASSWORD"')

        findings = scan_file(path)

        self.assertEqual(len(findings), 1)
        self.assertEqual(
            findings[0]["value"], "[REDACTED]"
        )

    def test_invalid_encoding(self):
        path = self.folder / "invalid.txt"
        path.write_bytes(b"\xff\xfe\xff")

        with self.assertRaises(UnicodeDecodeError):
            scan_file(path)

    def test_oversized_file(self):
        path = self.folder / "large.txt"
        path.write_bytes(b"x" * (MAX_FILE_SIZE + 1))

        with self.assertRaises(ValueError):
            scan_file(path)

    def test_symlink_rejected(self):
        target = self.folder / "original.py"
        target.write_text("print('hello')")

        link = self.folder / "shortcut.py"
        link.symlink_to(target)

        with self.assertRaises(OSError):
            scan_file(link)

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            scan_file(self.folder / "missing.py")

    def test_permission_error(self):
        path = self.folder / "restricted.py"
        path.write_text("print('hello')")

        with patch(
            "scanner.scan_file",
            side_effect=PermissionError
        ):
            with self.assertWarns(RuntimeWarning):
                files, findings = scan_project(self.folder)

        self.assertEqual(files, [])
        self.assertEqual(findings, [])

    def test_scan_continues_after_error(self):
        valid = self.folder / "valid.py"
        valid.write_text('password = "DEMO_FAKE_PASSWORD"')

        invalid = self.folder / "invalid.txt"
        invalid.write_bytes(b"\xff\xfe\xff")

        with self.assertWarns(RuntimeWarning):
            files, findings = scan_project(self.folder)

        self.assertEqual(files, [valid])
        self.assertEqual(len(findings), 1)


if __name__ == "__main__":
    unittest.main()
