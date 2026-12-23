import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from file_discovery import discover_files, MAX_FILE_SIZE


class TestFileDiscovery(unittest.TestCase):

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)

    def create_file(self, name, content="test"):
        path = self.folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def test_supported_file(self):
        path = self.create_file("sample.py")
        self.assertIn(path, discover_files(self.folder))

    def test_unsupported_file(self):
        self.create_file("sample.png")
        self.assertEqual(discover_files(self.folder), [])

    def test_dependency_directory(self):
        self.create_file("node_modules/sample.js")
        self.create_file(".venv/sample.py")
        self.assertEqual(discover_files(self.folder), [])

    def test_git_directory(self):
        self.create_file(".git/sample.txt")
        self.assertEqual(discover_files(self.folder), [])

    def test_environment_files(self):
        self.create_file(".env")
        self.create_file(".env.production.txt")
        self.assertEqual(discover_files(self.folder), [])

    def test_oversized_file(self):
        self.create_file(
            "large.txt",
            "x" * (MAX_FILE_SIZE + 1)
        )
        self.assertEqual(discover_files(self.folder), [])

    def test_symlink_file(self):
        target = self.create_file("original.py")
        link = self.folder / "shortcut.py"
        link.symlink_to(target)

        self.assertNotIn(
            link, discover_files(self.folder)
        )

    def test_symlink_directory(self):
        target = self.folder / "node_modules"
        target.mkdir()
        self.create_file("node_modules/sample.js")

        link = self.folder / "shortcut"
        link.symlink_to(target, target_is_directory=True)

        self.assertEqual(discover_files(self.folder), [])

    def test_invalid_folder(self):
        with self.assertRaises(ValueError):
            discover_files(self.folder / "missing")

    @patch("file_discovery.MAX_FILES", 2)
    def test_file_limit(self):
        self.create_file("one.py")
        self.create_file("two.py")
        self.create_file("three.py")

        with self.assertRaises(ValueError):
            discover_files(self.folder)


if __name__ == "__main__":
    unittest.main()
