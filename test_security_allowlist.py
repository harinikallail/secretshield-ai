import hashlib
import json
import unittest

from security_allowlist import (
    parse_allowlist,
    is_allowlisted
)


class TestSecurityAllowlist(unittest.TestCase):

    def setUp(self):
        self.filename = "sample.py"
        self.content = b"print(123)"

        self.digest = hashlib.sha256(
            self.content
        ).hexdigest()

        self.entry = {
            "path": self.filename,
            "sha256": self.digest,
            "reason": "Reviewed test content"
        }

        self.config = {
            "version": 1,
            "entries": [self.entry]
        }

        self.approved = parse_allowlist(
            json.dumps(self.config)
        )

    def test_valid_configuration(self):
        self.assertEqual(
            self.approved[self.filename],
            self.digest
        )

    def test_original_content(self):
        self.assertTrue(
            is_allowlisted(
                self.filename,
                self.content,
                self.approved
            )
        )

    def test_modified_content(self):
        self.assertFalse(
            is_allowlisted(
                self.filename,
                self.content + b"\n",
                self.approved
            )
        )

    def test_different_filename(self):
        self.assertFalse(
            is_allowlisted(
                "another.py",
                self.content,
                self.approved
            )
        )

    def test_unknown_file(self):
        self.assertFalse(
            is_allowlisted(
                "unknown.py",
                b"print(456)",
                self.approved
            )
        )

    def test_environment_file(self):
        for name in [
            ".env",
            ".env.local",
            ".env.example",
            "config/.ENV"
        ]:
            with self.subTest(name=name):
                self.assertFalse(
                    is_allowlisted(
                        name,
                        self.content,
                        {name: self.digest}
                    )
                )

    def test_environment_configuration(self):
        self.entry["path"] = ".env"

        with self.assertRaises(ValueError):
            parse_allowlist(json.dumps(self.config))

    def test_invalid_fingerprint(self):
        self.entry["sha256"] = "invalid"

        with self.assertRaises(ValueError):
            parse_allowlist(json.dumps(self.config))

    def test_duplicate_path(self):
        self.config["entries"].append(
            self.entry.copy()
        )

        with self.assertRaises(ValueError):
            parse_allowlist(json.dumps(self.config))

    def test_unsafe_paths(self):
        for name in [
            "../sample.py",
            "/sample.py",
            "demo/../sample.py"
        ]:
            with self.subTest(name=name):
                self.entry["path"] = name

                with self.assertRaises(ValueError):
                    parse_allowlist(
                        json.dumps(self.config)
                    )

    def test_missing_reason(self):
        self.entry["reason"] = ""

        with self.assertRaises(ValueError):
            parse_allowlist(json.dumps(self.config))

    def test_unsupported_version(self):
        self.config["version"] = 99

        with self.assertRaises(ValueError):
            parse_allowlist(json.dumps(self.config))

    def test_invalid_json(self):
        with self.assertRaises(ValueError):
            parse_allowlist("invalid JSON")


if __name__ == "__main__":
    unittest.main()
