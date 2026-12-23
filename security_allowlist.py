import hashlib
import hmac
import json
import re
from pathlib import PurePosixPath


def is_environment_file(filename):
    name = PurePosixPath(filename).name.lower()

    return (
        name == ".env"
        or name.startswith(".env.")
    )


def parse_allowlist(raw_data):
    data = json.loads(raw_data)

    if not isinstance(data, dict):
        raise ValueError("Invalid allowlist configuration.")

    if data.get("version") != 1:
        raise ValueError("Unsupported allowlist version.")

    entries = data.get("entries")

    if not isinstance(entries, list):
        raise ValueError("Invalid allowlist entries.")

    approved = {}

    for entry in entries:

        if not isinstance(entry, dict):
            raise ValueError("Invalid allowlist entry.")

        filename = entry.get("path")
        digest = entry.get("sha256")
        reason = entry.get("reason")

        if not isinstance(filename, str) or not filename:
            raise ValueError("Invalid file path.")

        path = PurePosixPath(filename)

        if (
            path.is_absolute()
            or ".." in path.parts
            or str(path) != filename
            or filename == "."
            or "\\" in filename
            or "\x00" in filename
        ):
            raise ValueError("Unsafe allowlist path.")

        if is_environment_file(filename):
            raise ValueError(
                "Environment files cannot be allowlisted."
            )

        if (
            not isinstance(digest, str)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
        ):
            raise ValueError("Invalid SHA-256 fingerprint.")

        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("Approval reason is required.")

        if filename in approved:
            raise ValueError("Duplicate allowlist path.")

        approved[filename] = digest

    return approved


def is_allowlisted(filename, content, approved):

    if is_environment_file(filename):
        return False

    expected_hash = approved.get(filename)

    if expected_hash is None:
        return False

    actual_hash = hashlib.sha256(content).hexdigest()

    return hmac.compare_digest(
        actual_hash,
        expected_hash
    )
