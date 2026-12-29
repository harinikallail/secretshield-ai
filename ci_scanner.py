import hashlib
import subprocess
import sys

from pathlib import PurePosixPath

from scanner import scan_git_blob
from security_allowlist import (
    parse_allowlist,
    is_allowlisted,
    is_environment_file
)
from sanitizer import normalize_category
from risk_classifier import classify_risk
from file_discovery import MAX_FILE_SIZE


TRUSTED_BASELINE_SHA256 = format(
    0xb319510c33fd945738f400a760923973efb8151cba98a7df81274dc315709016,
    "064x"
)

MAX_FILES = 1000


def run_git(*args):
    return subprocess.check_output(
        ["git", *args],
        stderr=subprocess.PIPE,
        timeout=30
    )


def scan_repository():
    raw_config = run_git(
        "show", "HEAD:security_allowlist.json"
    )

    actual_hash = hashlib.sha256(
        raw_config
    ).hexdigest()

    if actual_hash != TRUSTED_BASELINE_SHA256:
        raise ValueError("Trusted baseline mismatch.")

    approved = parse_allowlist(raw_config)

    entries = run_git(
        "ls-tree", "-r", "-z", "HEAD"
    ).split(b"\x00")

    entries = [entry for entry in entries if entry]

    if len(entries) > MAX_FILES:
        raise ValueError("Repository file limit exceeded.")

    scanned = 0
    skipped = 0
    exceptions = 0
    findings = []

    for entry in entries:
        metadata, raw_name = entry.split(b"\t", 1)
        mode, object_type, object_id = (
            metadata.decode("ascii").split()
        )

        filename = raw_name.decode("utf-8")
        path = PurePosixPath(filename)

        if mode not in {"100644", "100755"}:
            raise ValueError("Unsupported Git file mode.")

        if object_type != "blob":
            raise ValueError("Unsupported Git object.")

        if filename == "security_allowlist.json":
            continue

        if (
            is_environment_file(filename)
            and path.name != ".env.example"
        ):
            raise ValueError("Prohibited environment file.")

        size = int(run_git(
            "cat-file", "-s", object_id
        ))

        if size > MAX_FILE_SIZE:
            raise ValueError("File size limit exceeded.")

        content = run_git(
            "cat-file", "blob", object_id
        )

        if is_allowlisted(filename, content, approved):
            exceptions += 1
            continue

        file_findings = scan_git_blob(content, filename)
        if file_findings is None:
            skipped += 1
            continue

        findings.extend(file_findings)
        scanned += 1

    return {
        "files_inspected": len(entries),
        "files_scanned": scanned,
        "files_skipped": skipped,
        "files_allowlisted": exceptions,
        "findings": findings
    }


def main():
    print("SecretShield AI - CI Security Scanner")
    print("-" * 45)

    try:
        result = scan_repository()

    except Exception as error:
        print("Security scan failed:", type(error).__name__)
        print("CI CHECK FAILED")
        return 1

    print("Trusted baseline: VERIFIED")
    print("Committed files inspected:", result["files_inspected"])
    print("Files scanned:", result["files_scanned"])
    print("Binary PNG files skipped:", result["files_skipped"])
    print("Reviewed exceptions:", result["files_allowlisted"])
    print("Potential findings:", len(result["findings"]))

    for finding in result["findings"]:
        print("-" * 45)
        print("File:", repr(finding["file"]))
        print("Line:", finding["line"])
        print("Category:", normalize_category(finding))
        print("Risk:", classify_risk(finding))
        print("Value: [REDACTED]")

    if result["findings"]:
        print("CI CHECK FAILED")
        return 1

    print("CI CHECK PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
