import subprocess
import sys

from pathlib import Path, PurePosixPath

from scanner import scan_git_blob
from security_allowlist import (
    parse_allowlist,
    is_allowlisted,
    is_environment_file
)
from risk_classifier import classify_risk
from sanitizer import normalize_category
from file_discovery import (
    SUPPORTED_EXTENSIONS,
    MAX_FILE_SIZE
)

MAX_STAGED_FILES = 1000


def run_git(repo, *args):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=30
    )

    return result.stdout


def load_committed_allowlist(repo):

    # A repository without commits has no trusted baseline.
    head = subprocess.run(
        ["git", "-C", str(repo),
         "rev-parse", "--verify", "HEAD"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=30
    )

    if head.returncode != 0:
        return {}

    entries = run_git(
        repo,
        "ls-tree",
        "HEAD",
        "--",
        "security_allowlist.json"
    )

    if not entries.strip():
        return {}

    raw_data = run_git(
        repo,
        "show",
        "HEAD:security_allowlist.json"
    )

    return parse_allowlist(raw_data)


def scan_staged_files(repo_path):
    repo = Path(repo_path).resolve()
    approved = load_committed_allowlist(repo)

    allowlist_changes = run_git(
        repo,
        "diff",
        "--cached",
        "--name-only",
        "--no-renames",
        "-z",
        "--",
        "security_allowlist.json"
    )

    if allowlist_changes:
        raise ValueError(
            "Allowlist changes require a separate security review."
        )

    output = run_git(
        repo,
        "diff",
        "--cached",
        "--name-only",
        "--diff-filter=ACMR",
        "-z"
    )

    filenames = [
        name.decode("utf-8")
        for name in output.split(b"\x00")
        if name
    ]

    if len(filenames) > MAX_STAGED_FILES:
        raise ValueError("Staged file limit exceeded.")

    findings = []
    scanned = 0
    skipped = 0
    allowlisted = 0

    for filename in filenames:

        path = PurePosixPath(filename)

        # Block environment files from being committed.
        if (
            is_environment_file(filename)
            and path.name != ".env.example"
        ):

            findings.append({
                "file": filename,
                "line": 0,
                "type": "Environment file",
                "method": "Policy",
                "entropy": 0,
                "value": "[REDACTED]"
            })

            continue

        if (
            path.suffix.lower() not in SUPPORTED_EXTENSIONS | {".svg", ".png"}
            and path.name != ".env.example"
        ):
            skipped += 1
            continue

        staged_object = ":" + filename

        size = int(run_git(
            repo,
            "cat-file",
            "-s",
            staged_object
        ))

        if size > MAX_FILE_SIZE:
            raise ValueError("Staged file size limit exceeded.")

        raw_content = run_git(
            repo,
            "cat-file",
            "blob",
            staged_object
        )

        if is_allowlisted(
            filename,
            raw_content,
            approved
        ):
            allowlisted += 1
            continue

        file_findings = scan_git_blob(raw_content, filename)
        if file_findings is None:
            skipped += 1
            continue

        findings.extend(file_findings)
        scanned += 1

    return {
        "files_scanned": scanned,
        "files_skipped": skipped,
        "files_allowlisted": allowlisted,
        "findings": findings
    }


def main():
    repo = sys.argv[1] if len(sys.argv) > 1 else "."

    print("SecretShield AI - Pre-commit Scanner")
    print("-" * 40)

    try:
        result = scan_staged_files(repo)

    except Exception as error:
        print("Scan failed:", type(error).__name__)
        print("Commit blocked because scanning failed.")
        return 1

    print("Files scanned:", result["files_scanned"])
    print("Files skipped:", result["files_skipped"])
    print("Reviewed exceptions:", result["files_allowlisted"])
    print("Potential findings:", len(result["findings"]))

    if result["findings"]:

        for finding in result["findings"]:

            print("-" * 40)
            print("File:", repr(finding["file"]))
            print("Line:", finding["line"])

            if finding["method"] == "Policy":
                print("Category: Environment file")
                print("Risk: High")
            else:
                print("Category:", normalize_category(finding))
                print("Risk:", classify_risk(finding))

            print("Value: [REDACTED]")

        print("\nCOMMIT BLOCKED")
        print("Review and remediate the findings.")
        return 1

    print("\nSCAN PASSED")
    print("No unapproved findings detected in scanned files.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
