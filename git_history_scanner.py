import subprocess

from pathlib import Path, PurePosixPath

from scanner import scan_text
from security_allowlist import is_environment_file
from file_discovery import (
    SUPPORTED_EXTENSIONS,
    EXCLUDED_DIRECTORIES,
    MAX_FILE_SIZE
)

MAX_COMMITS = 50
MAX_SNAPSHOTS = 1000


def run_git(repo, *args):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=True,
        timeout=30
    )

    return result.stdout


def scan_git_history(repo_path):
    repo = Path(repo_path).resolve()

    commits = run_git(
        repo,
        "rev-list",
        "--max-count=" + str(MAX_COMMITS + 1),
        "--all"
    ).decode("ascii").splitlines()

    findings = []
    snapshots_scanned = 0
    skipped = 0
    truncated = len(commits) > MAX_COMMITS

    commits = commits[:MAX_COMMITS]

    for commit in commits:

        entries = run_git(
            repo, "ls-tree", "-r", "-z", commit
        ).split(b"\x00")

        for entry in entries:

            if not entry:
                continue

            metadata, raw_name = entry.split(b"\t", 1)

            mode, object_type, object_id = (
                metadata.decode("ascii").split()
            )

            if object_type != "blob":
                continue

            if mode not in {"100644", "100755"}:
                continue

            try:
                filename = raw_name.decode("utf-8")
            except UnicodeDecodeError:
                skipped += 1
                continue

            path = PurePosixPath(filename)

            if any(
                part in EXCLUDED_DIRECTORIES
                for part in path.parts[:-1]
            ):
                continue

            if (
                path.suffix.lower() not in SUPPORTED_EXTENSIONS
                and not is_environment_file(path)
            ):
                continue

            if snapshots_scanned + skipped >= MAX_SNAPSHOTS:
                return {
                    "commits_selected": len(commits),
                    "snapshots_scanned": snapshots_scanned,
                    "skipped": skipped,
                    "truncated": True,
                    "findings": findings
                }

            size = int(run_git(
                repo, "cat-file", "-s", object_id
            ))

            if size > MAX_FILE_SIZE:
                skipped += 1
                continue

            raw_content = run_git(
                repo, "cat-file", "blob", object_id
            )

            try:
                content = raw_content.decode("utf-8")
            except UnicodeDecodeError:
                skipped += 1
                continue

            file_findings = scan_text(content, filename)

            snapshots_scanned += 1

            for finding in file_findings:
                finding["commit"] = commit
                findings.append(finding)

    return {
        "commits_selected": len(commits),
        "snapshots_scanned": snapshots_scanned,
        "skipped": skipped,
        "truncated": truncated,
        "findings": findings
    }


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Scan a local repository's Git history.")
    parser.add_argument("repo", nargs="?", default=".")
    args = parser.parse_args()

    result = scan_git_history(args.repo)

    print("SecretShield AI - Git History Scanner")
    print("-" * 40)

    print("Commits selected:", result["commits_selected"])
    print("Snapshots scanned:", result["snapshots_scanned"])
    print("Snapshots skipped:", result["skipped"])
    print("Scan truncated:", result["truncated"])
    print("Historical findings:", len(result["findings"]))

    for finding in result["findings"]:
        print("-" * 40)
        print("Commit:", finding["commit"][:7])
        print("File:", finding["file"])
        print("Line:", finding["line"])
        print("Type:", finding["type"])
        print("Value:", finding["value"])
