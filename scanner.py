import re
import os
import stat
import warnings
from pathlib import Path, PurePosixPath
from file_discovery import discover_files, MAX_FILE_SIZE
from entropy import calculate_entropy
from security_allowlist import is_environment_file


pattern = re.compile(
    r'\b(\w*(?:api[_-]?key|password|token|secret)\w*)'
    r'["\']?\s*[:=]\s*["\']([^"\']+)["\']',
    re.IGNORECASE
)

string_pattern = re.compile(
    r'["\']([A-Za-z0-9_-]{16,})["\']'
)

plain_config_pattern = re.compile(
    r'^[ \t]*(?:export[ \t]+)?(\w*(?:api[_-]?key|password|token|secret)\w*)'
    r'[ \t]*[:=][ \t]*([^\s\'"${\[|>#][^\s#]*)(?:[ \t]+#.*)?[ \t]*$',
    re.IGNORECASE
)
svg_reference_pattern = re.compile(r'(?<=\s)(?:result|in2?)=(["\'])([\w-]+)\1')
PNG_HEADER = bytes.fromhex("89504e470d0a1a0a0000000d49484452")
PNG_END = bytes.fromhex("0000000049454e44ae426082")

ENTROPY_THRESHOLD = 3.5


def scan_text(text, filename):
    findings = []
    path = PurePosixPath(str(filename))
    scan_plain_config = (
        is_environment_file(path) or path.suffix.lower() in {".yaml", ".yml"}
    )

    for line_number, line in enumerate(
        text.splitlines(), start=1
    ):

        matched_spans = []

        matches = list(pattern.finditer(line))
        if scan_plain_config and not matches:
            plain_match = plain_config_pattern.fullmatch(line)
            if (
                plain_match
                and plain_match.group(2).lower() not in {"true", "false", "null", "~"}
            ):
                matches.append(plain_match)

        for match in matches:
            value = match.group(2)
            matched_spans.append(match.span(2))

            findings.append({
                "file": str(filename),
                "line": line_number,
                "type": match.group(1),
                "method": "Regex",
                "entropy": round(calculate_entropy(value), 2),
                "value": "[REDACTED]"
            })

        if path.suffix.lower() == ".svg":
            matched_spans.extend(
                match.span(2) for match in svg_reference_pattern.finditer(line)
            )

        for match in string_pattern.finditer(line):
            value = match.group(1)

            if match.span(1) in matched_spans:
                continue

            # Package names and metadata keys are labels in npm's lockfile.
            if (
                path.name == "package-lock.json"
                and not line[:match.start()].strip()
                and line[match.end():].lstrip().startswith(":")
            ):
                continue

            score = calculate_entropy(value)

            if score >= ENTROPY_THRESHOLD:
                findings.append({
                    "file": str(filename),
                    "line": line_number,
                    "type": "High-entropy string",
                    "method": "Entropy",
                    "entropy": round(score, 2),
                    "value": "[REDACTED]"
                })

    return findings


def scan_git_blob(content, filename):
    if (
        PurePosixPath(filename).suffix.lower() == ".png"
        and content.startswith(PNG_HEADER)
        and content.endswith(PNG_END)
    ):
        return None

    return scan_text(content.decode("utf-8"), filename)


def scan_file(file_path):
    file_path = Path(file_path)

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    fd = os.open(file_path, flags)

    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise ValueError("Not a regular file.")

        if info.st_size > MAX_FILE_SIZE:
            raise ValueError("File size limit exceeded.")

        data = file.read(MAX_FILE_SIZE + 1)

    if len(data) > MAX_FILE_SIZE:
        raise ValueError("File size limit exceeded.")

    text = data.decode("utf-8")

    return scan_text(text, file_path)


def scan_project(folder):
    files = discover_files(folder)
    scanned_files = []
    findings = []

    for file_path in files:
        try:
            file_findings = scan_file(file_path)
            findings.extend(file_findings)
            scanned_files.append(file_path)

        except (OSError, UnicodeError, ValueError) as error:
            warnings.warn(
                f"File skipped: {type(error).__name__}",
                RuntimeWarning
            )

    return scanned_files, findings


if __name__ == "__main__":
    files, findings = scan_project("demo")

    print("SecretShield AI - Security Scanner")
    print("-" * 40)

    for finding in findings:
        print("Potential secret detected!")
        print(f"File: {finding['file']}")
        print(f"Line: {finding['line']}")
        print(f"Type: {finding['type']}")
        print(f"Method: {finding['method']}")
        print(f"Entropy: {finding['entropy']}")
        print(f"Value: {finding['value']}")
        print("-" * 40)

    print(f"Total files scanned: {len(files)}")
    print(f"Total potential secrets found: {len(findings)}")
