import os
from pathlib import Path

SUPPORTED_EXTENSIONS = {
    ".py", ".js", ".ts", ".json",
    ".yaml", ".yml", ".txt", ".html"
}

EXCLUDED_DIRECTORIES = {
    ".venv", "venv", ".git",
    "node_modules", "__pycache__",
    "dist", ".vercel", "build",
    ".cache", ".pytest_cache"
}

MAX_FILE_SIZE = 1024 * 1024
MAX_FILES = 1000


def discover_files(folder):
    files = []
    folder = Path(folder)

    if folder.is_symlink():
        raise ValueError("Symbolic-link folders are not allowed.")

    if not folder.is_dir():
        raise ValueError("Invalid project folder.")

    for root, directories, filenames in os.walk(
        folder, followlinks=False
    ):
        directories[:] = sorted(
            name for name in directories
            if name not in EXCLUDED_DIRECTORIES
            and not (Path(root) / name).is_symlink()
        )

        for filename in sorted(filenames):
            path = Path(root) / filename

            if filename == ".env" or filename.startswith(".env."):
                continue

            if path.is_symlink():
                continue

            if path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue

            try:
                if not path.is_file():
                    continue

                if path.stat().st_size > MAX_FILE_SIZE:
                    continue

            except OSError:
                continue

            if len(files) >= MAX_FILES:
                raise ValueError(
                    "File limit exceeded. Select a smaller project."
                )

            files.append(path)

    return sorted(files)


if __name__ == "__main__":
    files = discover_files("demo")

    print("Discovered files:")
    print("-" * 40)

    for file in files:
        print(file)

    print(f"\nTotal supported files: {len(files)}")
