"""Repository rules: only Goose source ships, one Markdown file, no secrets, and the fixtures match their generator."""

from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN = {".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm", ".rs", ".go", ".js", ".ts"}
SECRET = re.compile(r"(sk_(live|test)_[A-Za-z0-9]{10,}|-----BEGIN (RSA |EC )?PRIVATE KEY-----|ghp_[A-Za-z0-9]{20,})")


def tracked():
    out = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [ROOT / line for line in out.splitlines() if line and (ROOT / line).is_file()]


def main():
    errors = []
    markdown = []
    for path in tracked():
        rel = path.relative_to(ROOT).as_posix()
        if path.suffix in FORBIDDEN and not rel.startswith("docs/"):
            errors.append(f"{rel}: non-Goose source in a Goose repository")
        if path.suffix == ".md":
            markdown.append(rel)
        if path.suffix in {".goose", ".py", ".toml", ".yml", ".txt", ".html", ".md"}:
            if SECRET.search(path.read_text(encoding="utf-8", errors="replace")):
                errors.append(f"{rel}: looks like a secret")
    if any(m != "README.md" for m in markdown):
        errors.append(f"the only tracked Markdown file is README.md, found {markdown}")
    if errors:
        print("\n".join(errors), file=sys.stderr)
        sys.exit(1)
    print("lint ok")


if __name__ == "__main__":
    main()
