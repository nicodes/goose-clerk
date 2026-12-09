"""Run the Goose test programs in tests/ (those with a `fn main(`)."""

from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    group = sys.argv[1] if len(sys.argv) > 1 else "unit"
    if group != "unit":
        raise SystemExit(f"unknown test group {group}")
    files = [f for f in sorted((ROOT / "tests").glob("*.goose")) if "fn main(" in f.read_text(encoding="utf-8")]
    for test in files:
        print(f"== {test.relative_to(ROOT).as_posix()}", flush=True)
        subprocess.run(["goose", "run", "--offline", "--debug", str(test)], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
