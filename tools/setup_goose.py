"""Build Goose from its release tag where no release binary exists (Linux arm64), then fetch the packages the tests declare.

Every other platform gets Goose from Mise's pinned release asset, so only the fetch runs there. The fetch is the one network step:
after it every Goose command runs with --offline.
"""

from pathlib import Path
import os
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
TAG = "v2026.6"
SOURCE = ROOT / ".artifacts" / "goose-src"
BUILD = ROOT / ".artifacts" / "goose-build"


def needs_source_build():
    return sys.platform.startswith("linux") and platform.machine().lower() in ("aarch64", "arm64")


def run(*args, **kwargs):
    subprocess.run([str(a) for a in args], check=True, **kwargs)


def main():
    if not needs_source_build():
        print("Goose comes from the pinned release; nothing to build.")
        run("goose", "fetch", ROOT / "tests" / "smoke.goose", cwd=ROOT)
        return
    goose = BUILD / "goose"
    if not SOURCE.exists():
        run("git", "clone", "--depth", "1", "--branch", TAG, "https://github.com/aardappel/goose", SOURCE)
    if goose.exists():
        print(f"Goose already built at {goose}")
    else:
        run("cmake", "-S", SOURCE, "-B", BUILD, "-DCMAKE_BUILD_TYPE=Release")
        run("cmake", "--build", BUILD, "--config", "Release", "-j", str(os.cpu_count() or 2))
    # The compiler finds its standard library and TinyCC headers in directories beside the executable.
    for name in ("stdlib", "tcclib"):
        if (SOURCE / name).exists() and not (BUILD / name).exists():
            shutil.copytree(SOURCE / name, BUILD / name)
    run(goose, "--version")
    run(goose, "fetch", ROOT / "tests" / "smoke.goose", cwd=ROOT)


if __name__ == "__main__":
    main()
