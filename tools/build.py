"""Type-check the library and build and run a native smoke program (needs a C compiler)."""

from pathlib import Path
import os
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS = ROOT / ".artifacts"
EXE = ".exe" if os.name == "nt" else ""


def main():
    ARTIFACTS.mkdir(exist_ok=True)
    subprocess.run(["goose", "check", "--offline", "tests/smoke.goose"], cwd=ROOT, check=True)
    with tempfile.TemporaryDirectory(prefix="goose-clerk-build-", dir=ARTIFACTS) as scratch:
        for name, expect in (("smoke", "smoke ok"), ("verify", "verify: ok"), ("flow", "flow: ok")):
            exe = Path(scratch) / f"{name}{EXE}"
            subprocess.run(["goose", "build", "--offline", f"tests/{name}.goose", "-o", str(exe)], cwd=ROOT, check=True)
            out = subprocess.run([str(exe)], cwd=scratch, check=True, capture_output=True, text=True, timeout=120).stdout
            if expect not in out:
                raise AssertionError(f"native {name} program did not report success:\n{out}")
    print("Built and verified goose-clerk")


if __name__ == "__main__":
    main()
