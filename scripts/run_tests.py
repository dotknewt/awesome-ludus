#!/usr/bin/env python3
"""Run repository-wide and per-blueprint unittest suites."""

from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]


def suite_directories():
    yield ROOT / "tests"
    yield from sorted(
        path for path in (ROOT / "blueprints").glob("*/tests") if path.is_dir()
    )


def run_suite(directory):
    label = directory.relative_to(ROOT).as_posix()
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            label,
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    status = "PASS" if result.returncode == 0 else "FAIL"
    print(f"{status} {label}")
    output = result.stdout + result.stderr
    if output:
        print(output, end="" if output.endswith("\n") else "\n")
    return result.returncode


def main():
    failures = 0
    for directory in suite_directories():
        failures |= run_suite(directory)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
