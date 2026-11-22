#!/usr/bin/env python3
"""Run meaningful local tests with all project modules on the import path."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tests", nargs="*", help="Optional unittest names")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    env = os.environ.copy()
    paths = [str(root / name) for name in ("src", "remote", "tests")]
    if env.get("PYTHONPATH"):
        paths.append(env["PYTHONPATH"])
    env["PYTHONPATH"] = os.pathsep.join(paths)
    # Remote probes call python3 on the VPS. For local fixtures, use this same
    # interpreter rather than macOS's older system Python / SSL implementation.
    command = [sys.executable, "-B", "-m", "unittest"]
    command += ["-v", *args.tests] if args.tests else ["discover", "-s", "tests", "-p", "test_*.py", "-v"]
    with tempfile.TemporaryDirectory(prefix="vpn-cascade-test-python-") as temporary:
        (Path(temporary) / "python3").symlink_to(sys.executable)
        env["PATH"] = temporary + os.pathsep + env.get("PATH", "")
        return subprocess.call(command, cwd=root, env=env)


if __name__ == "__main__":
    raise SystemExit(main())
