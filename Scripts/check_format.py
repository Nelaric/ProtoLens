#!/usr/bin/env python3
# Copyright (c) 2026 Nelaric Contributors
"""Check C++ and Python formatting with pinned tools."""

from __future__ import annotations

import shutil
import subprocess
import sys

from check_text import ROOT, cpp_files


def main() -> int:
    cpp = cpp_files()
    failed = False

    if cpp:
        if not shutil.which("clang-format"):
            print("clang-format is required for C++ files (pin: 18.1.8).", file=sys.stderr)
            return 1
        version = subprocess.run(["clang-format", "--version"], capture_output=True, text=True, check=True).stdout
        if "18.1.8" not in version:
            print(f"Expected clang-format 18.1.8, found {version.strip()}", file=sys.stderr)
            return 1
        # Batch paths to stay within the Windows CreateProcess command-line limit.
        for offset in range(0, len(cpp), 100):
            batch = cpp[offset : offset + 100]
            result = subprocess.run(["clang-format", "--dry-run", "--Werror", *map(str, batch)], cwd=ROOT)
            failed |= result.returncode != 0
    else:
        print("No C++ files yet; clang-format check has no targets.")

    ruff = shutil.which("ruff")
    if not ruff:
        print("Ruff is required for Python files. See ruff.toml for the pinned version.", file=sys.stderr)
        return 1
    result = subprocess.run([ruff, "format", "--check", "--config", "ruff.toml", "."], cwd=ROOT)
    failed |= result.returncode != 0

    print(f"Checked {len(cpp)} C++ files.")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
