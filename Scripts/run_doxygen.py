#!/usr/bin/env python3
# Copyright (c) 2026 Nelaric Contributors
"""Build API docs for the same source headers as the public documentation check."""

from __future__ import annotations

import subprocess
import sys

from check_public_docs import public_headers
from check_text import ROOT


def main() -> int:
    headers = public_headers()
    if not headers:
        print("No ProtoLens interfaces found.", file=sys.stderr)
        return 1
    (ROOT / ".tools").mkdir(exist_ok=True)
    config = (ROOT / "Doxyfile").read_text(encoding="utf-8")
    for header in headers:
        config += f'INPUT += "{header.relative_to(ROOT).as_posix()}"\n'
    try:
        result = subprocess.run(["doxygen", "-"], input=config, text=True, encoding="utf-8", cwd=ROOT, check=False)
    except FileNotFoundError:
        print("Doxygen is required (pin: 1.18.0).", file=sys.stderr)
        return 1
    if result.returncode == 0:
        print(f"Built API docs from {len(headers)} source interfaces.")
    return result.returncode


if __name__ == "__main__":
    raise SystemExit(main())
