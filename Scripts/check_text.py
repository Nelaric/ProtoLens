#!/usr/bin/env python3
# Copyright (c) 2026 Nelaric Contributors
"""Check the repository's UTF-8 and newline rules without rewriting files."""

from __future__ import annotations

import codecs
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEADER_SUFFIXES = {".h", ".hpp", ".hh", ".hxx", ".cppm"}
CPP_SUFFIXES = HEADER_SUFFIXES | {".cpp", ".cc", ".cxx"}
BOM_SUFFIXES = CPP_SUFFIXES | {".md"}
PLAIN_SUFFIXES = {".json", ".yml", ".yaml", ".py", ".sh", ".toml", ".txt"}
PLAIN_NAMES = {".gitattributes", ".gitignore", ".editorconfig", ".clang-format", "Doxyfile", "mcpp.lock"}


def repository_files() -> list[Path]:
    """Include untracked work while leaving ignored builds and dependency caches alone."""
    files = subprocess.check_output(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT)
    paths = (ROOT / name.decode("utf-8") for name in files.split(b"\0") if name)
    return [
        path
        for path in paths
        if "ThirdParty" not in path.relative_to(ROOT).parts and not path.is_symlink() and path.is_file()
    ]


def cpp_files() -> list[Path]:
    return [path for path in repository_files() if path.suffix.lower() in CPP_SUFFIXES]


def text_issues(path: Path) -> list[str]:
    suffix = path.suffix.lower()
    expect_bom = suffix in BOM_SUFFIXES
    if not expect_bom and suffix not in PLAIN_SUFFIXES and path.name not in PLAIN_NAMES:
        return []

    data = path.read_bytes()
    issues = []
    if data.startswith(codecs.BOM_UTF8) != expect_bom:
        issues.append("expected UTF-8 BOM" if expect_bom else "expected no BOM")
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        issues.append("invalid UTF-8")
    if b"\r" in data:
        issues.append("expected LF only")
    return issues


def main() -> int:
    files = repository_files()
    errors = [f"{path.relative_to(ROOT).as_posix()}: {issue}" for path in files for issue in text_issues(path)]
    for error in errors:
        print(error, file=sys.stderr)
    print(f"Checked text conventions in {len(files)} repository files. Found {len(errors)} issue(s).")
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
