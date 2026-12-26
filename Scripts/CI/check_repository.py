# Copyright (c) 2026 Nelaric Contributors
"""Run repository checks that require the exact source checkout or PR candidate."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from check_text import CPP_SUFFIXES, ROOT, repository_files

STYLE = {
    "//": CPP_SUFFIXES,
    "<!--": {".md"},
    "#": {".py", ".sh", ".yml", ".yaml", ".toml"},
}
NAMES = {"Doxyfile", ".editorconfig", ".gitattributes", ".gitignore", ".clang-format"}


def validate_copyright(base: str | None = None):
    """Apply the notice rule to PR changes, or to the full tree for a standalone run."""
    paths = repository_files()
    if base:
        revision = subprocess.check_output(
            ["git", "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"], cwd=ROOT, text=True
        ).strip()
        changed = subprocess.check_output(
            ["git", "diff", "--name-only", "--diff-filter=ACMRT", "-z", revision, "--"], cwd=ROOT
        )
        names = {ROOT / name.decode("utf-8") for name in changed.split(b"\0") if name}
        paths = [path for path in paths if path in names]
    failures = []
    checked = 0
    for path in paths:
        marker = next((prefix for prefix, suffixes in STYLE.items() if path.suffix.lower() in suffixes), None)
        if path.name in NAMES:
            marker = "#"
        if not marker:
            continue
        checked += 1
        lines = path.read_text(encoding="utf-8-sig").splitlines()
        if lines and lines[0].startswith("#!"):
            lines = lines[1:]
        ending = " -->" if marker == "<!--" else ""
        expected = rf"{re.escape(marker)} Copyright \(c\) [0-9]{{4}} Nelaric Contributors{ending}"
        if not lines or not re.fullmatch(expected, lines[0]):
            failures.append(path.relative_to(ROOT).as_posix())
    if failures:
        raise ValueError("Missing or misplaced Nelaric copyright notice:\n" + "\n".join(failures))
    print(f"Checked copyright notices on {checked} files.")


def validate_configuration():
    checked = 0
    for path in repository_files():
        if path.suffix.lower() not in {".json", ".toml"} and path.name != "mcpp.lock":
            continue
        try:
            parse = json.loads if path.suffix.lower() == ".json" else tomllib.loads
            parse(path.read_text(encoding="utf-8-sig"))
        except ValueError as error:
            raise ValueError(f"{path.relative_to(ROOT).as_posix()}: {error}") from error
        checked += 1
    print(f"Validated {checked} repository configuration files.")


def validate_python():
    checked = 0
    for path in repository_files():
        if path.suffix.lower() == ".py":
            compile(path.read_bytes(), path.relative_to(ROOT).as_posix(), "exec")
            checked += 1
    print(f"Validated Python syntax in {checked} source files.")


if __name__ == "__main__":
    try:
        match sys.argv[1:]:
            case ["copyright", *base] if len(base) <= 1:
                validate_copyright(*base)
            case ["configuration"]:
                validate_configuration()
            case ["python"]:
                validate_python()
            case _:
                sys.exit("Usage: check_repository.py {copyright [base-commit] | configuration | python}")
    except (OSError, ValueError, SyntaxError, subprocess.SubprocessError) as error:
        sys.exit(str(error))
