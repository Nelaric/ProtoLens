# Copyright (c) 2026 Nelaric Contributors
"""Cover ProtoLens text conventions and PR validation without calling GitHub."""

import codecs
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_git_naming import validate, verify_candidate
from check_text import text_issues


class TextTests(unittest.TestCase):
    def test_cpp_and_markdown_require_bom_and_lf(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("Header.h", "Module.cppm", "Source.cpp", "README.md"):
                with self.subTest(name=name):
                    path = Path(directory, name)
                    path.write_bytes(codecs.BOM_UTF8 + b"text\n")
                    self.assertEqual(text_issues(path), [])
                    path.write_bytes(b"text\r\n")
                    self.assertEqual(text_issues(path), ["expected UTF-8 BOM", "expected LF only"])

    def test_tools_use_plain_utf8(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("check.py", "setup.sh", "ci.yml", "mcpp.toml", "mcpp.lock"):
                with self.subTest(name=name):
                    path = Path(directory, name)
                    path.write_bytes(b"text\n")
                    self.assertEqual(text_issues(path), [])
                    path.write_bytes(codecs.BOM_UTF8 + b"\xff\n")
                    self.assertEqual(text_issues(path), ["expected no BOM", "invalid UTF-8"])


class PullRequestTests(unittest.TestCase):
    def test_sync_subject_requires_a_merge_into_the_source_branch(self):
        title = "ci: check source formatting"
        branch = "ci/check-format"
        subjects = [title, f"Merge branch 'main' into {branch}"]
        self.assertEqual(validate(title, branch, subjects, parent_counts=[1, 2]), [])
        self.assertTrue(validate(title, branch, subjects, parent_counts=[1, 1]))
        self.assertTrue(validate(title, "ci/other", subjects, parent_counts=[1, 2]))

    def test_pr_must_match_event_and_checked_out_merge(self):
        pr = {
            "state": "open",
            "merge_commit_sha": "merge",
            "base": {"sha": "base", "ref": "main"},
            "head": {"sha": "head"},
        }
        with tempfile.TemporaryDirectory() as directory:
            event = Path(directory, "event.json")
            event.write_text(json.dumps({"pull_request": pr}), encoding="utf-8")
            with (
                patch.dict(os.environ, GITHUB_EVENT_PATH=str(event), GITHUB_SHA="merge"),
                patch("check_git_naming.subprocess.check_output", return_value="merge base head") as checkout,
            ):
                verify_candidate(pr)
                with self.assertRaises(ValueError):
                    verify_candidate({**pr, "head": {"sha": "new"}})
                checkout.return_value = "merge head base"
                with self.assertRaises(ValueError):
                    verify_candidate(pr)


if __name__ == "__main__":
    unittest.main()
