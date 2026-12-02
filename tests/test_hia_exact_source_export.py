#!/usr/bin/env python3
"""Actual Git object transport controls; no runtime qualification is claimed."""
from pathlib import Path
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts/export_hia_exact_source.py"
ENV = {**os.environ, "GIT_AUTHOR_NAME": "source-transport-fixture",
       "GIT_AUTHOR_EMAIL": "source-transport-fixture@example.invalid",
       "GIT_COMMITTER_NAME": "source-transport-fixture",
       "GIT_COMMITTER_EMAIL": "source-transport-fixture@example.invalid",
       "GIT_AUTHOR_DATE": "2001-01-01T00:00:00+00:00", "GIT_COMMITTER_DATE": "2001-01-01T00:00:00+00:00",
       "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1"}


def git(path, *args, raw=None):
    return subprocess.check_output(["git", "-C", str(path), *args], input=raw,
                                   env=ENV, stderr=subprocess.PIPE, timeout=10)


def fixture(path, symlink=False):
    path.mkdir()
    git(path, "init", ".")
    old_blob = git(path, "hash-object", "-w", "--stdin", raw=b"not-current-history\n").decode().strip()
    old_tree = git(path, "mktree", raw=f"100644 blob {old_blob}\told.txt\n".encode()).decode().strip()
    parent = git(path, "commit-tree", old_tree, "-m", "historical fixture only").decode().strip()
    data = git(path, "hash-object", "-w", "--stdin", raw=b"full source bytes\x00\xff\n").decode().strip()
    executable = git(path, "hash-object", "-w", "--stdin", raw=b"#!/bin/sh\nexit 0\n").decode().strip()
    entries = f"100644 blob {data}\ta.dat\n100644 blob {data}\tb.dat\n100755 blob {executable}\ttool.sh\n"
    if symlink:
        link = git(path, "hash-object", "-w", "--stdin", raw=b"a.dat").decode().strip()
        entries += f"120000 blob {link}\tlink\n"
    tree = git(path, "mktree", raw=entries.encode()).decode().strip()
    head = git(path, "commit-tree", tree, "-p", parent, "-m", "current source fixture").decode().strip()
    git(path, "checkout", "--detach", head)
    return head, tree, parent, old_blob


class ExactSourceExportTests(unittest.TestCase):
    def run_export(self, source, output, head, tree, paths=3, blobs=2):
        process = subprocess.run([sys.executable, "-I", "-B", str(SCRIPT), "--source", str(source),
                                  "--output", str(output), "--expected-head", head, "--expected-tree", tree,
                                  "--expected-path-count", str(paths), "--expected-blob-count", str(blobs)],
                                 capture_output=True, timeout=30, env=ENV)
        report = json.loads((output / "report.json").read_bytes())
        self.assertEqual(report["qualification_inherited"], False)
        self.assertEqual(report["runtime_or_compiler_executed"], False)
        self.assertEqual(report["whole_release_qualified"], False)
        return process, report

    def test_current_objects_complete_and_parent_history_absent(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            head, tree, parent, old_blob = fixture(root / "source")
            process, report = self.run_export(root / "source", root / "export", head, tree)
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
            self.assertEqual(report["status"], "COMPLETE_CURRENT_SOURCE_BYTES_EXPORTED")
            self.assertEqual(report["complete_paths"], 3)
            self.assertEqual(report["distinct_blobs"], 2)
            self.assertEqual(report["commits"], 1)
            self.assertTrue(report["independently_imported_and_fully_read"])
            objects = json.loads((root / "export/source-objects.json").read_bytes())["objects"]
            self.assertNotIn(parent, objects)
            self.assertNotIn(old_blob, objects)
            self.assertEqual(len(objects), 4)
            paths = json.loads((root / "export/source-files.json").read_bytes())["files"]
            self.assertEqual(paths["tool.sh"]["mode"], 0o755)
            self.assertEqual(paths["a.dat"]["git_blob"], paths["b.dat"]["git_blob"])
            self.assertEqual(paths["a.dat"]["sha256"], hashlib.sha256((root / "source/a.dat").read_bytes()).hexdigest())
            self.assertFalse(git(root / "source", "status", "--porcelain", "--untracked-files=all"))

    def test_wrong_complete_blob_domain_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            head, tree, _, _ = fixture(root / "source")
            process, report = self.run_export(root / "source", root / "export", head, tree, blobs=1)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(report["status"], "HOLD")
            self.assertIn("blob count", report["error"]["message"])

    def test_tracked_symlink_is_not_exported_as_source_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            head, tree, _, _ = fixture(root / "source", symlink=True)
            process, report = self.run_export(root / "source", root / "export", head, tree, paths=4, blobs=3)
            self.assertNotEqual(process.returncode, 0)
            self.assertEqual(report["status"], "HOLD")
            self.assertIn("symlink", report["error"]["message"])


if __name__ == "__main__":
    unittest.main()
