#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Check the original ancestry author against complete and missing Git parents."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[2]
AUTHOR = "scripts/generate_hia_product_ancestry.py"
DRIVER = "tests/hia_scalar_call_mcp_integration.py"
CAPSULE = "config/hia-product-ancestry.json"
PAIR = "config/hia-source-pair.json"


class ProductAncestryCheckoutTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory(prefix="hia-parent-checkout-")
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name).resolve()
        self.environment = {
            key: value for key, value in os.environ.items()
            if not key.startswith("GIT_")
        }
        self.environment.update(
            GIT_CONFIG_GLOBAL=os.devnull,
            GIT_CONFIG_SYSTEM=os.devnull,
            GIT_TERMINAL_PROMPT="0",
            GIT_NO_LAZY_FETCH="1",
            GIT_NO_REPLACE_OBJECTS="1",
        )
        self.inputs = {name: (ROOT / name).read_bytes()
                       for name in (AUTHOR, DRIVER, CAPSULE, PAIR)}
        for name, raw in self.inputs.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
        self.git("init", "--quiet", "--initial-branch=fixture")
        self.seed = json.loads(self.inputs[CAPSULE])
        # Validate that the selected fixture carries actual retained raw bytes.
        first = self.seed["commits"][0]
        raw = base64.b64decode(first["raw_commit_base64"], validate=True)
        self.assertEqual(len(raw), first["bytes"])
        self.assertEqual(hashlib.sha256(raw).hexdigest(), first["sha256"])
        self.assertEqual(self.git("hash-object", "-t", "commit", "--stdin",
                                  request=raw).strip().decode(),
                         self.seed["anchor_commit"])

    def git(self, *args, request=None):
        result = subprocess.run(
            ["git", "--no-replace-objects", "-C", str(self.root), *args],
            input=request, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=self.environment, timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return result.stdout

    def prefix(self, *, count, present):
        tree = self.git("hash-object", "-w", "-t", "tree", "--stdin",
                        request=b"").strip().decode()
        parent = self.seed["anchor_commit"]
        records = []
        for index in range(count):
            raw = (
                f"tree {tree}\nparent {parent}\n"
                "author Checkout fixture <fixture@example.invalid> 1700000000 +0000\n"
                "committer Checkout fixture <fixture@example.invalid> 1700000000 +0000\n"
                f"\nSynthetic parent prefix {index}\n"
            ).encode()
            oid = self.git("hash-object", "-t", "commit", "--stdin",
                           request=raw).strip().decode()
            records.append((oid, raw))
            parent = oid
        for oid, raw in records[-present:]:
            self.assertEqual(self.git("hash-object", "-w", "-t", "commit", "--stdin",
                                      request=raw).strip().decode(), oid)
        self.git("update-ref", "refs/heads/fixture", parent)
        self.head = parent

    def object_bytes(self):
        directory = self.root / ".git/objects"
        return {path.relative_to(directory).as_posix(): path.read_bytes()
                for path in directory.rglob("*") if path.is_file()}

    def run_author(self, mode):
        before = self.object_bytes()
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(self.root / AUTHOR),
             "--runtime-source", str(self.root), mode],
            cwd=self.root, env=self.environment,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25,
        )
        self.assertEqual(self.object_bytes(), before)
        self.assertEqual(self.git("rev-parse", "HEAD").strip().decode(), self.head)
        self.assertFalse((self.root / ".git/shallow").exists())
        for path in (AUTHOR, DRIVER, PAIR):
            self.assertEqual((self.root / path).read_bytes(), self.inputs[path])
        return result

    def test_missing_parent_prefix_is_refused_without_changing_the_seed(self):
        # A depth-three checkout can expose the new HEAD while omitting the
        # intervening objects needed to reach an older, verified capsule.
        self.prefix(count=5, present=3)
        result = self.run_author("--write")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"no local raw parent path reaches the verified seed",
                      result.stderr)
        self.assertEqual((self.root / CAPSULE).read_bytes(), self.inputs[CAPSULE])

    def test_complete_parent_prefix_runs_the_unmodified_author_and_check(self):
        self.prefix(count=9, present=9)
        result = self.run_author("--write")
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "CURRENT")
        self.assertTrue(report["changed"])
        self.assertFalse(report["git_objects_written"])
        self.assertFalse(report["network_fetches"])
        document = json.loads((self.root / CAPSULE).read_bytes())
        self.assertEqual(document["anchor_commit"], self.head)
        self.assertEqual(document["required_ancestor"], self.seed["required_ancestor"])
        self.assertEqual(len(document["commits"]), len(self.seed["commits"]) + 9)
        for mode in ("--check", "--write"):
            checked = self.run_author(mode)
            self.assertEqual(checked.returncode, 0, checked.stderr.decode())
            self.assertFalse(json.loads(checked.stdout)["changed"])

    def test_generator_checkout_supplies_history_without_changing_owner_limits(self):
        workflow = yaml.safe_load((ROOT / ".github/workflows/hia-cloud-source-pair.yml")
                                  .read_bytes())
        generate = workflow["jobs"]["generate"]
        checkout = generate["steps"][0]["with"]
        self.assertEqual(checkout["ref"], "${{ github.sha }}")
        self.assertEqual(checkout["path"], "runtime")
        self.assertEqual(checkout["fetch-depth"], 0)
        self.assertIs(checkout["persist-credentials"], False)
        self.assertEqual(generate["timeout-minutes"], 15)
        self.assertEqual(workflow["jobs"]["source-pair-identity"]["steps"][0]
                         ["with"]["fetch-depth"], 3)


if __name__ == "__main__":
    unittest.main()
