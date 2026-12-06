#!/usr/bin/env python3
"""Exercise Worker source selection against real local Git commit objects."""
import copy
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


_SPEC = importlib.util.spec_from_file_location(
    "original_roots", Path(__file__).with_name("hia_admission_original_roots.py"))
ROOTS = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(ROOTS)


class SourceSelection(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.env = {key: value for key, value in os.environ.items()
                    if not key.startswith("GIT_")}
        self.env["GIT_CONFIG_NOSYSTEM"] = "1"
        self.env["GIT_CONFIG_GLOBAL"] = os.devnull
        self.git("init", "--quiet", "--object-format=sha1")
        (self.root / "docs").mkdir()
        self.catalog = b'{"tools": []}\n'
        self.catalog_path = self.root / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json"
        self.catalog_path.write_bytes(self.catalog)
        self.git("add", "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        self.parent_tree = self.git("write-tree").decode().strip()
        self.parent = self.commit(self.parent_tree, [], "source")
        (self.root / "derived-image").write_bytes(b"derived component input\n")
        self.git("add", "derived-image")
        self.tree = self.git("write-tree").decode().strip()
        self.child = self.commit(self.tree, [self.parent], "distribution")
        self.checkout(self.child)
        digest = sha256(self.catalog).hexdigest()
        self.admission = {"schema": "hepta.runtime.common-native-tuple-admission.v1",
                          "status": "ADMITTED", "runtime_catalog_sha256": digest,
                          "selection": {"classification": "current_candidate",
                              "hepta_source": {"commit": self.parent, "tree": self.parent_tree,
                                               "catalog_sha256": digest},
                              "bootstrap_distribution": {"commit": self.child, "tree": self.tree,
                                                         "parent": self.parent}}}

    def git(self, *args, data=None):
        return subprocess.check_output(["/usr/bin/git", "-C", str(self.root), *args],
                                       input=data, env=self.env, stderr=subprocess.PIPE)

    def commit(self, tree, parents, label):
        raw = ("tree " + tree + "\n" + "".join("parent " + p + "\n" for p in parents)
               + "author Source Selection Test <fixture@example.invalid> 1 +0000\n"
               + "committer Source Selection Test <fixture@example.invalid> 1 +0000\n\n"
               + label + "\n").encode("ascii")
        return self.git("hash-object", "-w", "-t", "commit", "--stdin", data=raw).decode().strip()

    def checkout(self, commit):
        self.git("update-ref", "HEAD", commit)
        self.git("read-tree", "--reset", "-u", commit)

    def admit(self, role="bootstrap_distribution", value=None):
        return ROOTS.admit_component_source(self.root, value or self.admission, role)

    def rebind(self, commit, tree=None):
        self.checkout(commit)
        self.admission["selection"]["bootstrap_distribution"]["commit"] = commit
        if tree is not None:
            self.admission["selection"]["bootstrap_distribution"]["tree"] = tree

    def test_distribution_binds_real_child_parent_tree_and_catalog(self):
        before, relation = self.admit()
        self.assertEqual(before, {"commit": self.child, "tree": self.tree, "tracked_status": ""})
        self.assertEqual(relation["source_parent"]["commit"], self.parent)
        raw = self.git("cat-file", "commit", self.child)
        self.assertEqual(relation["distribution_commit_object"], ROOTS.pin(raw))

    def test_original_source_role_remains_available(self):
        self.checkout(self.parent)
        before, relation = self.admit("hepta_source")
        self.assertEqual(before["commit"], self.parent)
        self.assertIsNone(relation)

    def test_distribution_does_not_silently_fall_back_to_source(self):
        self.checkout(self.parent)
        with self.assertRaises(ValueError):
            self.admit()

    def test_source_role_does_not_silently_select_distribution(self):
        with self.assertRaises(ValueError):
            self.admit("hepta_source")

    def test_wrong_child_tree_is_rejected(self):
        self.admission["selection"]["bootstrap_distribution"]["tree"] = self.parent_tree
        with self.assertRaises(ValueError):
            self.admit()

    def test_actual_extra_parent_is_rejected(self):
        unrelated = self.commit(self.parent_tree, [], "unrelated")
        self.rebind(self.commit(self.tree, [self.parent, unrelated], "merge"))
        with self.assertRaisesRegex(ValueError, "sole parent"):
            self.admit()

    def test_actual_wrong_parent_is_rejected(self):
        unrelated = self.commit(self.parent_tree, [], "unrelated")
        self.rebind(self.commit(self.tree, [unrelated], "wrong ancestry"))
        with self.assertRaisesRegex(ValueError, "sole parent"):
            self.admit()

    def test_parent_tree_pin_is_checked_against_real_parent_object(self):
        self.admission["selection"]["hepta_source"]["tree"] = self.tree
        with self.assertRaisesRegex(ValueError, "parent tree"):
            self.admit()

    def test_rehashed_child_catalog_cannot_change_source_contract(self):
        changed = b'{"tools": ["unreviewed"]}\n'
        self.catalog_path.write_bytes(changed)
        self.git("add", "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
        tree = self.git("write-tree").decode().strip()
        self.rebind(self.commit(tree, [self.parent], "changed catalog"), tree)
        digest = sha256(changed).hexdigest()
        self.admission["runtime_catalog_sha256"] = digest
        self.admission["selection"]["hepta_source"]["catalog_sha256"] = digest
        with self.assertRaisesRegex(ValueError, "catalog bytes"):
            self.admit()

    def test_dirty_checkout_is_rejected(self):
        (self.root / "derived-image").write_bytes(b"replaced\n")
        with self.assertRaisesRegex(ValueError, "source identity"):
            self.admit()

    def test_missing_distribution_and_noncurrent_selection_are_rejected(self):
        missing = copy.deepcopy(self.admission)
        missing["selection"]["bootstrap_distribution"] = None
        with self.assertRaises(ValueError):
            self.admit(value=missing)
        historical = copy.deepcopy(self.admission)
        historical["selection"]["classification"] = "historical_reference"
        with self.assertRaises(ValueError):
            self.admit(value=historical)


if __name__ == "__main__":
    unittest.main()
