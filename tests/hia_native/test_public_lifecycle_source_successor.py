#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete current source/reference admission, including physical refusals."""
from pathlib import Path
import copy
import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest

ROOT = Path(os.environ.get("HIA_RUNTIME_REPO", Path(__file__).resolve().parents[2]))
sys.path.insert(0, str(ROOT / "scripts"))
import public_lifecycle_source_successor as current
import public_lifecycle_reference_source as reference


class PublicLifecycleSourceSuccessorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.graph = "native/public_lifecycle_graph.json"
        current.validate(ROOT, (ROOT / cls.graph).read_bytes())
        reference.validate(ROOT)
        cls.names = current.required_sources(ROOT) | reference.required_sources(ROOT) | {cls.graph}
        cls.current_relation = json.loads((ROOT / current.RELATION).read_bytes())
        cls.reference_relation = json.loads((ROOT / reference.RELATION).read_bytes())

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-public-source-controls-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in sorted(self.names):
            destination = self.root / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, destination)

    def admit(self):
        return (current.validate(self.root, (self.root / self.graph).read_bytes()),
                reference.validate(self.root))

    def test_complete_source_maps_and_original_function_domain(self):
        graph, original = self.admit()
        self.assertEqual(graph["source_endpoints"], 8)
        self.assertEqual(original["target_files"], 42)
        self.assertEqual(original["original_function_blocks"], 315)
        self.assertEqual(original["locked_packages"], 140)
        self.assertEqual(self.current_relation["scope"], {
            "fresh_cold_qualified": False, "whole_runtime_replaced": False,
            "production_activated": False})
        self.assertEqual(self.reference_relation["scope"], {
            "async_cancellation_qualified": False, "whole_runtime_replaced": False,
            "production_activated": False})

    def test_every_complete_input_refuses_byte_and_mode_drift(self):
        for name in sorted(self.names):
            path = self.root / name
            original = path.read_bytes()
            mode = path.stat().st_mode & 0o777
            with self.subTest(path=name, mutation="bytes"):
                try:
                    path.write_bytes(original + b"\x00")
                    with self.assertRaises((ValueError, OSError)):
                        self.admit()
                finally:
                    path.write_bytes(original)
                    path.chmod(mode)
            with self.subTest(path=name, mutation="mode"):
                try:
                    path.chmod(mode ^ 0o100)
                    with self.assertRaises((ValueError, OSError)):
                        self.admit()
                finally:
                    path.chmod(mode)
        self.admit()

    def test_predecessor_mixed_with_current_and_symlinks_are_refused(self):
        rows = [row for row in self.current_relation["sources"] if row["kind"] == "packer"]
        rows += [self.current_relation["current_graph"] | {
            "predecessor": self.current_relation["predecessor_graph"]}]
        rows += [self.reference_relation["current"] | {
            "predecessor": self.reference_relation["predecessor"]}]
        for row in rows:
            path = self.root / row["path"]
            raw = path.read_bytes()
            before = (self.root / row["predecessor"]["path"]).read_bytes()
            self.assertNotEqual(raw, before)
            with self.subTest(path=row["path"], mutation="complete-predecessor"):
                try:
                    path.write_bytes(before)
                    with self.assertRaises((ValueError, OSError)):
                        self.admit()
                finally:
                    path.write_bytes(raw)
            with self.subTest(path=row["path"], mutation="file-symlink"):
                saved = path.with_name(path.name + ".held")
                path.rename(saved)
                try:
                    path.symlink_to(saved.name)
                    with self.assertRaises((ValueError, OSError)):
                        self.admit()
                finally:
                    path.unlink()
                    saved.rename(path)
        folder = self.root / "native"
        held = self.root / "held-native"
        folder.rename(held)
        try:
            folder.symlink_to(held.name, target_is_directory=True)
            with self.assertRaises((ValueError, OSError)):
                self.admit()
        finally:
            folder.unlink()
            held.rename(folder)
        self.admit()

    def test_rehashed_omitted_unknown_and_rebound_maps_are_refused(self):
        cases = (
            (current.RELATION, lambda value: value["graph_changes"].pop()),
            (current.RELATION, lambda value: value["sources"].pop()),
            (current.RELATION, lambda value: value.update(unreviewed={"qualification": "PASS"})),
            (reference.RELATION, lambda value: value["source_map"].pop()),
            (reference.RELATION, lambda value: value["source_map"][0].update(
                path=value["source_map"][1]["path"])),
            (reference.RELATION, lambda value: value.update(authority_commit="0" * 40)),
        )
        for number, (name, change) in enumerate(cases):
            path = self.root / name
            raw = path.read_bytes()
            value = json.loads(raw)
            change(value)
            replacement = current.encoded(value)
            self.assertNotEqual(hashlib.sha256(raw).digest(), hashlib.sha256(replacement).digest())
            with self.subTest(case=number, path=name):
                try:
                    path.write_bytes(replacement)
                    with self.assertRaises((ValueError, OSError)):
                        self.admit()
                finally:
                    path.write_bytes(raw)
        self.admit()


if __name__ == "__main__":
    unittest.main(verbosity=2)
