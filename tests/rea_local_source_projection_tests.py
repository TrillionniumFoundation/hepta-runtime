#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Negative controls for the separate current REA source projection."""
from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "scripts/refresh_rea_local_source_projection.py"
SPEC = importlib.util.spec_from_file_location("rea_current_source_projection_tests", PATH)
AUTHOR = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(AUTHOR)


class CurrentSourceProjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.previous = json.loads((ROOT / AUTHOR.BASELINE).read_bytes())
        if len(cls.previous["tools"]) != 229:
            raise AssertionError("complete original frozen tool domain is required")

    def changed(self):
        value = deepcopy(self.previous)
        value["runtime"]["source_files"][0]["bytes"] += 1
        value["runtime"]["source_files"][0]["sha256"] = "a" * 64
        self.rehash(value)
        return value

    def rehash(self, value):
        rows = value["runtime"]["source_files"]
        value["runtime"]["source_manifest_sha256"] = hashlib.sha256(
            AUTHOR.canonical(rows)).hexdigest()

    def test_current_source_identity_change_preserves_all_frozen_rows(self):
        value = self.changed()
        rows = AUTHOR.source_only(self.previous, value)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["path"], self.previous["runtime"]["source_files"][0]["path"])
        self.assertEqual(AUTHOR.canonical(value["tools"]),
                         AUTHOR.canonical(self.previous["tools"]))
        self.assertEqual(value["summary"]["open_tools"], 229)
        self.assertEqual(value["summary"]["qualified_tools"], 0)
        self.assertEqual(len(value["runtime"]["source_files"]), 373)

    def test_tool_scope_gate_and_false_to_zero_changes_cannot_hide_in_refresh(self):
        for kind in ("qualification", "gate", "scope", "boolean", "tool"):
            with self.subTest(kind=kind):
                value = self.changed()
                row = value["tools"][0]
                if kind == "qualification":
                    row["qualification"]["status"] = "QUALIFIED"
                elif kind == "gate":
                    self.assertTrue(row["required_behavior_gates"])
                    row["required_behavior_gates"].pop()
                elif kind == "scope":
                    row["native_scope"] = "invented complete replacement"
                elif kind == "boolean":
                    self.assertIs(row["upstream_annotations"]["destructiveHint"], False)
                    row["upstream_annotations"]["destructiveHint"] = 0
                else:
                    value["tools"].pop()
                with self.assertRaisesRegex(ValueError, "changed a non-source field"):
                    AUTHOR.source_only(self.previous, value)

    def test_source_domain_omission_reordering_and_aliasing_are_refused(self):
        for kind in ("omit", "reorder", "alias", "extra"):
            with self.subTest(kind=kind):
                value = self.changed()
                rows = value["runtime"]["source_files"]
                if kind == "omit":
                    rows.pop()
                elif kind == "reorder":
                    rows[0], rows[1] = rows[1], rows[0]
                elif kind == "alias":
                    rows[-1]["path"] = rows[0]["path"]
                else:
                    rows.append({"path": "src/unreviewed.rs", "bytes": 0, "sha256": "b" * 64})
                self.rehash(value)
                with self.assertRaisesRegex(ValueError, "changed the complete ordered source domain"):
                    AUTHOR.source_only(self.previous, value)

    def test_boolean_size_bad_hash_and_unbound_manifest_are_refused(self):
        for kind in ("boolean", "negative", "hash", "manifest"):
            with self.subTest(kind=kind):
                value = self.changed()
                row = value["runtime"]["source_files"][0]
                if kind == "boolean":
                    row["bytes"] = True
                elif kind == "negative":
                    row["bytes"] = -1
                elif kind == "hash":
                    row["sha256"] = "not-a-source-hash"
                else:
                    value["runtime"]["source_manifest_sha256"] = "f" * 64
                if kind != "manifest":
                    self.rehash(value)
                message = ("source manifest digest differs" if kind == "manifest"
                           else "source identity row shape differs")
                with self.assertRaisesRegex(ValueError, message):
                    AUTHOR.source_only(self.previous, value)

    def test_frozen_input_tamper_and_new_qualification_index_precede_projection(self):
        for changed in (AUTHOR.BASELINE, AUTHOR.ENVIRONMENT, AUTHOR.INDEX):
            with self.subTest(changed=changed), tempfile.TemporaryDirectory() as directory:
                root = Path(directory).resolve()
                for name in (*AUTHOR.FROZEN, AUTHOR.AUTHOR):
                    destination = root / name
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(ROOT / name, destination)
                if changed == AUTHOR.INDEX:
                    path = root / changed
                    path.write_bytes(b'{"schema":"test-only","entries":[]}\n')
                    message = "operation qualification index is outside"
                else:
                    path = root / changed
                    path.write_bytes(path.read_bytes() + b"\n")
                    message = "frozen mapping input differs: " + re.escape(changed)
                with self.assertRaisesRegex(ValueError, message):
                    AUTHOR.project(root)
                self.assertFalse((root / AUTHOR.OUTPUT).exists())
                self.assertFalse((root / AUTHOR.RELATION).exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
