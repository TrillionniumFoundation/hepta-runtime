#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original-input custody controls for the historical slot author context."""
from __future__ import annotations

import ast
import importlib.util
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

SPEC = importlib.util.spec_from_file_location(
    "hia_slot_service_author_context", Path(__file__).with_name("hia_slot_service_author_context.py"))
context = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(context)
RUNTIME = Path(__file__).resolve().parents[1] / "hia"


class HistoricalAuthorContextControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory(prefix="hia-slot-author-control-")
        cls.root = Path(cls.temporary.name).resolve()
        cls.receipt = context.materialize(RUNTIME, cls.root / "baseline")
        cls.baseline = cls.root / "baseline/runtime"

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def setUp(self):
        self.case = Path(tempfile.mkdtemp(dir=self.root))
        self.addCleanup(shutil.rmtree, self.case)
        self.runtime = self.case / "source"
        shutil.copytree(self.baseline, self.runtime)
        retained = self.runtime / context.RETAINED_EXTERNAL
        retained.parent.mkdir(parents=True)
        shutil.copyfile(self.runtime / context.EXTERNAL, retained)
        retained.chmod(0o644)
        # The current helper is deliberately different and is never executed or
        # rewritten by the historical replay adapter.
        (self.runtime / context.EXTERNAL).write_text("raise AssertionError('current helper executed')\n")
        self.output = self.case / "materialized"

    def test_complete_224_file_context_preserves_original_admission_and_source(self):
        current = (self.runtime / context.EXTERNAL).read_bytes()
        receipt = context.materialize(self.runtime, self.output)
        self.assertEqual(receipt["source_file_count"], 224)
        self.assertEqual(receipt["files"], self.receipt["files"])
        self.assertEqual((self.runtime / context.EXTERNAL).read_bytes(), current)
        self.assertEqual((self.output / "runtime" / context.EXTERNAL).read_bytes(),
                         (self.runtime / context.RETAINED_EXTERNAL).read_bytes())
        for field in ("current_external_helper_replaced", "current_service_source_qualified",
                      "native_component_qualified", "cold_qualified", "public_route_qualified", "old_stack_removed"):
            self.assertIs(receipt[field], False, field)

    def test_original_slot_author_pins_remain_exact(self):
        source = (RUNTIME / "authoring/public_hia_slot_status_v1/author_service.py").read_text()
        constants = {}
        for node in ast.parse(source).body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                name = node.targets[0].id
                if name in ("EXTERNAL", "MANIFEST"):
                    constants[name] = ast.literal_eval(node.value)
                elif name == "PINS":
                    original = {constants[key.id]: ast.literal_eval(value)
                                for key, value in zip(node.value.keys, node.value.values, strict=True)}
        self.assertEqual(original, context.PINS)

    def test_retained_author_or_manifest_change_is_rejected_before_execution(self):
        for relative in (context.RETAINED_EXTERNAL, context.MANIFEST):
            path = self.runtime / relative
            raw = path.read_bytes()
            path.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
            with self.subTest(relative=relative), mock.patch.object(context, "load_external") as execute:
                with self.assertRaisesRegex(ValueError, "complete frozen author input differs"):
                    context.materialize(self.runtime, self.output)
                execute.assert_not_called()
                self.assertFalse(self.output.exists())
            path.write_bytes(raw)

    def test_linked_frozen_author_is_rejected(self):
        path = self.runtime / context.RETAINED_EXTERNAL
        raw = path.read_bytes()
        outside = self.case / "outside.py"
        outside.write_bytes(raw)
        for kind in ("symlink", "hardlink"):
            path.unlink()
            path.symlink_to(outside) if kind == "symlink" else os.link(outside, path)
            with self.subTest(kind=kind), mock.patch.object(context, "load_external") as execute:
                with self.assertRaisesRegex(ValueError, "symlink|custody"):
                    context.materialize(self.runtime, self.output)
                execute.assert_not_called()
                self.assertFalse(self.output.exists())

    def test_absent_original_author_input_cannot_be_injected(self):
        relative = self.receipt["absent_inputs"][0]
        path = self.runtime / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("{}\n")
        with self.assertRaisesRegex(ValueError, "required to be absent exists"):
            context.materialize(self.runtime, self.output)
        self.assertFalse(self.output.exists())

    def test_changed_runtime_prerequisite_and_upstream_source_are_rejected(self):
        manifest = json.loads((self.runtime / context.MANIFEST).read_bytes())
        paths = [next(iter(manifest["runtime_files"])),
                 manifest["retained_prefix"] + "/" + next(iter(manifest["files"]))]
        for relative in paths:
            path = self.runtime / relative
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n")
            with self.subTest(relative=relative), self.assertRaisesRegex(ValueError, "source differs"):
                context.materialize(self.runtime, self.output)
            self.assertFalse(self.output.exists())
            path.write_bytes(raw)

    def test_symlinked_runtime_parent_is_rejected_before_copy(self):
        scripts = self.runtime / "scripts"
        outside = self.case / "linked-scripts"
        scripts.rename(outside)
        scripts.symlink_to(outside, target_is_directory=True)
        with self.assertRaisesRegex(ValueError, "symlink"):
            context.materialize(self.runtime, self.output)
        self.assertFalse(self.output.exists())

    def test_existing_output_or_output_within_source_is_rejected(self):
        self.output.mkdir()
        marker = self.output / "preserved"
        marker.write_bytes(b"existing output")
        with self.assertRaisesRegex(ValueError, "already exists"):
            context.materialize(self.runtime, self.output)
        self.assertEqual(marker.read_bytes(), b"existing output")
        with self.assertRaisesRegex(ValueError, "outside runtime source"):
            context.materialize(self.runtime, self.runtime / "nested-output")
        self.assertFalse((self.runtime / "nested-output").exists())


if __name__ == "__main__":
    unittest.main()
