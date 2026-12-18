# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and full original byte-predicate controls; no native target entry."""
from __future__ import annotations

import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import types
import unittest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "authoring/current_authority_g3/packing_readback.py"
spec = importlib.util.spec_from_file_location("packing_readback_controls", PATH)
reader = importlib.util.module_from_spec(spec)
spec.loader.exec_module(reader)
ORIGINAL = (ROOT / reader.READER).read_bytes()


class CompleteOriginalPackBuffers(unittest.TestCase):
    def setUp(self):
        self.folder = Path("/actual-independent-capture")
        self.frame = b"HIABND01" + bytes(120)
        self.executable = b"\x7fELF" + bytes(range(128))
        self.output = self.executable + b"\xcc" * ((8 << 20) - len(self.executable))
        self.workspace = b"\xa7" * (1 << 20)
        self.layout = {"schema": "original-layout-control", "members": 9}
        self.sha = lambda raw: hashlib.sha256(raw).hexdigest()
        self.call = {"pid": 4321, "code": len(self.executable),
            "input_sha256": self.sha(self.frame), "output_sha256": self.sha(self.output),
            "workspace_sha256": self.sha(self.workspace), "layout": self.layout,
            "packer_manifest_sha256": "a" * 64,
            "complete_observed_packer_calls": 1, "builder_packer_calls": 1}
        self.files = {self.folder / "pack/full-input.bin": self.frame,
                      self.folder / "pack/full-output.bin": self.output,
                      self.folder / "pack/full-workspace.bin": self.workspace}

    def check(self, original=ORIGINAL):
        return reader.check_original_pack_buffers(original,
            read=lambda path: self.files[path], document=lambda path: copy.deepcopy(self.call),
            folder=self.folder, frame=self.frame, executable=self.executable, layout=self.layout,
            process_pid=4321, packer_manifest_sha256="a" * 64)

    def test_original_six_statements_and_three_guards_are_unchanged(self):
        tree, proof = reader.original_pack_buffer_program(ORIGINAL)
        original = next(n for n in ast.parse(ORIGINAL).body
                        if isinstance(n, ast.FunctionDef) and n.name == "build_evidence")
        start = next(i for i, n in enumerate(original.body)
                     if isinstance(n, ast.Assign) and isinstance(n.targets[0], ast.Name)
                     and n.targets[0].id == "pack")
        self.assertEqual([ast.dump(n, include_attributes=False) for n in tree.body[0].body],
                         [ast.dump(n, include_attributes=False) for n in original.body[start:start+6]])
        self.assertEqual(proof["complete_original_refusals"], 3)
        self.assertIs(proof["original_full_input_output_workspace_and_pid_count_guards_exact"], True)

    def test_complete_valid_arrays_pass_without_loading_an_image(self):
        result = self.check()
        self.assertEqual(result["original_reader"], reader.pin(ORIGINAL))

    def test_unselected_reader_bytes_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "semantic reader changed"):
            self.check(ORIGINAL + b"\n")

    def test_full_input_cannot_be_replaced_by_a_hash(self):
        self.files[self.folder / "pack/full-input.bin"] = self.frame[:-1] + b"x"
        with self.assertRaisesRegex(ValueError, "input/result"):
            self.check()

    def test_output_must_be_original_complete_eight_mib(self):
        self.files[self.folder / "pack/full-output.bin"] = self.output[:-1]
        self.call["output_sha256"] = self.sha(self.output[:-1])
        with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
            self.check()

    def test_executable_prefix_must_be_actual_output(self):
        changed = b"x" + self.output[1:]
        self.files[self.folder / "pack/full-output.bin"] = changed
        self.call["output_sha256"] = self.sha(changed)
        with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
            self.check()

    def test_untouched_output_suffix_is_checked_after_valid_extent(self):
        changed = self.output[:-1] + b"x"
        self.files[self.folder / "pack/full-output.bin"] = changed
        self.call["output_sha256"] = self.sha(changed)
        with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
            self.check()

    def test_workspace_must_be_complete_one_mib(self):
        changed = self.workspace[:-1]
        self.files[self.folder / "pack/full-workspace.bin"] = changed
        self.call["workspace_sha256"] = self.sha(changed)
        with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
            self.check()

    def test_all_three_actual_buffer_digests_are_required(self):
        for field in ("input_sha256", "output_sha256", "workspace_sha256"):
            with self.subTest(field=field):
                prior = self.call[field]
                self.call[field] = "0" * 64
                with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
                    self.check()
                self.call[field] = prior

    def test_actual_parent_pid_and_actual_return_are_required(self):
        for field in ("pid", "code"):
            with self.subTest(field=field):
                prior = self.call[field]
                self.call[field] += 1
                with self.assertRaisesRegex(ValueError, "input/result"):
                    self.check()
                self.call[field] = prior

    def test_both_counts_are_actual_single_invocations(self):
        for field in ("complete_observed_packer_calls", "builder_packer_calls"):
            for count in (0, 2):
                with self.subTest(field=field, count=count):
                    self.call[field] = count
                    with self.assertRaisesRegex(ValueError, "actual HIA pack counts"):
                        self.check()
                    self.call[field] = 1

    def test_checked_layout_and_actual_packer_identity_are_required(self):
        self.call["layout"] = {"different": True}
        with self.assertRaisesRegex(ValueError, "complete HIA pack buffers"):
            self.check()
        self.call["layout"] = self.layout
        self.call["packer_manifest_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "actual HIA pack counts"):
            self.check()


class PhysicalReadback(unittest.TestCase):
    def make_reader(self):
        result = object.__new__(reader.PackingEvidence)
        result.api = types.SimpleNamespace(read=lambda path: path.read_bytes())
        result.files, result.stamps = {}, {}
        return result

    def test_same_inode_byte_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.bin"
            path.write_bytes(b"original")
            instance = self.make_reader()
            self.assertEqual(instance.read(path), b"original")
            path.write_bytes(b"replaced")
            with self.assertRaisesRegex(ValueError, "physical packing evidence changed"):
                instance.read(path)

    def test_equal_byte_inode_replacement_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "input.bin"
            path.write_bytes(b"original")
            instance = self.make_reader()
            instance.read(path)
            replacement = path.with_name("replacement")
            replacement.write_bytes(b"original")
            replacement.replace(path)
            with self.assertRaisesRegex(ValueError, "physical packing evidence changed"):
                instance.read(path)

    def test_captured_source_must_match_the_full_runtime_binding(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "source.py"
            path.write_bytes(b"pass\n")
            instance = self.make_reader()
            instance.owner = types.SimpleNamespace(runtime=Path(tmp), binding={"sources": {}})
            with self.assertRaisesRegex(ValueError, "bound complete original source differs"):
                instance.bound("source.py")
            instance.owner.binding["sources"]["source.py"] = reader.pin(b"pass\n")
            self.assertEqual(instance.bound("source.py"), b"pass\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
