# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Physical batch refusal controls with explicitly synthetic native producers.

No HIA compiler or target entry is executed. The unchanged original loading
and catalog suites separately cover actual map/close behavior without entry.
"""
from __future__ import annotations
import ast
import copy
import json
from pathlib import Path
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]
import public_current_member_compiler as current
import public_current_build_custody as custody
import public_current_full_catalog_g3 as catalog
import public_current_full_catalog_qualify_g3 as qualification
import test_hia_current_public_g3 as original_controls


class CompilationFixture(unittest.TestCase):
    def setUp(self):
        self.base = original_controls.CurrentPublicG3Controls()
        with mock.patch.object(original_controls, "current", current):
            self.base.setUp()
            self.owner, _ = self.base.owner()
        self.addCleanup(self.base.doCleanups)
        owner, base = self.owner, self.base
        owner.runtime = base.root / "runtime"
        (owner.runtime / "native").mkdir(parents=True)
        self.input = owner.runtime / "native/input.hepta"
        self.input.write_bytes(base.source_raw)
        helper = owner.runtime / custody.SELF
        helper.parent.mkdir(parents=True)
        helper.write_bytes(custody.SOURCE_BYTES)
        owner.binding = {"sources": {"native/input.hepta": current.pin(base.source_raw),
                                     custody.SELF: current.pin(custody.SOURCE_BYTES)}}
        owner.binding_raw = current.encode(owner.binding)
        (owner.runtime / current.BINDING).write_bytes(owner.binding_raw)
        owner.identity = {**base.source_identity, "admission": base.descriptor["pin"],
            "compiler_custody_sha256": base.descriptor["pin"]["sha256"], "mode": current.CURRENT_MODE}
        owner._core.descriptor = copy.deepcopy(base.descriptor)
        owner._core.authority = json.loads(base.custody_path.read_bytes())
        self.runtime_bytes = {p: p.read_bytes() for p in
            (self.input, helper, owner.runtime / current.BINDING)}
        self.producer_bytes = {p: p.read_bytes() for p in base.producer.iterdir()}
        self.complete_checks, self.core_checks, self.compiles = 0, 0, []
        self.after_compile = lambda *args: None
        self.after_complete_check = lambda: None

        def core_check():
            self.core_checks += 1
            for path, raw in self.producer_bytes.items():
                current.require(current.read(path) == raw, "synthetic original producer changed")

        def complete_check():
            self.complete_checks += 1
            core_check()
            for path, raw in self.runtime_bytes.items():
                current.require(current.read(path) == raw, "synthetic bound Runtime source changed")
            self.after_complete_check()

        def compile_source(name, path, **kwargs):
            # Only the native producer is synthetic. Actual projection, pin,
            # full relation and physical batch code run without replacement.
            self.compiles.append((name, path, kwargs))
            folder = owner._core.root / name
            folder.mkdir()
            source = current.read(path)
            (folder / "sample.hepta").write_bytes(source)
            (folder / "module.image.bin").write_bytes(b"\xc3")
            value = copy.deepcopy(base.manifest)
            value.update(name=name, source_sha256=current.pin(source)["sha256"])
            for label in value["producer_receipts"]:
                item = folder / (label + ".json")
                item.write_bytes(current.encode({"synthetic_source_control": label, "name": name}))
                value["producer_receipts"][label] = {"path": str(item), **current.pin(item.read_bytes())}
            (folder / "manifest.json").write_bytes(current.encode(value))
            (folder / "build.json").write_bytes(current.encode({
                "compiler_dependency": owner.identity, "producer_receipts": value["producer_receipts"],
                "target_executed": False, "whole_runtime_replaced": False}))
            self.producer_bytes.update({p: p.read_bytes() for p in folder.iterdir()})
            self.after_compile(name, folder)
            return folder / "manifest.json"

        owner._core._recheck = core_check
        owner._core.bootstrap = lambda: (core_check(), copy.deepcopy(base.descriptor))[1]
        owner._recheck = complete_check
        owner._core.compile = compile_source
        self.custody = types.ModuleType("captured_batch_custody_control")
        self.custody.__file__ = str(helper)
        exec(compile(custody.SOURCE_BYTES, str(helper), "exec", dont_inherit=True), self.custody.__dict__)

    def requests(self):
        return (("first", self.input, "standard"), ("second", self.input, "history.v1"))

    def prepare(self):
        return tuple(path for path, _ in self.owner.compile_members(self.requests()))


class CompilationBatchControls(CompilationFixture):
    def test_each_complete_compile_and_both_original_profiles_are_preserved(self):
        seen, original = [], self.owner._registered_checks
        def check(path, *args):
            seen.append(path)
            return original(path, *args)
        self.owner._registered_checks = check
        values = self.owner.compile_members(self.requests())
        self.assertEqual(len(values), 2)
        self.assertEqual([row[0] for row in self.compiles], ["first", "second"])
        self.assertTrue(all(row[2] == {"standalone": None, "buffer_profile": "history.v1",
                                      "_public_b3_source": True} for row in self.compiles))
        self.assertEqual(seen, [values[0][0], values[1][0], values[0][0], values[1][0]])
        self.assertEqual(self.complete_checks, 2)
        for (path, elapsed), (_, _, profile) in zip(values, self.requests(), strict=True):
            self.assertGreaterEqual(elapsed, 0)
            metadata = json.loads(path.read_bytes())
            self.assertEqual(metadata["buffer_profile"], profile)
            self.assertEqual(metadata["compiler_custody"], self.base.descriptor)
            self.assertFalse((path.parent / "build.json").exists())

    def test_invalid_later_request_is_rejected_before_any_compile(self):
        for requests in ((self.requests()[0], ("second", self.input, "unbounded")),
                         (self.requests()[0], self.requests()[0]), (), iter(self.requests()),
                         self.requests() * 129):
            with self.subTest(kind=type(requests)), self.assertRaises(ValueError):
                self.owner.compile_members(requests)
        self.assertEqual(self.compiles, [])
        self.assertEqual(self.owner.manifests, {})

    def test_source_changed_during_compile_cannot_publish_success(self):
        self.after_compile = lambda *args: self.input.write_bytes(b"changed admitted source\n")
        with self.assertRaises(ValueError):
            self.owner.compile_members(self.requests())
        self.assertEqual(len(self.compiles), 1)

    def test_same_bytes_source_replacement_is_rejected_by_physical_identity(self):
        def replace(name, folder):
            if name == "second":
                path = self.input.with_suffix(".replacement")
                path.write_bytes(self.input.read_bytes())
                path.replace(self.input)
        self.after_compile = replace
        with self.assertRaisesRegex(ValueError, "compilation custody changed"):
            self.owner.compile_members(self.requests())

    def test_later_compile_cannot_change_an_earlier_public_image(self):
        def change(name, folder):
            if name == "second":
                path = self.owner.public_root / "first/module.image.bin"
                path.write_bytes(b"\xcc")
        self.after_compile = change
        with self.assertRaisesRegex(ValueError, "compilation custody changed"):
            self.owner.compile_members(self.requests())

    def test_same_bytes_public_rewrite_is_not_hidden_by_valid_pins(self):
        def change(name, folder):
            if name == "second":
                path = self.owner.public_root / "first/module.image.bin"
                path.write_bytes(path.read_bytes())
        self.after_compile = change
        with self.assertRaisesRegex(ValueError, "compilation custody changed"):
            self.owner.compile_members(self.requests())

    def test_late_original_producer_change_is_rejected(self):
        def change(name, folder):
            if name == "second":
                (self.owner._core.root / "first/bridge.json").write_bytes(b"late producer change")
        self.after_compile = change
        with self.assertRaisesRegex(ValueError, "original producer changed"):
            self.owner.compile_members(self.requests())

    def test_descriptor_and_registry_drift_at_final_boundary_are_rejected(self):
        for field in ("descriptor", "registry"):
            with self.subTest(field=field):
                # Separate fixtures keep failed public artifacts as failures.
                other = CompilationFixture()
                other.setUp()
                self.addCleanup(other.doCleanups)
                def change():
                    if other.complete_checks == 2:
                        if field == "descriptor":
                            other.owner._core.descriptor["record"] += ".different"
                        else:
                            other.owner.manifests["foreign"] = {}
                other.after_complete_check = change
                with self.assertRaisesRegex(ValueError, "compilation custody changed"):
                    other.owner.compile_members(other.requests())

    def test_failed_batch_never_installs_an_admission_skip_or_escapable_reader(self):
        original = self.owner._registered_checks
        saved = []
        def check(path, raw, reader):
            saved.append(reader)
            return original(path, raw, reader)
        self.owner._registered_checks = check
        def fail(name, folder):
            if name == "second":
                raise RuntimeError("controlled second compile failed")
        self.after_compile = fail
        with self.assertRaisesRegex(RuntimeError, "second compile failed"):
            self.owner.compile_members(self.requests())
        with self.assertRaisesRegex(ValueError, "escaped its synchronous operation"):
            saved[0](self.base.manifest)
        self.after_compile = lambda *args: None
        before = self.complete_checks
        self.owner.compile("independent", self.input)
        self.assertEqual(self.complete_checks - before, 2)
        self.assertFalse(any("batch" in name or "skip" in name for name in self.owner.__dict__))


class CustodyBatchControls(CompilationFixture):
    def test_complete_receipts_are_equal_to_independent_single_admission(self):
        paths = self.prepare()
        batch = self.custody.admit_members(self.owner, paths)
        for path, admitted in zip(paths, batch, strict=True):
            self.assertEqual(admitted, self.custody.admit_member(self.owner, path))
            self.assertEqual(admitted.build_receipt.parent.parent, self.owner._core.root)
            self.assertFalse((path.parent / "build.json").exists())

    def test_changed_raw_during_semantic_read_is_rejected(self):
        paths = self.prepare()
        original = self.custody._member_relation
        def change(*args):
            result = original(*args)
            path = paths[0].parent / "CURRENT_PUBLIC_MEMBER.json"
            raw = path.read_bytes()
            path.write_bytes(raw[:-1] + b" ")
            return result
        self.custody._member_relation = change
        with self.assertRaisesRegex(ValueError, "custody input changed"):
            self.custody.admit_members(self.owner, paths)

    def test_same_bytes_inode_replacement_during_semantics_is_rejected(self):
        paths = self.prepare()
        original = self.custody._member_relation
        def change(*args):
            result = original(*args)
            replacement = paths[0].with_name("replacement")
            replacement.write_bytes(paths[0].read_bytes())
            replacement.replace(paths[0])
            return result
        self.custody._member_relation = change
        with self.assertRaisesRegex(ValueError, "custody input changed"):
            self.custody.admit_members(self.owner, paths)

    def test_after_final_full_check_raw_change_cannot_escape(self):
        paths = self.prepare()
        ready = False
        original = self.custody._member_relation
        def observe(*args):
            nonlocal ready
            result = original(*args)
            ready = True
            return result
        self.custody._member_relation = observe
        def final_change():
            if ready:
                path = paths[0].parent / "CURRENT_PUBLIC_MEMBER.json"
                path.write_bytes(path.read_bytes())
        self.after_complete_check = final_change
        with self.assertRaisesRegex(ValueError, "changed before returning complete batch"):
            self.custody.admit_members(self.owner, paths)

    def test_duplicate_unbounded_and_unregistered_batches_return_no_partial_result(self):
        paths = self.prepare()
        for values in ((paths[0], paths[0]), paths * 129, iter(paths),
                       (paths[0], paths[1].with_name("missing"))):
            with self.subTest(kind=type(values)), self.assertRaises((ValueError, FileNotFoundError)):
                self.custody.admit_members(self.owner, values)
        self.assertEqual(len(self.custody.admit_members(self.owner, paths)), 2)


class CatalogBatchBoundaryControls(unittest.TestCase):
    def test_whole_inverse_and_both_actual_target_invocations_are_unchanged(self):
        original = (ROOT / catalog.ORIGINAL).read_bytes()
        derived, relation = catalog.derive(original)
        def invocations(raw):
            return [ast.dump(node, include_attributes=False) for node in ast.walk(ast.parse(raw))
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "invoke_raw"]
        self.assertEqual(invocations(original), invocations(derived))
        self.assertEqual(len(invocations(derived)), 2)
        self.assertTrue(relation["whole_original_source_inverse_exact"])
        self.assertEqual((qualification.BUILD_SECONDS, qualification.CONTROL_SECONDS), (180, 600))

    def test_seven_sources_are_checked_before_dispatching_any_compile(self):
        owner = object.__new__(current.CurrentPublicCompiler)
        owner._v2, owner.runtime, owner.hepta = True, ROOT, ROOT
        owner.binding = {"sources": {catalog.SELF: current.pin(catalog.SOURCE_BYTES)}}
        owner.compile_members = mock.Mock(return_value=())
        sources = [(name, ROOT / path, profile) for name, path, profile in catalog.MEMBERS]
        bad = list(sources)
        bad[-1] = ("packer", ROOT / "unbound.hepta", "history.v1")
        with self.assertRaisesRegex(ValueError, "order or source/profile"):
            catalog.compile_current_members(owner, bad)
        owner.compile_members.assert_not_called()
        catalog.compile_current_members(owner, sources)
        self.assertEqual(owner.compile_members.call_args.args[0],
            tuple(("full-catalog-" + name, path, profile) for name, path, profile in sources))


if __name__ == "__main__":
    unittest.main(verbosity=2)
