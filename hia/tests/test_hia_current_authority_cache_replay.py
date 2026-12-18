# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Source and cold compatibility controls; no mappings or native target calls."""
from __future__ import annotations
import ast
import copy
from contextvars import ContextVar, copy_context
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import threading
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
AUTHOR = ROOT / "authoring/current_authority_g3"
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
driver = load("cache_replay_controls", AUTHOR / "run_cache.py")
members = load("cache_cold_member_controls", AUTHOR / "cache_cold_members.py")
pin = lambda raw: {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
encode = lambda value: (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
ORIGINAL = (ROOT / "authoring/current_authority/qualify_cache.py").read_bytes()

class CompleteOriginalCacheControls(unittest.TestCase):
    def test_complete_original_qualifier_inverse(self):
        raw, relation = driver.derive(ORIGINAL)
        text = raw.decode()
        for old, new in reversed(relation["edits"]):
            self.assertEqual(text.count(new), 1)
            text = text.replace(new, old, 1)
        self.assertEqual(text.encode(), ORIGINAL)
        self.assertTrue(relation["original_strict_test_result_count_gate_ast_exact"])
        self.assertFalse(relation["native_execution_inferred_from_source"])

    def test_original_suite_executor_and_original_program_are_exact(self):
        current, _ = driver.derive(ORIGINAL)
        before, after = ast.parse(ORIGINAL), ast.parse(current)
        for name in ("child_suite", "original_program"):
            functions = [[node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == name]
                         for tree in (before, after)]
            self.assertEqual(tuple(len(row) for row in functions), (1, 1))
            self.assertEqual(ast.dump(functions[0][0], include_attributes=False),
                             ast.dump(functions[1][0], include_attributes=False))
        self.assertIn("120_000_000_000", current.decode())

    def test_complete_original_input_cannot_be_replaced(self):
        for raw in (ORIGINAL + b"\n", ORIGINAL.replace(b"120_000_000_000", b"121_000_000_000")):
            with self.subTest(pin=pin(raw)), self.assertRaises(ValueError): driver.derive(raw)

    def test_no_old_direct_compile_or_single_compiler_property_remains(self):
        raw, _ = driver.derive(ORIGINAL)
        self.assertNotIn(b"compiler._core.compile", raw)
        self.assertNotIn(b"compiler.compiler", raw)
        functions = [node for node in ast.walk(ast.parse(raw)) if isinstance(node, ast.Call)
                     and isinstance(node.func, ast.Attribute) and node.func.attr == "provider"]
        self.assertEqual(len(functions), 1)
        self.assertEqual(len(functions[0].args), 3)

    def test_whole_original_builder_inverse_and_composition_body_are_exact(self):
        path = "tests/hia_native/public_authority_ci/authority-retained/scripts/hia_native_authority_build.py"
        raw = (ROOT / path).read_bytes()
        expected = json.loads((ROOT / "authoring/current_authority/CACHE_INPUTS.json").read_bytes())["files"][path]
        self.assertEqual(pin(raw), {key: expected[key] for key in ("bytes", "sha256")})
        derived, _ = driver.derive(ORIGINAL)
        assignment = [node for node in ast.walk(ast.parse(derived)) if isinstance(node, ast.Assign)
                      and any(isinstance(target, ast.Name) and target.id == "builder_changes" for target in node.targets)]
        self.assertEqual(len(assignment), 1)
        context = {"__builtins__": {}, "pin": pin, "profile_raw": b"complete current profile",
                   "packer_source": b"complete current packer", "provenance_raw": b"complete current provenance"}
        edits = eval(compile(ast.Expression(assignment[0].value), "<original-builder-edits>", "eval"), context)
        transformed = raw.decode()
        for before, after in edits:
            self.assertEqual(transformed.count(before), 1)
            transformed = transformed.replace(before, after, 1)
        function = lambda data: next(node for node in ast.parse(data).body
            if isinstance(node, ast.FunctionDef) and node.name == "build_authority")
        self.assertEqual(ast.dump(function(raw), include_attributes=False),
                         ast.dump(function(transformed), include_attributes=False))
        for before, after in reversed(edits):
            self.assertEqual(transformed.count(after), 1)
            transformed = transformed.replace(after, before, 1)
        self.assertEqual(transformed.encode(), raw)

class ExplicitColdProjectionControls(unittest.TestCase):
    def setUp(self):
        self.source, self.image = b"whole actual source\n", b"\xc3"
        self.descriptor = {"record": "/synthetic/COMPILER_CUSTODY.json", "pin": {"bytes": 10, "sha256": "b" * 64}}
        self.original = {"schema": "hepta.runtime.native-module.v2", "name": "fixed",
            "abi": members.ABI, "target": "linux-x86_64", "compiler_commit": "c" * 40,
            "compiler_custody": self.descriptor, "compiler_custody_sha256": "b" * 64,
            "producer_path": "cold-b3", "producer_receipts": {"compilation": {"actual": "retained"}},
            "source": "fixed.hepta", "source_sha256": pin(self.source)["sha256"],
            "image": "module.image.bin", "image_sha256": pin(self.image)["sha256"], "entry_offset": 0,
            "input_capacity": 128 << 20, "output_capacity": 128 << 20, "workspace_capacity": 256 << 20,
            "buffer_profile": "history.v1", "standalone": None,
            "qualification": "same-source-cold-and-complete-current-G3-producer-admission"}
    def project(self, original=None, **updates):
        kwargs = {"cold_sha": "a" * 64, "descriptor": self.descriptor, "name": "fixed",
                  "source": self.source, "image": self.image, "pin": pin}
        kwargs.update(updates)
        return members.compatibility_manifest(self.original if original is None else original, **kwargs)
    def test_all_original_metadata_is_retained_in_cold_compatibility(self):
        result = self.project()
        self.assertEqual(result["current_original_native_manifest"], self.original)
        self.assertIsNot(result["current_original_native_manifest"], self.original)
        self.assertEqual(result["current_compiler_custody"], self.descriptor)
        self.assertEqual(result["current_cold_cohort_scope"], members.SCOPE)
        self.assertFalse(result["whole_multi_owner_compiler_represented_as_single_image"])
        self.assertEqual(tuple(result[name] for name in ("input_capacity", "output_capacity", "workspace_capacity")),
                         (8 << 20, 8 << 20, 32 << 20))
    def test_g3_and_legacy_or_foreign_descriptor_are_refused(self):
        for change in ({"producer_path": "recursive-bool-g3"}, {"schema": "hepta.runtime.native-module.v1"},
                       {"compiler_custody": {}}, {"compiler_custody_sha256": "0" * 64}):
            with self.subTest(change=change), self.assertRaises(ValueError): self.project({**self.original, **change})
    def test_source_image_entry_and_capacity_substitution_is_refused(self):
        for update in ({"source": self.source + b"\n"}, {"image": self.image + b"\0"}, {"name": "other"}):
            with self.subTest(update=update), self.assertRaises(ValueError): self.project(**update)
        for change in ({"entry_offset": False}, {"entry_offset": 1}, {"source": "../fixed.hepta"},
                       {"image": "other.bin"}, {"input_capacity": 129 << 20}, {"buffer_profile": "standard"}):
            with self.subTest(change=change), self.assertRaises(ValueError): self.project({**self.original, **change})
    def test_elf_cannot_be_mislabeled_as_entry_zero_classic(self):
        image = b"\x7fELF" + bytes(64)
        with self.assertRaises(ValueError): self.project({**self.original, "image_sha256": pin(image)["sha256"]}, image=image)
    def test_exact_profile_inverse_retains_full_multi_owner_descriptor(self):
        profile = {"compiler_commit": "c" * 40, "compiler_custody": self.descriptor,
                   "members": [{"id": index, "unchanged": index} for index in range(9)], "other": {"kept": True}}
        changed = members.cohort_profile(profile, {"bytes": 123, "sha256": "a" * 64}, encode)
        restored = copy.deepcopy(changed)
        del restored["compiler_sha256"], restored["compiler_image_scope"]
        self.assertEqual(encode(restored), encode(profile))
        self.assertEqual(changed["compiler_image_scope"], members.SCOPE)
    def test_missing_full_cohort_or_existing_single_image_profile_is_refused(self):
        base = {"compiler_custody": self.descriptor, "members": [{}] * 9}
        for change in ({"members": [{}] * 8}, {"compiler_sha256": "a" * 64}, {"compiler_custody": None}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                members.cohort_profile({**base, **change}, {"bytes": 1, "sha256": "a" * 64}, encode)

class CopiedColdProducerControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.view = self.root / "view";self.view.mkdir()
        self.source = self.view / "fixed.hepta";self.source.write_bytes(b"fixed complete source")
        self.state = object.__new__(members.CacheMembers)
        self.state.sources = {str(self.source): self.source.read_bytes()}
        self.state.provider_bound = False
        self.state.descriptor = {"synthetic_only": True}
        self.state.view = None
        self.state.build_call = ContextVar("synthetic-cache-build", default=None)
        self.state.owner = types.SimpleNamespace(hepta=self.root / "compiler-source", runtime=self.root / "runtime", identity={"commit": "a" * 40})
        self.state.owner._core = types.SimpleNamespace(descriptor=self.state.descriptor)
        self.state.owner.hepta.mkdir();self.state.owner.runtime.mkdir()
        self.state.io = types.SimpleNamespace(read=lambda path: Path(path).read_bytes())
        self.state.api = types.SimpleNamespace(encode=encode,write=lambda path,raw: Path(path).write_bytes(raw))
        self.state.rechecks = 0
        def recheck(): self.state.rechecks += 1
        self.state.recheck = recheck
        self.state.physical_rechecks = 0
        def physical(guard):
            guard(self.state.owner)
            self.state.physical_rechecks += 1
        self.state._physical_recheck = physical
        rows = {"manifest.json": b"original-manifest", "build.json": b"original-build",
                "module.input.bin": b"original-source", "module.output.bin": b"complete-output",
                "module.receipt.json": b"original-receipt", "module.image.bin": b"original-image",
                "nested/evidence.json": b"original-nested"}
        self.state.products = {"fixed": {"path": str(self.source), "rows": rows,
            "compatible": {"current_original_native_manifest": {"complete": True}},
            "compatible_build": b"explicit-current-build", "original_manifest": rows["manifest.json"]}}
        self.produced = {}
        self.cls = self.state.provider(self.state.sources, {str(self.source): self.source.read_bytes()}, self.produced)
        self.provider = self.cls(self.state.owner.hepta, self.root / "cache")
    def test_complete_producer_copy_retains_original_and_compatibility_record(self):
        path = self.provider.compile("fixed", self.source)
        self.provider.verify_current_manifest(path, self.state.products["fixed"]["compatible"])
        for name, raw in self.state.products["fixed"]["rows"].items():
            self.assertEqual((path.parent / "current-producer" / name).read_bytes(), raw)
        self.assertEqual((path.parent / "build.json").read_bytes(), b"explicit-current-build")
        self.assertEqual((path.parent / "current-producer/build.json").read_bytes(), b"original-build")
    def test_changed_nested_original_producer_is_refused(self):
        path = self.provider.compile("fixed", self.source)
        (path.parent / "current-producer/nested/evidence.json").write_bytes(b"substitution")
        with self.assertRaisesRegex(ValueError, "copied current cold producer"):
            self.provider.verify_current_manifest(path, self.state.products["fixed"]["compatible"])
    def test_changed_original_flat_output_is_refused(self):
        path = self.provider.compile("fixed", self.source)
        (path.parent / "module.output.bin").write_bytes(b"truncated")
        with self.assertRaisesRegex(ValueError, "flat producer byte"):
            self.provider.verify_current_manifest(path, self.state.products["fixed"]["compatible"])
    def test_foreign_source_and_reused_source_name_are_refused_before_compile(self):
        other = self.view / "other.hepta";other.write_bytes(self.source.read_bytes())
        with self.assertRaisesRegex(ValueError, "outside fixed cohort"): self.provider.compile("fixed", other)
        self.source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "outside fixed cohort"): self.provider.compile("fixed", self.source)
    def test_original_constructor_failure_also_rechecks_complete_producers(self):
        error = ValueError("the original cache rejection")
        def body(*args, **kwargs): raise error
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        count = self.state.rechecks
        with self.assertRaises(ValueError) as caught: builder.build_authority("original", output="same")
        self.assertIs(caught.exception, error)
        self.assertEqual(self.state.rechecks, count + 2)
        self.assertIsNone(self.state.build_call.get())

    def test_late_same_length_copied_receipt_change_is_rejected_by_final_recheck(self):
        path = self.provider.compile("fixed", self.source)
        target = path.parent / "module.receipt.json"
        original = target.read_bytes()
        target.write_bytes(b"X" + original[1:])
        with self.assertRaisesRegex(ValueError, "copy changed after admission"):
            self.provider._recheck()
        self.assertEqual(self.state.products["fixed"]["rows"][target.name], original)

    def test_same_bytes_replaced_inode_is_rejected(self):
        path = self.provider.compile("fixed", self.source)
        target = path.parent / "current-producer/module.output.bin"
        alternate = target.with_suffix(".replacement")
        alternate.write_bytes(target.read_bytes())
        alternate.replace(target)
        with self.assertRaisesRegex(ValueError, "copy changed after admission"):
            self.provider._recheck()

    def test_return_epilogue_checks_successful_copies_and_ends_context(self):
        seen = []
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "epilogue")
            seen.append(provider)
            path = provider.compile("fixed", self.source)
            target = path.parent / "current-producer/module.receipt.json"
            target.write_bytes(b"Z" + target.read_bytes()[1:])
            return "not admitted"
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaisesRegex(ValueError, "copy changed after admission"):
            builder.build_authority()
        self.assertIsNone(self.state.build_call.get())
        self.assertTrue(seen[0]._call.closed)
        with self.assertRaisesRegex(ValueError, "ended call"):
            seen[0]._recheck()

    def test_rejected_copy_does_not_poison_a_new_build_call(self):
        path = self.provider.compile("fixed", self.source)
        target = path.parent / "module.receipt.json"
        original = target.read_bytes()
        target.write_bytes(b"X" + original[1:])
        frames = []
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "cache")
            frames.append(provider)
            provider.verify_current_manifest(path, self.state.products["fixed"]["compatible"])
            return "admitted"
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaisesRegex(ValueError, "flat producer byte"):
            builder.build_authority()
        self.assertEqual(frames[0]._copies.files, {})
        self.assertIsNone(self.state.build_call.get())
        target.write_bytes(original)
        self.assertEqual(builder.build_authority(), "admitted")
        self.assertTrue(frames[0]._call.closed and frames[1]._call.closed)
        self.assertIsNot(frames[0]._call, frames[1]._call)

    def test_successful_body_exception_closes_context_then_allows_new_call(self):
        frames = []
        error = RuntimeError("original body failed after admission")
        def body(fail):
            provider = self.cls(self.state.owner.hepta, self.root / ("failure" if fail else "success"))
            frames.append(provider)
            provider.compile("fixed", self.source)
            if fail:
                raise error
            return "complete"
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaises(RuntimeError) as caught:
            builder.build_authority(True)
        self.assertIs(caught.exception, error)
        self.assertIsNone(self.state.build_call.get())
        self.assertTrue(frames[0]._call.closed)
        self.assertEqual(builder.build_authority(False), "complete")

    def test_propagated_context_cannot_be_used_by_another_thread(self):
        errors = []
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "thread-guard")
            provider.compile("fixed", self.source)
            context = copy_context()
            def worker():
                try:
                    context.run(provider._recheck)
                except BaseException as error:
                    errors.append(error)
            thread = threading.Thread(target=worker)
            thread.start(); thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            provider._recheck()
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        builder.build_authority()
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("cannot cross a thread", str(errors[0]))

    def test_independent_interleaved_calls_keep_separate_admission_frames(self):
        barrier = threading.Barrier(2, timeout=5)
        frames, results, errors = {}, {}, []
        def body(name):
            provider = self.cls(self.state.owner.hepta, self.root / name)
            provider.compile("fixed", self.source)
            frames[name] = provider._call
            barrier.wait()
            self.assertIs(self.state.build_call.get(), provider._call)
            provider._recheck()
            return name
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        def worker(name):
            try:
                results[name] = builder.build_authority(name)
                self.assertIsNone(self.state.build_call.get())
            except BaseException as error:
                errors.append(error)
        threads = [threading.Thread(target=worker, args=(name,)) for name in ("parallel-a", "parallel-b")]
        for thread in threads: thread.start()
        for thread in threads:
            thread.join(timeout=10)
            self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, {"parallel-a": "parallel-a", "parallel-b": "parallel-b"})
        self.assertIsNot(frames["parallel-a"], frames["parallel-b"])
        self.assertNotEqual(frames["parallel-a"].thread, frames["parallel-b"].thread)
        self.assertTrue(all(frame.closed for frame in frames.values()))
        self.assertIsNone(self.state.build_call.get())

    def test_ended_call_compile_is_rejected_before_source_read_native_or_copy(self):
        providers, side_effects = [], []
        self.state.compile = lambda *args: side_effects.append("native")
        def body():
            providers.append(self.cls(self.state.owner.hepta, self.root / "closed-compile"))
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        builder.build_authority()
        original_read = self.state.io.read
        def read(path):
            side_effects.append("read")
            return original_read(path)
        self.state.io.read = read
        with self.assertRaisesRegex(ValueError, "ended call"):
            providers[0].compile("fresh", self.source)
        self.assertEqual(side_effects, [])
        self.assertFalse((providers[0].root / "modules").exists())

    def test_cross_thread_compile_is_rejected_before_source_read_native_or_copy(self):
        errors, side_effects = [], []
        self.state.compile = lambda *args: side_effects.append("native")
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "cross-thread-compile")
            context = copy_context()
            original_read = self.state.io.read
            def read(path):
                side_effects.append("read")
                return original_read(path)
            self.state.io.read = read
            def worker():
                try:
                    context.run(provider.compile, "fresh", self.source)
                except BaseException as error:
                    errors.append(error)
            thread = threading.Thread(target=worker)
            thread.start(); thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
            self.state.io.read = original_read
            self.assertEqual(side_effects, [])
            self.assertFalse((provider.root / "modules").exists())
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        builder.build_authority()
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("cannot cross a thread", str(errors[0]))

    def test_copy_capture_failure_keeps_no_partial_successful_snapshot(self):
        first, second = self.root / "first", self.root / "second"
        first.write_bytes(b"first"); second.write_bytes(b"wrong")
        capture = members.CopyAdmission(self.state.io)
        with self.assertRaisesRegex(ValueError, "changed during capture"):
            capture.add({first: b"first", second: b"second"})
        self.assertEqual(capture.files, {})

    def test_one_original_call_has_two_complete_checks_and_all_local_checks(self):
        checks, local = self.state.rechecks, self.state.physical_rechecks
        def body():
            self.assertEqual(self.state.rechecks, checks + 1)
            provider = self.cls(self.state.owner.hepta, self.root / "bounded-call")
            provider._recheck()
            provider._recheck()
            self.assertEqual(self.state.rechecks, checks + 1)
            self.assertEqual(self.state.physical_rechecks, local + 3)
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        builder.build_authority()
        self.assertEqual(self.state.rechecks, checks + 2)
        self.assertIsNone(self.state.build_call.get())
        self.provider._recheck()
        self.assertEqual(self.state.rechecks, checks + 3)

    def test_mid_call_source_same_length_change_is_rejected_before_success(self):
        original = self.source.read_bytes()
        checks = self.state.rechecks
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "source-change")
            self.source.write_bytes(b"X" + original[1:])
            provider._recheck()
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaisesRegex(ValueError, "copy changed after admission"):
            builder.build_authority()
        self.assertEqual(self.state.rechecks, checks + 2)
        self.assertIsNone(self.state.build_call.get())

    def test_same_bytes_source_inode_change_is_rejected_even_after_body_error(self):
        def body():
            self.cls(self.state.owner.hepta, self.root / "source-inode")
            replacement = self.source.with_suffix(".new")
            replacement.write_bytes(self.source.read_bytes()); replacement.replace(self.source)
            raise RuntimeError("body failed")
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaisesRegex(ValueError, "copy changed after admission"):
            builder.build_authority()
        self.assertIsNone(self.state.build_call.get())

    def test_mid_call_original_producer_check_is_not_replaced_by_scope_guard(self):
        target = self.root / "actual-original-producer"
        target.write_bytes(b"actual-complete-producer")
        raw = target.read_bytes()
        def physical(guard):
            guard(self.state.owner)
            members.require(target.read_bytes() == raw, "actual original producer changed")
        self.state._physical_recheck = physical
        def body():
            provider = self.cls(self.state.owner.hepta, self.root / "producer-change")
            target.write_bytes(b"X" + raw[1:])
            provider._recheck()
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        with self.assertRaisesRegex(ValueError, "actual original producer changed"):
            builder.build_authority()
        self.assertIsNone(self.state.build_call.get())

    def test_an_unregistered_call_cannot_borrow_local_admission(self):
        foreign = members.BuildCall(self.state)
        count = self.state.physical_rechecks
        with self.assertRaisesRegex(ValueError, "escaped the current"):
            self.state.recheck_in_call(foreign)
        self.assertEqual(self.state.physical_rechecks, count)

    def test_closed_context_constructor_refuses_before_path_reads_or_mkdir(self):
        call = members.BuildCall(self.state); call.closed = True
        token = self.state.build_call.set(call)
        target = self.root / "closed-constructor"
        try:
            with mock.patch.object(members, "Path", side_effect=AssertionError("path access before refusal")) as paths:
                with self.assertRaisesRegex(ValueError, "ended call"):
                    self.cls(self.state.owner.hepta, target)
                paths.assert_not_called()
        finally:
            self.state.build_call.reset(token)
        self.assertFalse(target.exists())

    def test_cross_thread_constructor_refuses_before_path_reads_or_mkdir(self):
        errors = []
        target = self.root / "foreign-constructor"
        def body():
            context = copy_context()
            def worker():
                with mock.patch.object(members, "Path", side_effect=AssertionError("path access before refusal")) as paths:
                    try:
                        context.run(self.cls, self.state.owner.hepta, target)
                    except BaseException as error:
                        errors.append(error)
                    paths.assert_not_called()
            thread = threading.Thread(target=worker)
            thread.start(); thread.join(timeout=5)
            self.assertFalse(thread.is_alive())
        builder = types.SimpleNamespace(build_authority=body)
        self.state.install_builder(builder)
        builder.build_authority()
        self.assertEqual(len(errors), 1)
        self.assertIsInstance(errors[0], ValueError)
        self.assertIn("cannot cross a thread", str(errors[0]))
        self.assertFalse(target.exists())


class CompletePhysicalReaderControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.api = load("cache_physical_actual_api", ROOT / "scripts/public_current_member_compiler.py")
        prior = sys.modules.get("public_current_member_compiler")
        sys.modules["public_current_member_compiler"] = self.api
        try:
            self.paired = load("cache_physical_actual_pair", ROOT / "scripts/public_current_paired_audit.py")
        finally:
            if prior is None: del sys.modules["public_current_member_compiler"]
            else: sys.modules["public_current_member_compiler"] = prior
        self.packing = load("cache_physical_actual_packing", AUTHOR / "packing_readback.py")
        self.full_checks, self.retained_checks, self.guards = [], [], []
        self.owner = types.SimpleNamespace(_recheck=lambda: self.full_checks.append("full"))
        self.pair = object.__new__(self.paired.CompilerPair)
        self.pair.build = self.owner
        self.pair.helper = types.SimpleNamespace(require=members.require)
        self.pair.retained = [types.SimpleNamespace(recheck=lambda: self.retained_checks.append("retained"))]
        self.file = self.root / "complete-original"
        self.file.write_bytes(b"the complete original buffer")
        self.pair.physical = {self.file: self.file.read_bytes()}
        self.pack = object.__new__(self.packing.PackingEvidence)
        self.pack.owner, self.pack.pair, self.pack.api = self.owner, self.pair, self.api
        self.pack.files, self.pack.stamps = {}, {}
        self.pack.read(self.file)
        self.pair_raw = (ROOT / "scripts/public_current_paired_audit.py").read_bytes()
        self.pack_raw = (AUTHOR / "packing_readback.py").read_bytes()

    def derived(self):
        pair, p = members.physical_recheck_program(self.pair_raw, self.paired.__file__, "CompilerPair",
            self.pair.recheck, {"self.build._recheck()": "_cache_guard(self.build)"})
        packing, q = members.physical_recheck_program(self.pack_raw, self.packing.__file__, "PackingEvidence",
            self.pack.recheck, {"self.pair.recheck()": "_cache_pair(self.pair)",
                               "self.owner._recheck()": "_cache_guard(self.owner)"})
        return pair, packing, p, q

    def guard(self, owner):
        self.assertIs(owner, self.owner); self.guards.append("guard")

    def test_full_actual_reader_bodies_and_all_captures_still_execute(self):
        pair, packing, first, second = self.derived()
        packing(self.pack, self.guard, lambda value: pair(value, self.guard, None))
        self.assertEqual(self.retained_checks, ["retained"])
        self.assertEqual(self.guards, ["guard", "guard"])
        self.assertEqual(self.full_checks, [])
        self.assertTrue(first["whole_original_physical_reader_ast_inverse_exact"])
        self.assertTrue(second["whole_original_physical_reader_ast_inverse_exact"])
        self.pair.recheck(); self.pack.recheck()
        self.assertEqual(self.full_checks, ["full", "full", "full"])

    def test_changed_complete_actual_pair_buffer_is_refused(self):
        pair, _, _, _ = self.derived()
        raw = self.file.read_bytes(); self.file.write_bytes(b"X" + raw[1:])
        with self.assertRaisesRegex(ValueError, "physical custody changed"):
            pair(self.pair, self.guard, None)
        self.assertEqual(self.guards, [])

    def test_same_bytes_actual_packing_inode_replacement_is_refused(self):
        pair, packing, _, _ = self.derived()
        replacement = self.file.with_suffix(".new")
        replacement.write_bytes(self.file.read_bytes()); replacement.replace(self.file)
        with self.assertRaisesRegex(ValueError, "physical packing evidence changed"):
            packing(self.pack, self.guard, lambda value: pair(value, self.guard, None))

    def test_source_or_executed_method_substitution_is_refused_before_callback(self):
        changed = self.pair_raw.replace(b"for item in self.retained:", b"for item in []:")
        with self.assertRaisesRegex(ValueError, "captured complete source"):
            members.physical_recheck_program(changed, self.paired.__file__, "CompilerPair",
                self.pair.recheck, {"self.build._recheck()": "_cache_guard(self.build)"})
        self.pair.recheck = types.MethodType(lambda value: None, self.pair)
        with self.assertRaisesRegex(ValueError, "captured complete source"):
            self.derived()
        self.assertEqual(self.full_checks + self.guards, [])

    def test_missing_original_owner_boundary_is_refused(self):
        with self.assertRaisesRegex(ValueError, "exact complete physical-reader"):
            members.physical_recheck_program(self.pair_raw, self.paired.__file__, "CompilerPair",
                self.pair.recheck, {"self.foreign._recheck()": "_cache_guard(self.build)"})
        self.assertEqual(self.full_checks + self.guards, [])

if __name__ == "__main__":
    unittest.main(verbosity=2)
