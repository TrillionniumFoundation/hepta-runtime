"""Captured reader boundary controls; synthetic data and zero target calls."""
from __future__ import annotations
import ast
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import threading
import types
import unittest

HERE = Path(__file__).resolve().parent
SOURCE = Path(os.environ.get("HIA_READONLY_SOURCE_ROOT", str(HERE.parents[1])))
READER_AUTHOR = Path(os.environ.get("HIA_READONLY_READER_AUTHOR", str(SOURCE)))


def load(name, path):
    raw = path.read_bytes()
    value = types.ModuleType(name)
    value.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), value.__dict__)
    return value


programs = load("_programs_test", HERE / "readonly_reader_programs.py")
fixture = load("_programs_fixture", HERE / "test_readonly_cold_producers.py")
capsule, cold = fixture.capsule, fixture.reader
pin, encode = programs.pin, programs.encoded


class ReaderProgramsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)

    def raw(self, short):
        return (READER_AUTHOR / "authoring/current_authority_g3" / (short + "_readback.py")).read_bytes()

    def test_three_complete_source_inverses_and_unchanged_methods(self):
        for short in ("packing", "serial", "cache"):
            original = self.raw(short)
            projected, proof = getattr(programs, "derive_" + short)(original)
            inverse = projected
            for row in reversed(proof["edits"]):
                self.assertEqual(inverse.count(row["after"].encode()), 1)
                inverse = inverse.replace(row["after"].encode(), row["before"].encode())
            self.assertEqual(inverse, original)
            self.assertTrue(proof["whole_original_byte_inverse_exact"])
            self.assertFalse(proof["offline_execution_authority"])
            self.assertFalse(proof["live_compiler_admission_replaced"])
            self.assertGreaterEqual(len(proof["complete_unchanged_method_asts"]), 3)
            self.assertEqual(pin(projected), proof["projected"])

    def test_missing_original_type_boundary_is_rejected(self):
        for short, text in (("packing", "an actual current public compiler is required"),
                            ("serial", "an actual current public compiler is required"),
                            ("cache", "an actual current multi-owner compiler is required")):
            with self.assertRaisesRegex(ValueError, "unique original"):
                getattr(programs, "derive_" + short)(self.raw(short).replace(text.encode(), b"altered boundary"))

    def test_original_semantic_method_change_is_not_misreported(self):
        raw = b'class X:\n    def boundary(self):\n        return 1\n    def semantic(self):\n        return 2\n'
        edits = programs.Edits(raw, "X")
        edits.replace('return 2', 'return 3')
        with self.assertRaisesRegex(ValueError, "unreviewed original semantic"):
            edits.finish({"boundary"})

    def test_added_method_domain_is_rejected(self):
        raw = b'class X:\n    def semantic(self):\n        return 1\n'
        edits = programs.Edits(raw, "X")
        edits.replace('return 1', 'return 1\n    def extra(self):\n        return 0')
        with self.assertRaisesRegex(ValueError, "method domain"):
            edits.finish({"semantic"})

    def test_nonunique_replacement_is_rejected(self):
        edits = programs.Edits(b'class X:\n    def f(self):\n        return "xx"\n', "X")
        with self.assertRaisesRegex(ValueError, "unique original"):
            edits.replace('x', 'y')

    def test_foreign_owner_fails_before_path_access_for_all_readers(self):
        for short, cls_name, args in (
                ("packing", "PackingEvidence", (object(), "/never-read", "x", "/never-read", "x", "x", None)),
                ("serial", "SerialEvidence", (object(), "/never-read", "x", "/never-read", "x", "x", None, None)),
                ("cache", "CacheEvidence", (object(), None, None, None, None, None, None, None, None))):
            projected, _ = getattr(programs, "derive_" + short)(self.raw(short))
            module = programs.captured_module("_negative_" + short, "/captured/" + short + ".py", projected,
                {"OfflineOwner": programs.OfflineOwner})
            module.Path = lambda *a, **k: self.fail("foreign owner reached a path operation")
            with self.assertRaisesRegex(ValueError, "explicit offline"):
                getattr(module, cls_name)(*args)

    def make(self, *, mutate=None):
        f = fixture.ColdFixture(Path(self.temp.name) / "cold")
        collector = capsule.Collector(Path(self.temp.name) / "reader-capsule")
        for source in sorted(f.records):
            collector.add(source, source.relative_to(f.origin).as_posix())
        metadata = {"cold_product_selections": [copy.deepcopy(f.selection)],
            "complete_captured_directories": {str(f.product): list(f.selection["complete_producer_directories"][str(f.product)])},
            "live_git_checkout_observations": {}, "data_fixture_only": True,
            "native_calls": 0, "real_compiler_admission_claimed": False}
        if mutate: mutate(metadata)
        seal = collector.seal(metadata)
        return f, collector, seal

    def run_owner(self, f, collector, seal, action):
        def callback(view):
            owner = programs.OfflineOwner(view, view.source['metadata']['cold_product_selections'][0], cold.ColdProducts)
            self.owner = owner
            return action(owner)
        return capsule.read_semantics(collector.root, seal['source']['sha256'], callback, observation={})

    def test_actual_cold_product_is_read_through_offline_owner(self):
        f, collector, seal = self.make()
        result = self.run_owner(f, collector, seal,
            lambda owner: owner.products_for(f.descriptor).admit_inner(f.manifest, f.image))
        self.assertEqual(result['complete_cold_producer']['full_output']['bytes'], 1 << 20)

    def test_unsealed_or_duplicate_descriptor_is_rejected(self):
        f, collector, seal = self.make()
        with self.assertRaisesRegex(ValueError, "one complete independently"):
            self.run_owner(f, collector, seal, lambda owner: owner.products_for(dict(f.descriptor, record='/other')))

    def test_duplicate_fixed_descriptor_is_rejected(self):
        f, collector, seal = self.make(mutate=lambda m: m['cold_product_selections'].append(copy.deepcopy(m['cold_product_selections'][0])))
        with self.assertRaisesRegex(ValueError, "one complete independently"):
            self.run_owner(f, collector, seal, lambda owner: owner.products_for(f.descriptor))

    def test_foreign_runtime_source_selection_is_rejected(self):
        def mutate(m):
            row = copy.deepcopy(m['cold_product_selections'][0]); row['runtime_source']['commit'] = '9' * 40
            row['compiler_custody'] = copy.deepcopy(row['compiler_custody']); row['compiler_custody']['record'] += '-other'
            m['cold_product_selections'].append(row)
        f, collector, seal = self.make(mutate=mutate)
        with self.assertRaisesRegex(ValueError, "another actual source tuple"):
            self.run_owner(f, collector, seal, lambda owner: owner.products_for(owner.view.source['metadata']['cold_product_selections'][1]['compiler_custody']))

    def test_complete_directory_reads_real_copies(self):
        f, collector, seal = self.make()
        actual = self.run_owner(f, collector, seal, lambda owner: owner.directory(f.product))
        self.assertEqual(actual, f.selection['complete_producer_directories'][str(f.product)])

    def test_omitted_declared_directory_member_is_rejected(self):
        def mutate(m): m['complete_captured_directories'][next(iter(m['complete_captured_directories']))].pop()
        f, collector, seal = self.make(mutate=mutate)
        with self.assertRaisesRegex(ValueError, "directory domain"):
            self.run_owner(f, collector, seal, lambda owner: owner.directory(f.product))

    def test_foreign_directory_does_not_open_origin(self):
        f, collector, seal = self.make()
        with self.assertRaisesRegex(ValueError, "not fully captured"):
            self.run_owner(f, collector, seal, lambda owner: owner.directory('/never-open'))

    def test_closed_context_fails_before_copy_read(self):
        f, collector, seal = self.make()
        self.run_owner(f, collector, seal, lambda owner: True)
        self.owner.paths.read = lambda path: self.fail('closed owner read copied input')
        with self.assertRaisesRegex(ValueError, 'closed'):
            self.owner.products_for(f.descriptor)

    def test_cross_thread_fails_before_copy_read(self):
        f, collector, seal = self.make()
        def action(owner):
            errors = []
            def worker():
                try: owner.directory(f.product)
                except BaseException as exc: errors.append(exc)
            thread = threading.Thread(target=worker); thread.start(); thread.join()
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], ValueError)
            self.assertIn('another thread', str(errors[0]))
            return True
        self.run_owner(f, collector, seal, action)


if __name__ == '__main__':
    unittest.main()
