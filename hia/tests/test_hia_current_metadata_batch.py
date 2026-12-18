# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete metadata-only admission controls; no RX mapping or native entry."""
from __future__ import annotations
import concurrent.futures
import copy
import importlib.util
from pathlib import Path
import threading
import unittest

HERE = Path(__file__).resolve().parent
def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    result = importlib.util.module_from_spec(spec); spec.loader.exec_module(result)
    return result
fixture = load("metadata_batch_fixture", "test_hia_current_loading_transaction.py")
authority = load("metadata_registry_fixture", "test_hia_current_authority_sources.py")
current = fixture.current

class MetadataBatchControls(unittest.TestCase):
    def setUp(self):
        self.single = fixture.LoadingTransactionControls(); self.single.setUp()
        self.addCleanup(self.single.doCleanups)
        self.owner, self.first = self.single.owner, self.single.path
        f = self.single.fixture
        self.second = self.owner._compile_admitted("second", f.source_path, f.source_raw, "standard")
        self.single.complete_checks = self.single.core_checks = 0

    def test_complete_batch_checks_each_relation_twice_without_mapping(self):
        seen, original = [], self.owner._registered_checks
        def check(*args):
            seen.append(args[0]); return original(*args)
        self.owner._registered_checks = check
        actual = self.owner.admit_members((self.first, self.second))
        self.assertEqual(len(actual), 2)
        self.assertEqual(seen, [self.first, self.second, self.first, self.second])
        self.assertEqual((self.single.complete_checks, self.single.core_checks), (2, 2))
        self.assertEqual(self.single.loader.instances, [])

    def test_empty_registry_still_checks_complete_owner_twice(self):
        self.assertEqual(self.owner.admit_members(()), ())
        self.assertEqual((self.single.complete_checks, self.single.core_checks), (2, 2))

    def test_duplicates_unbounded_and_iterators_refused_before_source_access(self):
        for paths in ((self.first, self.first), [self.first] * 257, iter([self.first])):
            with self.subTest(paths=type(paths)), self.assertRaises(ValueError): self.owner.admit_members(paths)
        self.assertEqual(self.single.complete_checks, 0)

    def test_later_unregistered_member_returns_no_partial_metadata(self):
        path = self.first.with_name("foreign.json"); path.write_bytes(self.first.read_bytes())
        with self.assertRaises(ValueError): self.owner.admit_members((self.first, path))
        self.assertEqual(self.single.loader.instances, [])

    def test_late_original_producer_mutation_is_rejected(self):
        original, changed = self.owner._registered_checks, False
        def check(*args):
            nonlocal changed
            result = original(*args)
            if not changed:
                changed = True
                (self.single.fixture.producer / "bridge.json").write_bytes(b"changed complete original producer")
            return result
        self.owner._registered_checks = check
        with self.assertRaisesRegex(ValueError, "original producer directory changed"):
            self.owner.admit_members((self.first,))

    def test_same_runtime_bytes_with_replaced_inode_are_rejected(self):
        original, changed = self.owner._registered_checks, False
        def check(*args):
            nonlocal changed
            result = original(*args)
            if not changed:
                changed = True
                path = self.single.runtime_source
                replacement = path.with_name("replacement")
                replacement.write_bytes(path.read_bytes()); replacement.replace(path)
            return result
        self.owner._registered_checks = check
        with self.assertRaisesRegex(ValueError, "metadata custody changed"):
            self.owner.admit_members((self.first,))

    def test_single_admission_after_batch_keeps_its_independent_full_checks(self):
        self.owner.admit_members((self.first,))
        self.single.complete_checks = self.single.core_checks = 0
        self.owner.admit_member(self.first)
        self.assertEqual(self.single.complete_checks, 2)
        self.assertGreaterEqual(self.single.core_checks, 5)
        self.assertEqual(self.single.loader.instances, [])

    def test_interleaved_batches_and_single_admission_do_not_share_reader(self):
        barrier, lock, seen = threading.Barrier(3), threading.Lock(), {}
        original = self.owner._registered_checks
        def check(path, raw, producer):
            thread = threading.get_ident()
            with lock:
                first = thread not in seen
                if first: seen[thread] = producer
                else: self.assertEqual(seen[thread], producer)
            if first: barrier.wait(timeout=3)
            return original(path, raw, producer)
        self.owner._registered_checks = check
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            tasks = [pool.submit(self.owner.admit_members, (self.first, self.second)),
                     pool.submit(self.owner.admit_members, (self.second, self.first)),
                     pool.submit(self.owner.admit_member, self.first)]
            results = [task.result(timeout=6) for task in tasks]
        self.assertEqual((len(results[0]), len(results[1])), (2, 2))
        self.assertEqual(len({id(value) for value in seen.values()}), 3)
        self.assertEqual(self.single.complete_checks, 6)
        self.assertEqual(self.single.loader.instances, [])


class RegistryPhysicalControls(unittest.TestCase):
    def setUp(self):
        self.fixture = authority.AuthoritySourceControls(); self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.owner, self.registry = self.fixture.owner, self.fixture.sources
        self.path, _ = self.registry.fixture("serial-entropy")

    def test_actual_capture_is_read_on_both_sides_of_metadata_admission(self):
        proof = self.registry.products[str(self.path)]["proof"]
        path = self.fixture.runtime / proof["source_relation"]["original_path"]
        def after(paths):
            result = tuple(self.fixture.metadata[str(p)] for p in paths)
            path.write_bytes(b"changed physical capture during metadata admission")
            return result
        self.owner.admit_members.side_effect = after
        with self.assertRaisesRegex(ValueError, "source or output changed"): self.registry.recheck()

    def test_product_registry_replacement_is_refused(self):
        def after(paths):
            result = tuple(self.fixture.metadata[str(p)] for p in paths)
            self.registry.products[str(self.path)] = copy.copy(self.registry.products[str(self.path)])
            return result
        self.owner.admit_members.side_effect = after
        with self.assertRaisesRegex(ValueError, "registration changed"): self.registry.recheck()

    def test_exception_cannot_leave_a_registry_admission_flag(self):
        self.owner.admit_members.side_effect = ValueError("controlled batch failure")
        with self.assertRaisesRegex(ValueError, "controlled batch failure"): self.registry.recheck()
        self.owner.admit_members.side_effect = lambda paths: tuple(self.fixture.metadata[str(p)] for p in paths)
        self.registry.recheck()
        self.assertFalse(any("admission" in key or "loading" in key for key in self.registry.__dict__))


if __name__ == "__main__":
    unittest.main(verbosity=2)
