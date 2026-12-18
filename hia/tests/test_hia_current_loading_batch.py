# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Atomic complete-batch loading controls; synthetic products, no HIA entry."""
from __future__ import annotations
import concurrent.futures
import importlib.util
from pathlib import Path
import sys
import threading
import types
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("batch_loading_fixtures", HERE / "test_hia_current_loading_transaction.py")
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)
current = fixture.current


class LoadingBatchControls(unittest.TestCase):
    def setUp(self):
        self.single = fixture.LoadingTransactionControls()
        self.single.setUp()
        self.addCleanup(self.single.doCleanups)
        self.owner, self.first = self.single.owner, self.single.path
        f = self.single.fixture
        self.second = self.owner._compile_admitted("second", f.source_path, f.source_raw, "standard")
        self.single.complete_checks = self.single.core_checks = 0

    def test_complete_batch_uses_two_checks_and_returns_every_actual_class(self):
        modules = self.owner.open_modules([self.first, self.second])
        self.assertEqual(len(modules), 2)
        self.assertTrue(all(type(item) is self.single.loader.NativeModule for item in modules))
        self.assertEqual((self.single.complete_checks, self.single.core_checks), (2, 2))
        for item in modules:
            item.close()

    def test_duplicate_empty_unbounded_and_nonsequence_batches_refuse_before_admission(self):
        for paths in ([], [self.first, self.first], [self.first] * 257, iter([self.first])):
            with self.subTest(paths=type(paths)), self.assertRaises(ValueError):
                self.owner.open_modules(paths)
        self.assertEqual(self.single.complete_checks, 0)
        self.assertEqual(self.single.loader.instances, [])

    def test_unregistered_later_member_prevents_all_mapping(self):
        foreign = self.first.parent / "unregistered.json"
        foreign.write_bytes(self.first.read_bytes())
        with self.assertRaises(ValueError):
            self.owner.open_modules([self.first, foreign])
        self.assertEqual(self.single.loader.instances, [])

    def test_later_constructor_failure_closes_every_allocated_member(self):
        def after(module, path):
            if path == self.second:
                raise ValueError("second constructor failed")
        self.single.loader.after = after
        with self.assertRaisesRegex(ValueError, "second constructor failed"):
            self.owner.open_modules([self.first, self.second])
        self.assertEqual(len(self.single.loader.instances), 2)
        self.assertTrue(all(item.closed for item in self.single.loader.instances))

    def test_runtime_drift_after_later_mapping_closes_entire_batch(self):
        def after(module, path):
            if path == self.second:
                self.single.runtime_source.write_bytes(b"changed Runtime")
        self.single.loader.after = after
        with self.assertRaisesRegex(ValueError, "Runtime source changed"):
            self.owner.open_modules([self.first, self.second])
        self.assertTrue(all(item.closed for item in self.single.loader.instances))
        self.assertEqual(len(self.single.loader.instances), 2)

    def test_interleaved_batch_and_single_open_have_no_shared_context(self):
        barrier = threading.Barrier(2)
        def before(module, path):
            if path == self.first:
                barrier.wait(timeout=3)
        self.single.loader.before = before
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            batch = pool.submit(self.owner.open_modules, [self.first, self.second])
            one = pool.submit(self.owner.open_module, self.first)
            modules = (*batch.result(timeout=5), one.result(timeout=5))
        self.assertEqual(len({id(item) for item in modules}), 3)
        self.assertEqual((self.single.complete_checks, self.single.core_checks), (4, 4))
        for item in modules:
            item.close()

    def test_one_close_error_does_not_skip_other_close_attempts(self):
        def close(module):
            module.closed = True
            module._address = None
            closed.append(module)
            if len(closed) == 1:
                raise OSError("controlled first munmap refusal")
        closed = []
        self.single.loader.NativeModule.close = close
        self.owner._native_close = close
        self.single.loader.after = lambda *args: self.single.runtime_source.write_bytes(b"changed")
        with self.assertRaises(BaseExceptionGroup) as error:
            self.owner.open_modules([self.first, self.second])
        self.assertEqual(len(error.exception.exceptions), 2)
        self.assertEqual(len(closed), 2)
        self.assertTrue(all(item.closed for item in self.single.loader.instances))

    def test_two_different_batches_have_independent_per_member_callbacks(self):
        barrier, lock, arrived = threading.Barrier(2), threading.Lock(), set()
        def before(module, path):
            thread = threading.get_ident()
            with lock:
                first = thread not in arrived
                arrived.add(thread)
            if first:
                barrier.wait(timeout=3)
        self.single.loader.before = before
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            a = pool.submit(self.owner.open_modules, [self.first, self.second])
            b = pool.submit(self.owner.open_modules, [self.second, self.first])
            modules = (*a.result(timeout=5), *b.result(timeout=5))
        self.assertEqual(len({id(item) for item in modules}), 4)
        self.assertEqual((self.single.complete_checks, self.single.core_checks), (4, 4))
        for item in modules:
            item.close()

    def test_actual_first_rx_mapping_is_closed_when_second_constructor_refuses(self):
        original = (fixture.fixtures.ROOT / current.LEGACY_LOADER).read_bytes()
        derived, _ = current.rebase_current_loader(original, self.single.fixture.source_identity["commit"])
        loader = types.ModuleType("actual_original_batch_loader_control")
        exec(compile(derived, "actual-original-batch-loader", "exec", dont_inherit=True), loader.__dict__)
        self.single.install(loader)
        instances = []
        def profile(frame, event, arg):
            if event == "return" and frame.f_code is loader.NativeModule.__init__.__code__:
                module = frame.f_locals["self"]
                if getattr(module, "_address", None) is not None:
                    instances.append(module)
                    if len(instances) == 1:
                        (self.second.parent / "module.image.bin").write_bytes(b"replaced image")
        previous = sys.getprofile()
        sys.setprofile(profile)
        try:
            with self.assertRaisesRegex(ValueError, "image identity mismatch"):
                self.owner.open_modules([self.first, self.second])
        finally:
            sys.setprofile(previous)
        self.assertEqual(len(instances), 1)
        self.assertIsNone(instances[0]._address)
        self.assertIsNone(instances[0]._entry)

    def test_actual_all_rx_mappings_close_after_final_full_refusal(self):
        original = (fixture.fixtures.ROOT / current.LEGACY_LOADER).read_bytes()
        derived, _ = current.rebase_current_loader(original, self.single.fixture.source_identity["commit"])
        loader = types.ModuleType("actual_final_batch_loader_control")
        exec(compile(derived, "actual-final-batch-loader", "exec", dont_inherit=True), loader.__dict__)
        self.single.install(loader)
        instances = []
        check = self.owner._recheck
        def final_check():
            check()
            if self.single.complete_checks == 2:
                raise ValueError("final whole-batch refusal")
        self.owner._recheck = final_check
        def profile(frame, event, arg):
            if event == "return" and frame.f_code is loader.NativeModule.__init__.__code__:
                instances.append(frame.f_locals["self"])
        previous = sys.getprofile()
        sys.setprofile(profile)
        try:
            with self.assertRaisesRegex(ValueError, "whole-batch refusal"):
                self.owner.open_modules([self.first, self.second])
        finally:
            sys.setprofile(previous)
        self.assertEqual(len(instances), 2)
        self.assertTrue(all(item._address is None and item._entry is None for item in instances))


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(LoadingBatchControls))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 10 and not any(
        (result.skipped, result.expectedFailures, result.unexpectedSuccesses)) else 1)
