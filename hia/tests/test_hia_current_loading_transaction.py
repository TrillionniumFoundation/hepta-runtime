# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Loading transaction controls: real files, isolated callbacks, no HIA calls.

The native products/custody in these unit fixtures are synthetic. One control
opens and closes the actual original sealed RX loader but never invokes its
entry. These tests grant no compiler, producer or behavior qualification.
"""
from __future__ import annotations
import concurrent.futures
import copy
import importlib.util
from pathlib import Path
import sys
import threading
import types
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("loading_transaction_fixtures", HERE / "test_hia_current_public_g3.py")
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
current = fixtures.current

FAKE_LOADER = '''
class NativeModule:
    def __init__(self, path, *, manifest_sha256):
        self._address = None
        self.closed = False
        before(self, path)
        _admit_current_custody(path, current.read(path), current.json.loads(current.read(path)))
        self._address = object()
        instances.append(self)
        after(self, path)
    def close(self):
        self.closed = True
        self._address = None
'''


class LoadingTransactionControls(unittest.TestCase):
    def setUp(self):
        fixture = fixtures.CurrentPublicG3Controls()
        fixture.setUp()
        self.addCleanup(fixture.doCleanups)
        self.fixture = fixture
        self.owner, _ = fixture.owner()
        self.path = self.owner._compile_admitted("sample", fixture.source_path, fixture.source_raw, "standard")
        self.owner._core.descriptor = copy.deepcopy(fixture.descriptor)
        self.owner.runtime = fixture.root / "runtime"
        (self.owner.runtime / "native").mkdir(parents=True)
        (self.owner.runtime / current.BINDING).write_bytes(b"synthetic complete source binding\n")
        self.runtime_source = self.owner.runtime / "source.py"
        self.runtime_source.write_bytes(b"original source bytes\n")
        self.owner.binding = {"sources": {"source.py": current.pin(self.runtime_source.read_bytes())}}
        self.runtime_raw = {p: p.read_bytes() for p in (self.runtime_source, self.owner.runtime / current.BINDING)}
        self.core_check = self.owner._core._recheck
        self.count_lock = threading.Lock()
        self.complete_checks = 0
        self.core_checks = 0
        def core():
            with self.count_lock:
                self.core_checks += 1
            self.core_check()
        def complete():
            with self.count_lock:
                self.complete_checks += 1
            core()
            for p, raw in self.runtime_raw.items():
                if current.read(p) != raw:
                    raise ValueError("actual Runtime source changed")
        self.owner._core._recheck = core
        def bootstrap():
            core()
            return copy.deepcopy(fixture.descriptor)
        self.owner._core.bootstrap = bootstrap
        self.owner._recheck = complete
        self.loader = types.ModuleType("synthetic_loading_transaction_loader")
        self.loader.__dict__.update(current=current, before=lambda *a: None,
            after=lambda *a: None, instances=[])
        exec(compile(FAKE_LOADER, "synthetic-loader.py", "exec", dont_inherit=True), self.loader.__dict__)
        self.install(self.loader)

    def install(self, loader):
        self.owner._loader = loader
        loader._admit_current_custody = self.owner._admit_current_loader
        self.owner._native_type = loader.NativeModule
        self.owner._native_init = loader.NativeModule.__init__
        self.owner._native_close = loader.NativeModule.close

    def test_two_complete_checks_with_each_local_relation_still_read(self):
        observed = []
        original = self.owner._registered_checks
        def registered(*a):
            observed.append(a[:2])
            return original(*a)
        self.owner._registered_checks = registered
        result = self.owner.open_module(self.path)
        self.assertIs(type(result), self.loader.NativeModule)
        self.assertEqual((self.complete_checks, self.core_checks), (2, 2))
        self.assertEqual(len(observed), 3)
        self.assertTrue(all(row == (self.path, self.path.read_bytes()) for row in observed))
        result.close()

    def test_original_constructor_code_and_shared_callback_are_unchanged(self):
        original, callback = self.loader.NativeModule.__init__, self.loader._admit_current_custody
        module = self.owner.open_module(self.path)
        self.assertIs(self.loader.NativeModule.__init__, original)
        self.assertIs(self.loader._admit_current_custody, callback)
        self.assertEqual(original.__globals__["_admit_current_custody"], callback)
        module.close()

    def test_complete_postcheck_refusal_closes_created_instance(self):
        self.loader.after = lambda *a: self.runtime_source.write_bytes(b"changed source bytes!\n")
        with self.assertRaisesRegex(ValueError, "Runtime source changed"):
            self.owner.open_module(self.path)
        self.assertEqual(len(self.loader.instances), 1)
        self.assertTrue(self.loader.instances[0].closed)
        self.assertIsNone(self.loader.instances[0]._address)

    def test_original_producer_mutation_after_mapping_is_refused_and_closed(self):
        path = self.fixture.producer / "bridge.json"
        self.loader.after = lambda *a: path.write_bytes(b"changed physical producer")
        with self.assertRaisesRegex(ValueError, "original producer directory changed"):
            self.owner.open_module(self.path)
        self.assertTrue(self.loader.instances[0].closed)

    def test_same_bytes_runtime_rewrite_is_not_hidden_by_hashes(self):
        self.loader.after = lambda *a: self.runtime_source.write_bytes(self.runtime_raw[self.runtime_source])
        with self.assertRaisesRegex(ValueError, "custody changed before returning"):
            self.owner.open_module(self.path)
        self.assertTrue(self.loader.instances[0].closed)

    def test_same_bytes_runtime_inode_replacement_is_refused(self):
        def replace(*a):
            path = self.runtime_source.with_suffix(".replacement")
            path.write_bytes(self.runtime_raw[self.runtime_source])
            path.replace(self.runtime_source)
        self.loader.after = replace
        with self.assertRaisesRegex(ValueError, "custody changed before returning"):
            self.owner.open_module(self.path)
        self.assertTrue(self.loader.instances[0].closed)

    def test_public_copy_drift_after_mapping_does_not_escape_producer_checks(self):
        image = self.path.parent / "module.image.bin"
        self.loader.after = lambda *a: image.write_bytes(b"other image")
        with self.assertRaisesRegex(ValueError, "source/image relation differs"):
            self.owner.open_module(self.path)
        self.assertTrue(self.loader.instances[0].closed)

    def test_constructor_exception_closes_mapping_and_next_open_is_independent(self):
        def fail(*a):
            raise RuntimeError("constructor failed after allocation")
        self.loader.after = fail
        with self.assertRaisesRegex(RuntimeError, "after allocation"):
            self.owner.open_module(self.path)
        self.assertTrue(self.loader.instances[0].closed)
        self.loader.after = lambda *a: None
        result = self.owner.open_module(self.path)
        self.assertFalse(result.closed)
        result.close()

    def test_before_mapping_failure_does_not_create_a_native_instance(self):
        self.loader.before = lambda *a: (self.fixture.producer / "bridge.json").write_bytes(b"drift")
        with self.assertRaises(ValueError):
            self.owner.open_module(self.path)
        self.assertEqual(self.loader.instances, [])

    def test_concurrent_opens_have_independent_callbacks_and_descriptors(self):
        barrier = threading.Barrier(2)
        self.loader.before = lambda *a: barrier.wait(timeout=3)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.owner.open_module, self.path) for _ in range(2)]
            modules = [future.result(timeout=5) for future in futures]
        self.assertEqual(len({id(item) for item in modules}), 2)
        self.assertEqual((self.complete_checks, self.core_checks), (4, 4))
        for item in modules:
            item.close()

    def test_other_thread_public_admission_never_borrows_open_checks(self):
        def independent(*a):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                metadata = pool.submit(self.owner.admit_member, self.path).result(timeout=5)
            self.assertEqual(metadata["compiler_custody"], self.fixture.descriptor)
        self.loader.before = independent
        result = self.owner.open_module(self.path)
        # Open has 2 full checks; public admission retains 2 full + 3 core checks.
        self.assertEqual((self.complete_checks, self.core_checks), (4, 7))
        result.close()

    def custom_constructor(self, body):
        namespace = self.loader.__dict__
        exec(compile("def replacement(self, path, *, manifest_sha256):\n" +
            "\n".join("    " + line for line in body.splitlines()) + "\n", "controlled-constructor", "exec"), namespace)
        namespace["NativeModule"].__init__ = namespace["replacement"]
        self.owner._native_init = namespace["replacement"]

    def test_callback_cannot_be_used_after_the_operation_returns(self):
        self.custom_constructor('saved.append(_admit_current_custody)\n'
            'self._address = None\nself.closed = False\n'
            '_admit_current_custody(path, current.read(path), current.json.loads(current.read(path)))')
        self.loader.saved = []
        result = self.owner.open_module(self.path)
        with self.assertRaisesRegex(ValueError, "escaped its synchronous"):
            self.loader.saved[0](self.path, self.path.read_bytes(), current.json.loads(self.path.read_bytes()))
        result.close()

    def test_callback_wrong_thread_refuses_before_mapping(self):
        self.custom_constructor('self._address = None\n'
            'with executor.ThreadPoolExecutor(max_workers=1) as pool:\n'
            '    pool.submit(_admit_current_custody, path, current.read(path), current.json.loads(current.read(path))).result(timeout=3)')
        self.loader.executor = concurrent.futures
        with self.assertRaisesRegex(ValueError, "escaped its synchronous"):
            self.owner.open_module(self.path)

    def test_double_callback_and_missing_callback_are_refused(self):
        for calls in (0, 2):
            with self.subTest(calls=calls):
                self.custom_constructor('self._address = object()\nself.closed = False\ninstances.append(self)\n' +
                    '\n'.join('_admit_current_custody(path, current.read(path), current.json.loads(current.read(path)))'
                              for _ in range(calls)))
                with self.assertRaises(ValueError):
                    self.owner.open_module(self.path)
                self.assertTrue(self.loader.instances[-1].closed)

    def test_shared_constructor_replacement_is_refused_before_execution(self):
        executed = []
        self.loader.NativeModule.__init__ = lambda *a, **k: executed.append(True)
        with self.assertRaisesRegex(ValueError, "constructor changed"):
            self.owner.open_module(self.path)
        self.assertEqual(executed, [])

    def test_direct_loader_keeps_full_independent_callback(self):
        module = self.loader.NativeModule(self.path, manifest_sha256=current.pin(self.path.read_bytes())["sha256"])
        self.assertEqual((self.complete_checks, self.core_checks), (2, 5))
        module.close()

    def test_actual_original_rx_mapping_is_closed_on_final_refusal_without_entry_call(self):
        raw = (fixtures.ROOT / current.LEGACY_LOADER).read_bytes()
        derived, _ = current.rebase_current_loader(raw, self.fixture.source_identity["commit"])
        loader = types.ModuleType("actual_original_sealed_loader_control")
        exec(compile(derived, "actual-original-loader-control", "exec", dont_inherit=True), loader.__dict__)
        self.install(loader)
        instances = []
        original_check = self.owner._recheck
        def check():
            original_check()
            if self.complete_checks == 2:
                raise ValueError("actual final custody refusal")
        self.owner._recheck = check
        def profile(frame, event, arg):
            if event == "return" and frame.f_code is loader.NativeModule.__init__.__code__:
                instances.append(frame.f_locals["self"])
        prior = sys.getprofile()
        sys.setprofile(profile)
        try:
            with self.assertRaisesRegex(ValueError, "actual final custody refusal"):
                self.owner.open_module(self.path)
        finally:
            sys.setprofile(prior)
        self.assertEqual(len(instances), 1)
        self.assertIsNone(instances[0]._address)
        self.assertIsNone(instances[0]._entry)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(LoadingTransactionControls)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 17
        and not result.skipped and not result.expectedFailures and not result.unexpectedSuccesses else 1)
