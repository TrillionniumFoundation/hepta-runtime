"""Actual thread, exception and held-lock fork controls for the private issuer."""
import gc
import hashlib
import inspect
import json
import os
from pathlib import Path
import select
import signal
import sys
import tempfile
import threading
import types
import unittest
import warnings
import weakref

HERE = Path(__file__).resolve().parent


def load(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


race = load(HERE / 'reproduce_capacity_race.py', '_actual_capacity_control')


def hash_calls(call):
    target, previous, count = hashlib.sha256, sys.getprofile(), [0]
    def profile(frame, event, arg):
        if event == 'c_call' and arg is target:
            count[0] += 1
    sys.setprofile(profile)
    try:
        value = call()
    finally:
        sys.setprofile(previous)
    return value, count[0]


class ConcurrentIssuanceControls(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='private-issuer-concurrency-')
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / 'retained.bin'
        self.raw = bytes(range(256)) * 16
        self.path.write_bytes(self.raw)
        self.module = load(HERE / 'after/public_hia_service_g3.py', '_concurrent_physical_pin')
        self.retain, self.complete = self.module._physical_byte_pin_issuer(
            maximum_bytes=len(self.raw), maximum_records=1)
        self.module._retain_physical_byte_pin = self.retain
        self.module._complete_physical_byte_pin = self.complete
        state = inspect.getclosurevars(self.retain).nonlocals
        self.issued, self.lock = state['issued'], state['lock']

    def test_01_byte_quota_is_reserved_before_actual_hash_releases_gil(self):
        report = race.run(self.module, maximum_bytes=4096, maximum_records=2)
        self.assertEqual(report['held_bytes'], 4096)
        self.assertEqual(report['issued_records'], 1)
        self.assertEqual(report['constructor_count'], 2)
        self.assertEqual(report['events'], ['first:private-sha-entered',
            'second:constructor-completed', 'first:constructor-completed'])

    def test_02_record_quota_is_reserved_independently_of_byte_quota(self):
        report = race.run(self.module, maximum_bytes=8192, maximum_records=1)
        self.assertEqual(report['held_bytes'], 4096)
        self.assertEqual(report['issued_records'], 1)
        self.assertEqual(report['constructor_count'], 2)
        self.assertEqual(report['threads_alive'], [False, False])

    def test_03_incomplete_issuance_cannot_supply_a_pin(self):
        owner = object.__new__(self.module.PhysicalFile)
        entered, release, errors = threading.Event(), threading.Event(), []
        target, code = hashlib.sha256, self.retain.__code__
        def worker():
            def profile(frame, event, arg):
                if event == 'c_call' and arg is target and frame.f_code is code:
                    entered.set()
                    if not release.wait(5):
                        raise TimeoutError('bounded pending-digest control expired')
            sys.setprofile(profile)
            try:
                owner.__init__(self.path, Path.read_bytes)
            except BaseException as error:
                errors.append((type(error).__qualname__, str(error)))
            finally:
                sys.setprofile(None)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
        try:
            self.assertTrue(entered.wait(5))
            self.assertEqual(len(self.issued), 1)
            self.assertIs(next(iter(self.issued.values()))[3], None)
            self.assertEqual(hash_calls(owner.recheck), (None, 1))
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(hash_calls(owner.recheck), (None, 0))

    def test_04_exceptions_before_and_after_actual_hash_revoke_the_reservation(self):
        target, code = hashlib.sha256, self.retain.__code__
        for failure_event in ('c_call', 'c_return'):
            previous = sys.getprofile()
            def profile(frame, event, arg):
                if event == failure_event and arg is target and frame.f_code is code:
                    raise ArithmeticError('controlled private hash boundary failure')
            sys.setprofile(profile)
            try:
                with self.assertRaisesRegex(ArithmeticError, 'controlled private hash boundary failure'):
                    self.module.PhysicalFile(self.path, Path.read_bytes)
            finally:
                sys.setprofile(previous)
            self.assertEqual(self.issued, {})
            owner = self.module.PhysicalFile(self.path, Path.read_bytes)
            self.assertEqual(hash_calls(owner.recheck), (None, 0))
            del owner
            gc.collect()
            self.assertEqual(self.issued, {})

    def test_05_original_pin_exception_occurs_before_any_reservation(self):
        original, calls = self.module.pin, []
        def refuse(raw):
            calls.append(raw)
            raise LookupError('original pin refusal has priority')
        self.module.pin = refuse
        try:
            with self.assertRaisesRegex(LookupError, 'original pin refusal has priority'):
                self.module.PhysicalFile(self.path, Path.read_bytes)
        finally:
            self.module.pin = original
        self.assertEqual(calls, [self.raw])
        self.assertEqual(self.issued, {})

    def test_06_weak_reclamation_is_reentrant_and_releases_both_quotas(self):
        owner = self.module.PhysicalFile(self.path, Path.read_bytes)
        reference = weakref.ref(owner)
        with self.lock:
            del owner
            gc.collect()
            self.assertIsNone(reference())
            self.assertEqual(self.issued, {})
        new_owner = self.module.PhysicalFile(self.path, Path.read_bytes)
        self.assertEqual(hash_calls(new_owner.recheck), (None, 0))

    def held_lock_fork(self, action):
        owner = self.module.PhysicalFile(self.path, Path.read_bytes)
        reference = weakref.ref(owner)
        locked, release, holder_errors = threading.Event(), threading.Event(), []
        lock = self.lock
        def hold():
            try:
                with lock:
                    locked.set()
                    if not release.wait(10):
                        raise TimeoutError('bounded parent lock-holder expired')
            except BaseException as error:
                holder_errors.append((type(error).__qualname__, str(error)))
        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        read_fd, write_fd = os.pipe()
        pid, reaped = None, False
        try:
            self.assertTrue(locked.wait(5))
            with warnings.catch_warnings(record=True):
                warnings.simplefilter('always')
                pid = os.fork()
            if pid == 0:
                try:
                    os.close(read_fd)
                    if action == 'complete':
                        value, calls = hash_calls(owner.recheck)
                        expected = {'result': value, 'hash_calls': calls}
                    elif action == 'retain':
                        child_owner = self.module.PhysicalFile(self.path, Path.read_bytes)
                        value, calls = hash_calls(child_owner.recheck)
                        expected = {'result': value, 'hash_calls': calls}
                        del child_owner
                    else:
                        expected = {'release_before_other_issuer_calls': True}
                    del owner
                    gc.collect()
                    expected.update(records=len(self.issued), parent_owner_released=reference() is None)
                    os.write(write_fd, json.dumps(expected).encode())
                    os._exit(0)
                except BaseException as error:
                    os.write(write_fd, json.dumps({'error': type(error).__qualname__, 'message': str(error)}).encode())
                    os._exit(1)
            os.close(write_fd)
            write_fd = None
            ready, _, _ = select.select([read_fd], [], [], 5)
            self.assertTrue(ready, 'child used inherited held lock')
            value = json.loads(os.read(read_fd, 65536))
            child, status = os.waitpid(pid, 0)
            reaped = True
            self.assertEqual((child, status), (pid, 0), value)
            self.assertEqual(value['records'], 0)
            self.assertIs(value['parent_owner_released'], True)
            if action in ('complete', 'retain'):
                self.assertIsNone(value['result'])
                self.assertEqual(value['hash_calls'], 1)
            else:
                self.assertIs(value['release_before_other_issuer_calls'], True)
        finally:
            if write_fd is not None:
                os.close(write_fd)
            os.close(read_fd)
            if pid not in (None, 0) and not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
            release.set()
            holder.join(5)
        self.assertFalse(holder.is_alive())
        self.assertEqual(holder_errors, [])
        self.assertEqual(len(self.issued), 1)
        self.assertEqual(hash_calls(owner.recheck), (None, 0))
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)

    def test_07_child_recheck_avoids_a_lock_held_by_a_vanished_thread(self):
        self.held_lock_fork('complete')

    def test_08_child_weak_callback_avoids_a_lock_held_by_a_vanished_thread(self):
        self.held_lock_fork('release')

    def test_09_child_constructor_avoids_a_lock_held_by_a_vanished_thread(self):
        self.held_lock_fork('retain')


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(ConcurrentIssuanceControls))
    assert result.testsRun == 9 and not result.skipped and not result.expectedFailures
    raise SystemExit(0 if result.wasSuccessful() else 1)
