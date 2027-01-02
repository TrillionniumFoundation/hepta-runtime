"""Differential PhysicalFile controls; no native or complete-source qualification."""
from __future__ import annotations
import ast
import builtins
from contextlib import contextmanager
import gc
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import sys
import tempfile
import types
import unittest
import weakref
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


def load(path, name):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    # An independent builtin dictionary permits real len rebinding without
    # changing unittest or the other side of the differential control.
    module.__dict__['__builtins__'] = dict(vars(builtins))
    sys.modules[name] = module
    exec(compile(path.read_bytes(), str(path), 'exec', dont_inherit=True), module.__dict__)
    return module


OLD = load(HERE / 'before/public_hia_service_g3.py', '_physical_pin_old')
NEW = load(HERE / 'after/public_hia_service_g3.py', '_physical_pin_new')
BASE = load(HERE.parent / 'source-stamp-candidate-v1/before/public_hia_service_compiler.py',
            '_physical_pin_original_reader')


def outcome(call):
    try:
        return 'return', call()
    except BaseException as error:
        return 'raise', type(error).__module__, type(error).__qualname__, error.args


def hash_calls(call):
    """Observe real builtin SHA calls without replacing a hashing dependency."""
    target = hashlib.sha256
    calls = []
    previous = sys.getprofile()
    def record(frame, event, arg):
        if event == 'c_call' and arg is target:
            calls.append(1)
    sys.setprofile(record)
    try:
        value = call()
    finally:
        sys.setprofile(previous)
    return value, len(calls)


class ReaderCase:
    def __init__(self, module, path, raw, *, fresh=False):
        self.module, self.path, self.raw = module, path, raw
        self.events, self.before_read, self.return_raw = [], None, None
        self.failure, self.stamp_transform = None, None
        def read(selected):
            self.events.append(('read', str(selected)))
            if self.before_read is not None:
                self.before_read()
            if self.failure is not None:
                raise self.failure
            complete = BASE.read_regular(selected)
            self.events.append(('complete', complete))
            return complete if self.return_raw is None else self.return_raw
        self.reader = read
        cls = module.FreshProfileFile if fresh else module.PhysicalFile
        self.owner = cls(path, read)
        original_stamp = self.owner.stamp
        self.stamp_calls = 0
        def stamp():
            self.stamp_calls += 1
            value = original_stamp()
            self.events.append(('stamp', value))
            if self.stamp_transform is not None:
                return self.stamp_transform(self.stamp_calls, value)
            return value
        self.owner.stamp = stamp
        self.events.clear()

    def run(self):
        self.events.clear()
        self.stamp_calls = 0
        return outcome(self.owner.recheck), list(self.events)


class PhysicalBytePinControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='physical-pin-', dir=HERE)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.path = self.root / 'retained.bin'
        self.raw = bytes(range(256)) * 19 + b'complete tail\x00\xff'
        self.path.write_bytes(self.raw)
        self.path.chmod(0o600)
        self.cases = [ReaderCase(module, self.path, self.raw) for module in (OLD, NEW)]

    def both(self):
        results = [case.run() for case in self.cases]
        self.assertEqual(results[0], results[1])
        return results[0]

    @contextmanager
    def limited_issuer(self, maximum_bytes, maximum_records):
        old = NEW._retain_physical_byte_pin, NEW._complete_physical_byte_pin
        NEW._retain_physical_byte_pin, NEW._complete_physical_byte_pin = NEW._physical_byte_pin_issuer(
            maximum_bytes=maximum_bytes, maximum_records=maximum_records)
        try:
            yield
        finally:
            NEW._retain_physical_byte_pin, NEW._complete_physical_byte_pin = old

    def test_01_complete_inverse_and_all_other_methods_unchanged(self):
        report = json.loads((HERE / 'SOURCE.json').read_bytes())
        before = (HERE / 'before/public_hia_service_g3.py').read_bytes()
        after = (HERE / 'after/public_hia_service_g3.py').read_bytes()
        for name, raw in (('before', before), ('after', after)):
            self.assertEqual({'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}, report[name])
        restored = after.decode()
        for change in reversed(report['exact_edits']):
            self.assertEqual(restored.count(change['new']), 1)
            restored = restored.replace(change['new'], change['old'], 1)
        self.assertEqual(restored.encode(), before)
        old = {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(before).body
               if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        new = {node.name: ast.dump(node, include_attributes=False) for node in ast.parse(after).body
               if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        self.assertEqual({name: value for name, value in old.items() if name != 'PhysicalFile'},
                         {name: new[name] for name in old if name != 'PhysicalFile'})
        for name in ('stamp', 'record'):
            old_class = next(n for n in ast.parse(before).body if isinstance(n, ast.ClassDef) and n.name == 'PhysicalFile')
            new_class = next(n for n in ast.parse(after).body if isinstance(n, ast.ClassDef) and n.name == 'PhysicalFile')
            self.assertEqual(ast.dump(next(n for n in old_class.body if n.name == name)),
                             ast.dump(next(n for n in new_class.body if n.name == name)))

    def test_02_every_call_reads_complete_bytes_and_keeps_stamp_order(self):
        for _ in range(4):
            result, events = self.both()
            self.assertEqual(result, ('return', None))
            self.assertEqual([row[0] for row in events], ['stamp', 'read', 'complete', 'stamp'])
            self.assertEqual(events[2][1], self.raw)
            self.assertEqual(len(events[0][1]), 7)

    def test_03_hash_operation_is_reused_only_after_actual_issue(self):
        counts = [hash_calls(case.owner.recheck)[1] for case in self.cases]
        self.assertEqual(counts, [1, 0])
        for case in self.cases:
            case.return_raw = b'x' + self.raw[1:]
        counts = [hash_calls(lambda: outcome(case.owner.recheck))[1] for case in self.cases]
        self.assertEqual(counts, [1, 1])
        self.both()

    def test_04_first_identity_refusal_does_not_call_reader_or_pin(self):
        for case in self.cases:
            case.owner.identity = tuple(-1 for _ in case.owner.identity)
        result, events = self.both()
        self.assertEqual(result[0:3], ('raise', 'builtins', 'ValueError'))
        self.assertEqual([row[0] for row in events], ['stamp'])

    def test_05_reader_exception_precedes_pin_or_second_stamp(self):
        observed = []
        for case in self.cases:
            case.failure = OSError('original reader failure')
            def bad_pin(raw):
                case.events.append(('unexpected-pin',))
                raise LookupError('later pin failure')
            with patch.object(case.module, 'pin', bad_pin):
                observed.append(case.run())
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][0][2:], ('OSError', ('original reader failure',)))
        self.assertEqual([row[0] for row in observed[0][1]], ['stamp', 'read'])

    def test_06_second_identity_refusal_keeps_complete_read_before_it(self):
        for case in self.cases:
            case.stamp_transform = lambda call, value: value if call == 1 else value[:-1] + (value[-1] + 1,)
        result, events = self.both()
        self.assertEqual(result[2], 'ValueError')
        self.assertEqual([row[0] for row in events], ['stamp', 'read', 'complete', 'stamp'])

    def test_07_changed_body_uses_original_pin_and_stops_before_second_stamp(self):
        for candidate in (b'', self.raw[:-1], self.raw + b'late', self.raw[:-1] + b'!'):
            for case in self.cases:
                case.return_raw = candidate
            result, events = self.both()
            self.assertEqual(result[2], 'ValueError')
            self.assertEqual([row[0] for row in events], ['stamp', 'read', 'complete'])

    def test_08_rebound_self_raw_cannot_supply_the_private_digest(self):
        for case in self.cases:
            case.owner.raw = b'forged public raw'
        self.assertEqual(self.both()[0], ('return', None))
        changed = b'different actual returned body'
        for case in self.cases:
            case.owner.raw = changed
            case.return_raw = changed
        self.assertEqual(self.both()[0][2], 'ValueError')

    def test_09_rebound_or_mutated_self_pin_keeps_original_comparison(self):
        for replacement in ({'bytes': len(self.raw), 'sha256': '0' * 64},
                            {'bytes': len(self.raw) + 1, 'sha256': hashlib.sha256(self.raw).hexdigest()},
                            {'bytes': len(self.raw), 'sha256': hashlib.sha256(self.raw).hexdigest(), 'extra': 0}):
            for case in self.cases:
                case.owner.pin = dict(replacement)
            self.assertEqual(self.both()[0][2], 'ValueError')
        for case in self.cases:
            case.owner.pin = OLD.pin(self.raw)
        self.assertEqual(self.both()[0], ('return', None))

    def test_10_pin_callable_replacement_keeps_exact_original_exception_position(self):
        observed = []
        for case in self.cases:
            def bad(raw):
                case.events.append(('pin', raw))
                raise LookupError('replacement pin refusal')
            with patch.object(case.module, 'pin', bad):
                observed.append(case.run())
        self.assertEqual(observed[0], observed[1])
        self.assertEqual([x[0] for x in observed[0][1]], ['stamp', 'read', 'complete', 'pin'])

    def test_11_pin_code_rebinding_keeps_original_exception(self):
        def refuse(raw):
            raise OSError('rebound original pin code')
        observed = []
        for case in self.cases:
            function = case.module.pin
            code = function.__code__
            try:
                function.__code__ = refuse.__code__
                observed.append(case.run())
            finally:
                function.__code__ = code
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][0][2:], ('OSError', ('rebound original pin code',)))

    def test_12_sha_replacement_is_called_once_after_complete_read(self):
        observed = []
        for case in self.cases:
            def bad_sha(raw):
                case.events.append(('sha', raw))
                raise RuntimeError('rebound SHA implementation')
            with patch.object(hashlib, 'sha256', bad_sha):
                observed.append(case.run())
        self.assertEqual(observed[0], observed[1])
        self.assertEqual([x[0] for x in observed[0][1]], ['stamp', 'read', 'complete', 'sha'])

    def test_13_hash_module_property_is_not_observed_by_fast_path_selection(self):
        observed = []
        for case in self.cases:
            class HashProxy:
                @property
                def sha256(self):
                    case.events.append(('sha-property',))
                    raise OSError('hash attribute refusal')
            with patch.object(case.module, 'hashlib', HashProxy()):
                observed.append(case.run())
        self.assertEqual(observed[0], observed[1])
        self.assertEqual([x[0] for x in observed[0][1]], ['stamp', 'read', 'complete', 'sha-property'])

    def test_14_global_len_and_private_builtin_len_keep_original_first_failure(self):
        for location in ('global', 'builtin'):
            observed = []
            for case in self.cases:
                def bad_len(raw):
                    case.events.append(('length', raw))
                    raise ArithmeticError('original length refusal')
                target = case.module.__dict__ if location == 'global' else case.module.pin.__builtins__
                with patch.dict(target, {'len': bad_len}):
                    observed.append(case.run())
            self.assertEqual(observed[0], observed[1])
            self.assertEqual(observed[0][0][2:], ('ArithmeticError', ('original length refusal',)))
            self.assertEqual([x[0] for x in observed[0][1]], ['stamp', 'read', 'complete', 'length'])

    def test_15_pin_lookup_stays_before_reader_and_pin_field_lookup_stays_after_pin(self):
        observed = []
        for case in self.cases:
            original = case.module.pin
            def bad(raw):
                raise RuntimeError('pin installed by reader')
            case.before_read = lambda: setattr(case.module, 'pin', bad)
            try:
                observed.append(case.run())
            finally:
                case.module.pin = original
                case.before_read = None
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][0], ('return', None))
        for module in (OLD, NEW):
            events = []
            class Observed(module.PhysicalFile):
                def __getattribute__(self, name):
                    if name == 'pin':
                        events.append('pin-field')
                        raise OSError('later pin-field access')
                    return super().__getattribute__(name)
            owner = Observed(self.path, BASE.read_regular)
            def bad(raw):
                events.append('pin-call')
                raise LookupError('first pin-call error')
            with patch.object(module, 'pin', bad):
                self.assertEqual(outcome(owner.recheck)[2:], ('LookupError', ('first pin-call error',)))
            self.assertEqual(events, ['pin-call'])

    def test_16_reader_can_change_hash_dependency_before_original_pin_execution(self):
        observed = []
        original = hashlib.sha256
        for case in self.cases:
            def bad(raw):
                case.events.append(('changed-during-read', raw))
                raise OSError('reader replaced hash')
            case.before_read = lambda: setattr(hashlib, 'sha256', bad)
            try:
                observed.append(case.run())
            finally:
                hashlib.sha256 = original
                case.before_read = None
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][0][2:], ('OSError', ('reader replaced hash',)))

    def test_17_exact_bytes_only_custom_equality_is_never_added(self):
        observed = []
        for case in self.cases:
            class Body(bytes):
                def __eq__(self, other):
                    raise AssertionError('bytes subclass equality must not run')
            case.return_raw = Body(self.raw)
            value, count = hash_calls(case.owner.recheck)
            observed.append((value, count))
        self.assertEqual(observed, [(None, 1), (None, 1)])

    def test_18_unissued_owner_and_subclasses_use_original_hash(self):
        for module in (OLD, NEW):
            original = module.PhysicalFile(self.path, BASE.read_regular)
            unissued = object.__new__(module.PhysicalFile)
            unissued.__dict__.update(original.__dict__)
            self.assertEqual(hash_calls(unissued.recheck), (None, 1))
            class Subclass(module.PhysicalFile):
                pass
            owner = Subclass(self.path, BASE.read_regular)
            self.assertEqual(hash_calls(owner.recheck), (None, 1))

    def test_19_fresh_profile_all_nine_fields_and_complete_reads_remain(self):
        self.cases = [ReaderCase(module, self.path, self.raw, fresh=True) for module in (OLD, NEW)]
        result, events = self.both()
        self.assertEqual(result, ('return', None))
        self.assertEqual(len(events[0][1]), 9)
        for index in range(9):
            for case in self.cases:
                case.stamp_transform = lambda call, value, index=index: value[:index] + (value[index] + 1,) + value[index + 1:]
            result, events = self.both()
            self.assertEqual(result[2], 'ValueError')
            self.assertEqual([x[0] for x in events], ['stamp'])

    def test_20_original_inode_byte_fifo_and_symlink_refusals(self):
        self.path.write_bytes(b'changed')
        self.assertEqual(self.both()[0][2], 'ValueError')
        self.path.write_bytes(self.raw)
        self.cases = [ReaderCase(module, self.path, self.raw) for module in (OLD, NEW)]
        replacement = self.root / 'replacement'
        replacement.write_bytes(self.raw)
        replacement.replace(self.path)
        self.assertEqual(self.both()[0][2], 'ValueError')
        for kind in ('fifo', 'symlink'):
            other = self.root / kind
            if kind == 'fifo':
                os.mkfifo(other)
            else:
                other.symlink_to(self.path)
            results = [outcome(lambda module=module: module.PhysicalFile(other, BASE.read_regular))
                       for module in (OLD, NEW)]
            self.assertEqual(results[0], results[1])
            self.assertEqual(results[0][2], 'ValueError')

    def test_21_late_read_or_stamp_failure_never_issues_a_reusable_owner(self):
        with self.limited_issuer(1 << 20, 10):
            owner = object.__new__(NEW.PhysicalFile)
            initial = self.path.lstat()
            signature = tuple(getattr(initial, name) for name in
                ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_size', 'st_mtime_ns', 'st_ctime_ns'))
            count = [0]
            def stamp():
                count[0] += 1
                return signature if count[0] == 1 else signature[:-1] + (signature[-1] + 1,)
            owner.stamp = stamp
            with self.assertRaisesRegex(ValueError, 'file changed during capture'):
                owner.__init__(self.path, BASE.read_regular)
            owner.stamp = lambda: signature
            self.assertEqual(hash_calls(owner.recheck), (None, 1))

    def test_22_byte_cap_and_record_cap_use_the_complete_original_path(self):
        for cap, records in ((len(self.raw) - 1, 10), (0, 10), (len(self.raw), 0)):
            with self.limited_issuer(cap, records):
                owner = NEW.PhysicalFile(self.path, BASE.read_regular)
                self.assertEqual(hash_calls(owner.recheck), (None, 1))
        with self.limited_issuer(len(self.raw), 1):
            first = NEW.PhysicalFile(self.path, BASE.read_regular)
            second = NEW.PhysicalFile(self.path, BASE.read_regular)
            self.assertEqual(hash_calls(first.recheck), (None, 0))
            self.assertEqual(hash_calls(second.recheck), (None, 1))

    def test_23_weak_owner_release_reclaims_capacity_without_leaking_owner(self):
        with self.limited_issuer(len(self.raw), 1):
            first = NEW.PhysicalFile(self.path, BASE.read_regular)
            ref = weakref.ref(first)
            self.assertEqual(hash_calls(first.recheck), (None, 0))
            del first
            gc.collect()
            self.assertIsNone(ref())
            second = NEW.PhysicalFile(self.path, BASE.read_regular)
            self.assertEqual(hash_calls(second.recheck), (None, 0))

    def test_24_limits_are_exact_int_and_never_expand_production_bound(self):
        for value in (True, False, -1, 1.0, None, '1', (256 << 20) + 1):
            with self.subTest(value=value), self.assertRaises(ValueError):
                NEW._physical_byte_pin_issuer(maximum_bytes=value)
        for value in (True, False, -1, 1.0, None, '1', 8193):
            with self.subTest(value=value), self.assertRaises(ValueError):
                NEW._physical_byte_pin_issuer(maximum_records=value)

    def test_25_copied_pin_values_do_not_alias_private_cached_dict_or_string(self):
        owner = self.cases[1].owner
        first = NEW._complete_physical_byte_pin(NEW.pin, owner, self.raw)
        second = NEW._complete_physical_byte_pin(NEW.pin, owner, self.raw)
        self.assertEqual(first, second)
        self.assertIsNot(first, second)
        self.assertIsNot(first['sha256'], second['sha256'])
        first['sha256'] = '0' * 64
        first['bytes'] = 0
        self.assertEqual(NEW._complete_physical_byte_pin(NEW.pin, owner, self.raw), OLD.pin(self.raw))

    def test_26_actual_child_process_does_not_reuse_parent_issuance(self):
        owner = self.cases[1].owner
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                result, count = hash_calls(owner.recheck)
                os.write(write_fd, json.dumps({'result': result, 'hash_calls': count}).encode())
                os._exit(0)
            except BaseException:
                os._exit(1)
        os.close(write_fd)
        reaped = False
        try:
            ready, _, _ = select.select([read_fd], [], [], 5)
            self.assertTrue(ready, 'bounded child control did not publish')
            value = json.loads(os.read(read_fd, 65536))
            child, status = os.waitpid(pid, 0)
            reaped = True
            self.assertEqual((child, status), (pid, 0))
            self.assertEqual(value, {'result': None, 'hash_calls': 1})
        finally:
            os.close(read_fd)
            if not reaped:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        self.assertEqual(hash_calls(owner.recheck), (None, 0))

    def test_27_original_first_failed_capture_stops_later_capture(self):
        observed = []
        for case in self.cases:
            case.return_raw = b'x' + self.raw[1:]
            events = []
            class Later:
                def recheck(self):
                    events.append('later')
                    raise FileNotFoundError('later capture')
            def check():
                for capture in (case.owner, Later()):
                    capture.recheck()
            observed.append((outcome(check), events))
        self.assertEqual(observed[0], observed[1])
        self.assertEqual(observed[0][0][2], 'ValueError')
        self.assertEqual(observed[0][1], [])

    def test_28_authored_profile_field_refusals_still_precede_all_child_reads(self):
        def fixture(module):
            profile = object.__new__(module.AuthoredProfile)
            profile.root = self.root
            profile._bound_root = self.root
            reads = []
            def read(path):
                reads.append(str(path))
                return BASE.read_regular(path)
            roles = ('named', 'original', 'candidate_file', 'profile_file', 'report_file')
            children = []
            for role in roles:
                path = self.root / (role + '.json')
                if not path.exists():
                    path.write_bytes(b'{}\n')
                child = module.FreshProfileFile(path, read)
                setattr(profile, role, child)
                children.append(child)
            selection = object()
            rows = {child.path.name: (child.identity, child.pin['bytes'], child.pin['sha256'])
                    for child in children[2:]}
            profile.tree = types.SimpleNamespace(root=self.root, files=rows, selection=selection,
                                                 recheck=lambda: None)
            profile._bound_readers = (profile.named, profile.original, profile.tree,
                profile.candidate_file, profile.profile_file, profile.report_file, selection)
            profile._bound_file_fields = tuple((child, child.path, child.read, child.identity, child.raw,
                child.pin, tuple(sorted(child.pin.items()))) for child in children)
            profile._bound_files = tuple(sorted(rows.items()))
            profile.profile = profile.report = {}
            profile._profile_raw = profile._report_raw = module.encoded_profile({})
            reads.clear()
            return profile, children, reads
        for role_index in range(5):
            for field in ('raw', 'pin', 'path', 'identity', 'read', 'pin-content'):
                observed = []
                for module in (OLD, NEW):
                    profile, children, reads = fixture(module)
                    child = children[role_index]
                    if field == 'raw': child.raw = bytes(bytearray(child.raw))
                    elif field == 'pin': child.pin = dict(child.pin)
                    elif field == 'path': child.path = Path(str(child.path))
                    elif field == 'identity': child.identity = tuple(list(child.identity))
                    elif field == 'read': child.read = BASE.read_regular
                    else: child.pin['sha256'] = '0' * 64
                    observed.append((outcome(profile.recheck), list(reads)))
                self.assertEqual(observed[0], observed[1])
                self.assertEqual(observed[0][0][2], 'ValueError')
                self.assertEqual(observed[0][1], [])

    def test_29_failed_read_cannot_replace_initial_private_body(self):
        owner = self.cases[1].owner
        self.cases[1].failure = OSError('read failure')
        self.assertEqual(outcome(owner.recheck)[2:], ('OSError', ('read failure',)))
        self.cases[1].failure = None
        self.assertEqual(hash_calls(owner.recheck), (None, 0))
        self.cases[1].return_raw = b'changed body'
        self.assertEqual(outcome(owner.recheck)[2], 'ValueError')
        self.cases[1].return_raw = None
        self.assertEqual(hash_calls(owner.recheck), (None, 0))


    def test_30_unknown_metaclass_equality_is_not_an_original_operation(self):
        observed = []
        for module in (OLD, NEW):
            class AdversarialMeta(type):
                def __eq__(cls, other):
                    raise OSError('unknown metaclass equality was consulted')
                __hash__ = type.__hash__
            class Unknown(module.PhysicalFile, metaclass=AdversarialMeta):
                pass
            def construct_and_check():
                owner = Unknown(self.path, BASE.read_regular)
                owner.recheck()
                return 'complete'
            observed.append(outcome(construct_and_check))
        self.assertEqual(observed[0], observed[1])


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(PhysicalBytePinControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('every physical-byte differential control must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
