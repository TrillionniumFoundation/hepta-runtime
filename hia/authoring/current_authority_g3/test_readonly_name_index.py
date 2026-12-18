"""Actual file/readback equivalence for an indexed immutable name domain."""
from __future__ import annotations
import ast
import concurrent.futures
import hashlib
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent


def module(name, path, raw):
    result = types.ModuleType(name)
    result.__file__ = str(path)
    exec(compile(raw, str(path), 'exec', dont_inherit=True), result.__dict__)
    return result


class NameIndexTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='hia-name-index-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        source = HERE / 'readonly_capsule.py'
        self.original_raw = source.read_bytes()
        program_path = HERE / 'readonly_semantics.py'
        self.program = module('_index_program', program_path, program_path.read_bytes())
        self.projected_raw, self.proof = self.program.capsule_membership_projection(self.original_raw)
        self.original = module('_index_original', source, self.original_raw)
        self.current = module('_index_current', source, self.projected_raw)
        self.source = self.root / 'source.bin'
        self.body = b'complete prefix\x00unchanged full tail\xcc'
        self.source.write_bytes(self.body)
        self.collector = self.original.Collector(self.root / 'capture')
        for name in ('data.bin', 'nested/second.bin', 'nested-2.bin'):
            self.collector.add(self.source, name)
        self.seal = self.collector.seal({'synthetic_name_lookup_only': True})['source']['sha256']
        self.capture = self.collector.root

    def trace(self, library, operation):
        actual_regular, calls = library.regular, []
        def regular(path):
            raw, stamp = actual_regular(path)
            calls.append((str(Path(path).absolute()), raw, stamp))
            return raw, stamp
        with mock.patch.object(library, 'regular', side_effect=regular):
            result = operation(library)
        return result, calls

    def test_projection_restores_the_complete_fixed_helper(self):
        self.assertEqual((len(self.original_raw), hashlib.sha256(self.original_raw).hexdigest()),
            (20480, '563fb713874417dad71b454610c4ce577225f1e520fdf758073126c9dafe0ab3'))
        inverse = self.projected_raw.decode()
        for before, after in reversed(self.proof['edits']):
            self.assertEqual(inverse.count(after), 1)
            inverse = inverse.replace(after, before)
        self.assertEqual(inverse.encode(), self.original_raw)
        self.assertTrue(self.proof['complete_physical_reads_unchanged'])
        self.assertFalse(self.proof['byte_metadata_or_admission_cache'])
        before, after = ast.parse(self.original_raw), ast.parse(self.projected_raw)
        funcs = lambda tree: {n.name: ast.dump(n, include_attributes=False)
            for n in tree.body if isinstance(n, ast.FunctionDef)}
        self.assertEqual(funcs(before), funcs(after))

    def test_complete_capsule_retains_each_physical_read_and_identity(self):
        def operation(library):
            instance = library.Capsule(self.capture, self.seal)
            self.assertIsInstance(instance.names, tuple)
            answer = [instance.read(name) for name in instance.names]
            instance.recheck()
            return answer
        original, first = self.trace(self.original, operation)
        current, second = self.trace(self.current, operation)
        self.assertEqual(current, original)
        self.assertEqual(second, first)
        self.assertGreater(len(first), 3 * len(self.collector.files))

    def test_only_immutable_names_are_indexed_and_contexts_do_not_share(self):
        first = self.current.Capsule(self.capture, self.seal)
        second = self.current.Capsule(self.capture, self.seal)
        self.assertIs(type(first._name_members), frozenset)
        self.assertEqual(first._name_members, frozenset(first.names))
        self.assertIsNot(first._name_members, second._name_members)
        with self.assertRaises(AttributeError): first._name_members.add('foreign')
        self.assertEqual(first.read('data.bin'), self.body)

    def test_actual_source_change_cannot_be_served_from_the_name_index(self):
        instance = self.current.Capsule(self.capture, self.seal)
        self.assertEqual(instance.read('data.bin'), self.body)
        path = self.capture / 'data.bin'
        path.write_bytes(self.body[:-1] + b'\xcd')
        with self.assertRaisesRegex(ValueError, 'bytes or physical identity changed'):
            instance.read('data.bin')

    def test_same_content_inode_replacement_is_rejected(self):
        instance = self.current.Capsule(self.capture, self.seal)
        path = self.capture / 'data.bin'
        replacement = self.root / 'replacement'
        replacement.write_bytes(path.read_bytes())
        replacement.chmod(path.stat().st_mode & 0o777)
        os.replace(replacement, path)
        with self.assertRaisesRegex(ValueError, 'bytes or physical identity changed'):
            instance.recheck()

    def test_semantic_last_read_still_detects_unread_member_mutation(self):
        def action(view):
            result = view.read('data.bin')
            (self.capture / 'nested/second.bin').write_bytes(b'changed unused member')
            return result
        with self.assertRaisesRegex(ValueError, 'inner complete producer'):
            self.current.read_semantics(self.capture, self.seal, action, observation={})

    def test_foreign_and_invalid_members_refuse_before_file_access(self):
        instance = self.current.Capsule(self.capture, self.seal)
        for name in ('absent', '../data.bin', '/data.bin', 'nested//second.bin'):
            with self.subTest(name=name), mock.patch.object(self.current, 'regular',
                    side_effect=AssertionError('file opened')):
                with self.assertRaises(ValueError): instance.read(name)

    def test_closed_view_refuses_before_lookup_or_file_access(self):
        kept = []
        def action(view):
            kept.append(view)
            return view.read('data.bin')
        self.current.read_semantics(self.capture, self.seal, action, observation={})
        with mock.patch.object(self.current, 'regular', side_effect=AssertionError('file opened')):
            with self.assertRaisesRegex(ValueError, 'closed'):
                kept[0].read('data.bin')

    def test_cross_thread_view_refuses_before_file_access(self):
        def action(view):
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                with mock.patch.object(self.current, 'regular', side_effect=AssertionError('file opened')):
                    with self.assertRaisesRegex(ValueError, 'another thread'):
                        pool.submit(view.read, 'data.bin').result(timeout=3)
            return view.read('data.bin')
        self.assertEqual(self.current.read_semantics(self.capture, self.seal, action,
            observation={}), self.body)

    def test_semantic_entry_finish_and_epilogue_read_traces_are_identical(self):
        def operation(library):
            observed = {}
            result = library.read_semantics(self.capture, self.seal,
                lambda view: (view.read('data.bin'), view.read('data.bin'),
                              view.read_path(self.capture / 'nested/second.bin')),
                observation=observed)
            self.assertEqual(observed['actual_semantic_artifact_reads'], 3)
            self.assertTrue(observed['complete_actual_semantic_inputs_rechecked'])
            return result, observed
        original, first = self.trace(self.original, operation)
        current, second = self.trace(self.current, operation)
        self.assertEqual(current, original)
        self.assertEqual(second, first)
