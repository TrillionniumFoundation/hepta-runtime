#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Original full-source reader equivalence; fixtures are not qualifications."""
import hashlib
from contextlib import ExitStack
import json
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

def module(name, path):
    value = types.ModuleType(name)
    value.__file__ = str(path)
    sys.modules[name] = value
    exec(compile(path.read_bytes(), str(path), 'exec'), value.__dict__)
    return value

HERE = Path(__file__).resolve().parent
controls = module('_source_read_process_controls', HERE / 'test_parallel_evidence_reads.py')
a = controls.a
base = module('_source_read_current_base', HERE.parents[1] / 'scripts/public_hia_service_compiler.py')
original = module('_source_read_original_base', HERE / 'retained/public_hia_service_compiler.py')

class SourceReadProcessControls(unittest.TestCase):
    def fixture(self, temporary, large=False):
        root = Path(temporary)
        source = root / 'source'
        source.mkdir()
        content = {'hepta/a/child': b'first', 'hepta/a.bin': b'second',
                   'tools/z': b'z' * ((1 << 20) + 19) if large else b'last'}
        rows = []
        for name, raw in content.items():
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(raw)
            path.chmod(0o644)
            blob = hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest()
            rows.append(b'100644 blob ' + blob.encode() + b'\t' + name.encode())
        document = source / 'docs/HIA_SELFHOST_CORE_SUPPORT.json'
        document.parent.mkdir()
        document.write_text(json.dumps({'source_identity': {'files': {
            name: hashlib.sha256(raw).hexdigest() for name, raw in content.items()}}}))
        trees, pool = controls.CompleteEvidenceProcessControls.fixture(self, root,
            source_inputs=(source, base.read_source_member, base.source_reader_binding()))
        before = object.__new__(original.CurrentServiceCompiler)
        after = object.__new__(base.CurrentServiceCompiler)
        for subject in (before, after):
            subject.hepta = source
            subject.git = lambda *_: b'\0'.join(rows) + b'\0'
        after._source_read_pool = after._source_read_pool_bound = pool
        return before, after, trees, pool, source, rows

    def test_complete_result_and_all_original_fields_match(self):
        with tempfile.TemporaryDirectory() as temporary:
            before, after, trees, pool, *_ = self.fixture(temporary, large=True)
            expected = before.read_source_tree()
            for _ in range(2):
                self.assertEqual(after.read_source_tree(), expected)
                for tree in trees:
                    tree.recheck()
            self.assertEqual(len(pool.executor._processes), 4)

    def test_original_read_and_git_mode_refusals_match(self):
        for change in ('last-byte', 'execute-mode', 'hardlink', 'symlink', 'fifo', 'missing'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary, ExitStack() as cleanup:
                before, after, _trees, pool, source, _rows = self.fixture(temporary, large=True)
                cleanup.callback(pool.close)
                path = source / 'tools/z'
                if change == 'last-byte':
                    path.write_bytes(path.read_bytes()[:-1] + b'X')
                elif change == 'execute-mode':
                    path.chmod(0o755)
                elif change == 'hardlink':
                    os.link(path, source / 'other')
                elif change == 'symlink':
                    other = source / 'actual'
                    os.replace(path, other)
                    path.symlink_to(other)
                elif change == 'fifo':
                    path.unlink()
                    os.mkfifo(path)
                else:
                    path.unlink()
                expected = controls.outcome(before.read_source_tree)
                self.assertNotEqual(expected[0], 'accepted')
                self.assertEqual(controls.outcome(after.read_source_tree), expected)

    def test_earlier_bytes_failure_precedes_later_bad_git_metadata(self):
        with tempfile.TemporaryDirectory() as temporary:
            before, after, _trees, _pool, source, rows = self.fixture(temporary)
            (source / 'hepta/a/child').write_bytes(b'First')
            rows[-1] = rows[-1].replace(b'100644 blob ', b'040000 tree ', 1)
            expected = controls.outcome(before.read_source_tree)
            self.assertIn('hepta/a/child', expected[1])
            self.assertEqual(controls.outcome(after.read_source_tree), expected)

    def test_source_method_does_not_invent_a_new_cross_call_inode_rule(self):
        with tempfile.TemporaryDirectory() as temporary:
            before, after, _trees, _pool, source, _rows = self.fixture(temporary)
            expected = before.read_source_tree()
            path = source / 'tools/z'
            replacement = source / 'replacement'
            replacement.write_bytes(path.read_bytes())
            replacement.chmod(0o644)
            os.replace(replacement, path)
            self.assertEqual(before.read_source_tree(), expected)
            self.assertEqual(after.read_source_tree(), expected)

    def test_parent_reader_rebinding_cannot_use_stale_worker_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            _before, after, _trees, _pool, _source, _rows = self.fixture(temporary)
            after.read_source_tree()
            with mock.patch.object(base, 'read_regular', wraps=base.read_regular):
                with self.assertRaisesRegex(ValueError, 'reader execution changed'):
                    after.read_source_tree()

    def test_foreign_source_root_and_source_pool_rebinding_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            _before, after, _trees, pool, source, rows = self.fixture(temporary)
            with self.assertRaisesRegex(ValueError, 'read domain changed'):
                pool.read_sources(source.parent, tuple(rows), 'kind', 'source')
            after._source_read_pool = object()
            with self.assertRaisesRegex(ValueError, 'source read owner changed'):
                after.read_source_tree()

    def test_original_closure_refusal_and_empty_row_behavior_remain(self):
        with tempfile.TemporaryDirectory() as temporary:
            before, after, _trees, _pool, _source, rows = self.fixture(temporary)
            rows[:] = [rows[0], b'']
            expected = controls.outcome(before.read_source_tree)
            self.assertIn('contract source closure differs', expected[1])
            self.assertEqual(controls.outcome(after.read_source_tree), expected)

    def test_absent_source_binding_cannot_select_a_parallel_source_domain(self):
        with tempfile.TemporaryDirectory() as temporary:
            _trees, pool = controls.CompleteEvidenceProcessControls.fixture(self, temporary)
            with self.assertRaisesRegex(ValueError, 'idle bound owner'):
                pool.read_sources(Path(temporary), (), 'kind', 'source')


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(SourceReadProcessControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('all original-source reader controls must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
