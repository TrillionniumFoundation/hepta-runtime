#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual process/file refusal controls; no native qualification is claimed."""
from pathlib import Path
import json
import os
import threading
import time
import types
import sys
import unittest
from unittest import mock
import tempfile

legacy = types.ModuleType('_parallel_read_original_controls')
legacy.__file__ = str(Path(__file__).with_name('source_controls.py'))
exec(compile(Path(legacy.__file__).read_bytes(), legacy.__file__, 'exec'), legacy.__dict__)
a, selection = legacy.a, legacy.selection
from tools.hia_selfhost_process_owner import run_owned
ORIGINAL_CAPTURE = selection.capture_file
PARENT = os.getpid()
TRACE = None
MODE = None


def traced_capture(path, limit):
    if os.getpid() != PARENT:
        if MODE == 'delay-first' and path.name == 'a.bin':
            time.sleep(0.1)
        if MODE == 'exit-first' and path.name == 'a.bin':
            os._exit(7)
    item = ORIGINAL_CAPTURE(path, limit)
    if MODE == 'corrupt-tail' and path.name == 'z.bin':
        item = types.SimpleNamespace(identity=item.identity, raw=item.raw[:-1] + b'X')
    if TRACE is not None:
        raw = (json.dumps({'pid': os.getpid(), 'path': str(path), 'bytes': len(item.raw)}) + '\n').encode()
        fd = os.open(TRACE / (str(os.getpid()) + '.jsonl'), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, raw)
        finally:
            os.close(fd)
    return item


def outcome(call):
    try:
        call()
    except (ValueError, OSError) as error:
        return type(error).__name__, str(error)
    return 'accepted', None


class CompleteEvidenceProcessControls(unittest.TestCase):
    def fixture(self, temporary, large=False, trace=False, source_inputs=None):
        global TRACE, MODE
        root = Path(temporary)
        TRACE, MODE = root / 'traces', None
        TRACE.mkdir()
        trees = []
        for name in ('baseline', 'generations'):
            folder = root / name
            folder.mkdir(mode=0o700)
            for filename, raw in (('a.bin', b'first'), ('empty', b''),
                                  ('z.bin', b'z' * ((1 << 20) + 19) if large else b'last')):
                path = folder / filename
                path.write_bytes(raw)
                path.chmod(0o600)
            trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder, selection)))
        if trace:
            self.enterContext(mock.patch.object(selection, 'capture_file', traced_capture))
        pool = a.CompleteEvidenceReadPool(tuple(trees), 4, source_inputs=source_inputs)
        self.addCleanup(pool.close)
        for path in TRACE.iterdir():
            path.unlink()
        return tuple(trees), pool

    def close_and_assert(self, pool):
        processes = tuple((pool.executor._processes or {}).values())
        pool.close()
        self.assertTrue(all(process.exitcode is not None and not process.is_alive() for process in processes))
        self.assertFalse(pool.active)

    def test_all_fresh_bytes_including_empty_and_large_tail_are_read_twice(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary, large=True, trace=True)
            for _ in range(2):
                for tree in trees:
                    tree.recheck()
            rows = [json.loads(line) for p in TRACE.iterdir() for line in p.read_text().splitlines()]
            expected = sorted((str(tree.original.root / name), size)
                              for tree in trees for name, _identity, size, _digest, _raw in tree.rows) * 2
            self.assertEqual(sorted((row['path'], row['bytes']) for row in rows), sorted(expected))
            self.assertTrue(all(row['pid'] != os.getpid() for row in rows))
            self.assertTrue(any(row['bytes'] > 1 << 20 for row in rows))
            self.close_and_assert(pool)

    def test_every_original_physical_refusal_matches(self):
        for change in ('bytes', 'restored_mtime', 'inode', 'mode', 'extra', 'missing',
                       'hardlink', 'symlink', 'fifo', 'grow', 'shrink', 'two_bad'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                trees, pool = self.fixture(temporary)
                tree = trees[0]
                folder, path = tree.original.root, tree.original.root / 'a.bin'
                if change == 'bytes':
                    path.write_bytes(b'First')
                elif change == 'restored_mtime':
                    before = path.stat()
                    path.write_bytes(b'First')
                    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                elif change == 'inode':
                    other = folder / 'replacement'
                    other.write_bytes(path.read_bytes())
                    other.chmod(0o600)
                    os.replace(other, path)
                elif change == 'mode':
                    path.chmod(0o640)
                elif change == 'extra':
                    (folder / 'extra').write_bytes(b'extra')
                elif change == 'missing':
                    path.unlink()
                elif change == 'hardlink':
                    os.link(path, folder / 'link')
                elif change == 'symlink':
                    other = folder / 'actual'
                    os.replace(path, other)
                    path.symlink_to(other)
                elif change == 'fifo':
                    os.mkfifo(folder / 'fifo')
                elif change == 'grow':
                    path.write_bytes(b'first plus')
                elif change == 'shrink':
                    path.write_bytes(b'firs')
                else:
                    path.write_bytes(b'First')
                    (folder / 'z.bin').write_bytes(b'Last')
                expected = outcome(tree.original.recheck)
                self.assertNotEqual(expected[0], 'accepted')
                self.assertEqual(outcome(tree.recheck), expected)
                self.close_and_assert(pool)

    def test_slow_first_failure_precedes_later_worker_failure(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary, trace=True)
            MODE = 'delay-first'
            folder = trees[0].original.root
            (folder / 'a.bin').write_bytes(b'First')
            (folder / 'z.bin').write_bytes(b'Last')
            expected = outcome(trees[0].original.recheck)
            for p in TRACE.iterdir():
                p.unlink()
            self.assertEqual(outcome(trees[0].recheck), expected)
            rows = [json.loads(line) for p in TRACE.iterdir() for line in p.read_text().splitlines()]
            self.assertTrue(any(Path(row['path']).name == 'z.bin' for row in rows))
            self.assertTrue(pool.failed)
            self.close_and_assert(pool)

    def test_first_tree_failure_precedes_second_tree_binding_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary)
            (trees[0].original.root / 'a.bin').write_bytes(b'First')
            trees[1].rows = tuple(list(trees[1].rows))
            expected = outcome(trees[0].original.recheck)
            self.assertEqual(outcome(trees[0].recheck), expected)
            self.close_and_assert(pool)

    def test_original_path_order_with_nested_prefixes_is_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            trees = []
            for name in ('baseline', 'generations'):
                folder = root / name
                (folder / 'a').mkdir(parents=True)
                (folder / 'a/child').write_bytes(b'first')
                (folder / 'a.bin').write_bytes(b'second')
                trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder, selection)))
            pool = a.CompleteEvidenceReadPool(tuple(trees), 4)
            self.addCleanup(pool.close)
            trees[0].recheck()
            (trees[0].original.root / 'a/child').write_bytes(b'First')
            (trees[0].original.root / 'a.bin').write_bytes(b'Second')
            expected = outcome(trees[0].original.recheck)
            self.assertIn('/a/child', expected[1])
            self.assertEqual(outcome(trees[0].recheck), expected)
            self.close_and_assert(pool)

    def test_worker_abrupt_exit_refuses_without_serial_retry(self):
        global MODE
        from concurrent.futures.process import BrokenProcessPool
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary, trace=True)
            MODE = 'exit-first'
            with self.assertRaises(BrokenProcessPool):
                trees[0].recheck()
            self.assertTrue(pool.failed)
            self.close_and_assert(pool)

    def test_changed_tail_with_same_identity_is_read_and_refused(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary, large=True, trace=True)
            MODE = 'corrupt-tail'
            expected = outcome(trees[0].original.recheck)
            self.assertNotEqual(expected[0], 'accepted')
            self.assertEqual(outcome(trees[0].recheck), expected)
            self.close_and_assert(pool)

    def test_original_owner_reclaims_reader_grandchildren_on_timeout(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            admission = Path(a.__file__)
            compiler = str(legacy.ARGS.compiler_root.resolve())
            code = (
                "import sys,types,time,os,json\nfrom pathlib import Path\n"
                + "sys.path.insert(0," + repr(compiler) + ")\n"
                + "from experiments.hia_compiler_modules_v5_workspace import owner_selection as selection\n"
                + "a=types.ModuleType('_actual_reader_child');a.__file__=" + repr(str(admission)) + "\n"
                + "sys.modules[a.__name__]=a;exec(compile(Path(a.__file__).read_bytes(),a.__file__,'exec'),a.__dict__)\n"
                + "root=Path(" + repr(str(root)) + ");trees=[]\n"
                + "for name in ('baseline','generations'):\n"
                + " p=root/name;p.mkdir(mode=0o700);(p/'input').write_bytes(b'complete')\n"
                + " trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(p,selection)))\n"
                + "pool=a.CompleteEvidenceReadPool(tuple(trees),4);trees[0].recheck()\n"
                + "(root/'reader-pids.json').write_text(json.dumps([p.pid for p in pool.executor._processes.values()]))\n"
                + "time.sleep(30)\n")
            owner = run_owned([sys.executable, '-I', '-B', '-c', code], cwd=root,
                env={'PATH': os.defpath, 'PYTHONDONTWRITEBYTECODE': '1'},
                stdout_path=root / 'stdout', stderr_path=root / 'stderr',
                receipt_path=root / 'owner.json', qualification_seconds=2, cleanup_seconds=3)
            self.assertEqual(owner['status'], 'QUALIFICATION_TIMEOUT')
            self.assertTrue(owner['cleanup']['complete'])
            self.assertEqual(owner['cleanup']['remaining_direct_children'], [])
            self.assertTrue(owner['cleanup']['observed_echild'])
            self.assertEqual(len(json.loads((root / 'reader-pids.json').read_text())), 4)

    def test_equal_mutable_witness_and_equal_container_rebinding_refuse(self):
        for change in ('bytearray', 'tuple'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                trees, pool = self.fixture(temporary)
                tree = trees[0]
                tree.rows = (tuple((n, i, s, d, bytearray(raw)) for n, i, s, d, raw in tree.rows)
                             if change == 'bytearray' else tuple(list(tree.rows)))
                with self.assertRaisesRegex(ValueError, 'retained evidence byte binding changed'):
                    tree.recheck()
                self.assertIsNone(pool.executor._processes or None)

    def test_parent_reader_substitution_cannot_use_worker_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary)
            with mock.patch.object(selection, 'capture_file', traced_capture):
                with self.assertRaisesRegex(ValueError, 'worker input binding changed'):
                    trees[0].recheck()
            self.close_and_assert(pool)

    def test_foreign_thread_refuses_without_launching_reads(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary)
            outcomes = []
            worker = threading.Thread(target=lambda: outcomes.append(outcome(trees[0].recheck)))
            worker.start()
            worker.join()
            self.assertEqual(len(outcomes), 1)
            self.assertIn('original owner', outcomes[0][1])
            self.close_and_assert(pool)

    def test_closed_pool_and_reentry_refuse(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary)
            pool.active = True
            with self.assertRaisesRegex(ValueError, 'already active'):
                trees[0].recheck()
            pool.active = False
            self.close_and_assert(pool)
            with self.assertRaisesRegex(ValueError, 'not live'):
                trees[0].recheck()
            pool.close()

    def test_original_empty_directory_rule_remains(self):
        with tempfile.TemporaryDirectory() as temporary:
            trees, pool = self.fixture(temporary)
            folder = trees[0].original.root / 'empty-directory'
            folder.mkdir()
            trees[0].recheck()
            (folder / 'extra').write_bytes(b'extra')
            self.assertEqual(outcome(trees[0].recheck), outcome(trees[0].original.recheck))
            self.close_and_assert(pool)

    def test_session_owns_workers_and_preserves_its_original_refusals(self):
        with tempfile.TemporaryDirectory() as temporary:
            context, session, values, _domain, _physical, output = legacy.ConstructionSessionControls.fixture(self, temporary)
            session.enable_parallel_reads(4)
            pool = session.read_pool
            self.addCleanup(session.close)
            target = output / 'request'
            target.mkdir()
            with session.request():
                self.assertIs(session.admit(*values, target), context)
            processes = tuple(pool.executor._processes.values())
            session.close()
            self.assertTrue(all(p.exitcode is not None and not p.is_alive() for p in processes))
            with self.assertRaisesRegex(ValueError, 'not live'):
                with session.request():
                    self.fail('closed session was accepted')

    def test_active_session_cannot_enable_workers(self):
        with tempfile.TemporaryDirectory() as temporary:
            _context, session, *_ = legacy.ConstructionSessionControls.fixture(self, temporary)
            with session.request():
                with self.assertRaisesRegex(ValueError, 'fresh idle'):
                    session.enable_parallel_reads(4)
            session.close()

    def test_shutdown_failure_does_not_mask_primary_exception(self):
        with tempfile.TemporaryDirectory() as temporary:
            _context, session, *_ = legacy.ConstructionSessionControls.fixture(self, temporary)
            session.enable_parallel_reads(4)
            self.addCleanup(session.read_pool.close)
            primary = ValueError('original construction refusal')
            with mock.patch.object(session.read_pool, 'close', side_effect=RuntimeError('shutdown refusal')):
                try:
                    raise primary
                except ValueError as caught:
                    session.close()
                    self.assertIs(caught, primary)
                    self.assertTrue(any('shutdown refusal' in note for note in primary.__notes__))

    def test_shutdown_failure_on_success_is_not_accepted(self):
        with tempfile.TemporaryDirectory() as temporary:
            _context, session, *_ = legacy.ConstructionSessionControls.fixture(self, temporary)
            session.enable_parallel_reads(4)
            self.addCleanup(session.read_pool.close)
            with mock.patch.object(session.read_pool, 'close', side_effect=RuntimeError('shutdown refusal')):
                with self.assertRaisesRegex(RuntimeError, 'shutdown refusal'):
                    session.close()


if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CompleteEvidenceProcessControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('every original-process evidence control must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
