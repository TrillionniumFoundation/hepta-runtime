#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Actual original FrozenFile reads and process controls; no native qualification."""
from pathlib import Path
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

legacy = types.ModuleType('_frozen_read_original_controls')
legacy.__file__ = str(Path(__file__).with_name('source_controls.py'))
exec(compile(Path(legacy.__file__).read_bytes(), legacy.__file__, 'exec'), legacy.__dict__)
a, selection = legacy.a, legacy.selection
from tools.hia_selfhost_process_owner import run_owned

ORIGINAL_CAPTURE = selection.capture_file
FrozenFile = selection.FrozenFile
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
        item = FrozenFile(item.path, item.raw[:-1] + b'X', item.identity)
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


def serial(captures):
    for capture in captures:
        capture.recheck()


def bad_result(index, indices):
    return index, indices, True, 0


class FrozenFileProcessControls(unittest.TestCase):
    def fixture(self, temporary, large=False, trace=False, captures_hook=None):
        global TRACE, MODE
        root = Path(temporary)
        TRACE, MODE = root / 'traces', None
        TRACE.mkdir()
        trees = []
        for name in ('baseline', 'generations'):
            folder = root / name
            folder.mkdir(mode=0o700)
            (folder / 'complete.bin').write_bytes(b'complete independent evidence')
            trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder, selection)))
        folder = root / 'original-files'
        folder.mkdir(mode=0o700)
        raws = [('a.bin', b'first'), ('b.bin', b'one'), ('c.bin', b'two'), ('empty', b''),
                ('e.bin', b'three'), ('f.bin', b'four'), ('g.bin', b'five'),
                ('z.bin', b'z' * ((1 << 20) + 19) if large else b'last')]
        files = []
        for name, raw in raws:
            path = folder / name
            path.write_bytes(raw)
            path.chmod(0o600)
            files.append(selection.capture_file(path, len(raw)))
        # An actual repeated witness is deliberately not deduplicated.
        captures = (*files, files[0])
        if captures_hook is not None:
            captures = captures_hook(captures, tuple(trees))
        if trace:
            self.enterContext(mock.patch.object(selection, 'capture_file', traced_capture))
        ordered, batches = a.frozen_file_batches(captures, selection)
        pool = a.CompleteEvidenceReadPool(tuple(trees), 4, frozen_batches=batches)
        self.addCleanup(pool.close)
        self.clear_trace()
        return captures, ordered, batches, tuple(trees), pool

    def clear_trace(self):
        for path in TRACE.iterdir():
            path.unlink()

    def trace_rows(self):
        return [json.loads(line) for p in TRACE.iterdir() for line in p.read_text().splitlines()]

    def close_and_assert(self, pool):
        processes = tuple((pool.executor._processes or {}).values())
        pool.close()
        self.assertTrue(all(p.exitcode is not None and not p.is_alive() for p in processes))
        self.assertFalse(pool.active)

    def test_complete_empty_large_and_repeated_files_reread_twice(self):
        with tempfile.TemporaryDirectory() as temporary:
            captures, ordered, batches, trees, pool = self.fixture(temporary, large=True, trace=True)
            self.assertEqual(len(batches), 1)
            for _ in range(2):
                serial(ordered)
                for tree in trees:
                    tree.recheck()
            expected = [(str(item.path), len(item.raw)) for item in captures] * 2
            expected += [(str(tree.original.root / name), size)
                         for tree in trees for name, _identity, size, _digest, _raw in tree.rows] * 2
            rows = self.trace_rows()
            self.assertEqual(sorted((r['path'], r['bytes']) for r in rows), sorted(expected))
            self.assertTrue(all(row['pid'] != os.getpid() for row in rows))
            self.assertTrue(any(row['bytes'] > 1 << 20 for row in rows))
            self.assertTrue(any(row['bytes'] == 0 for row in rows))
            self.assertEqual(len(pool.executor._processes), 4)
            self.close_and_assert(pool)

    def test_every_original_frozen_physical_refusal_and_error_matches(self):
        for change in ('bytes', 'restored_mtime', 'inode', 'mode', 'missing',
                       'hardlink', 'symlink', 'fifo', 'grow', 'shrink', 'two_bad'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                captures, ordered, _batches, _trees, pool = self.fixture(temporary)
                path = captures[0].path
                if change == 'bytes':
                    path.write_bytes(b'First')
                elif change == 'restored_mtime':
                    before = path.stat()
                    path.write_bytes(b'First')
                    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                elif change == 'inode':
                    other = path.parent / 'replacement'
                    other.write_bytes(path.read_bytes())
                    other.chmod(0o600)
                    os.replace(other, path)
                elif change == 'mode':
                    path.chmod(0o640)
                elif change == 'missing':
                    path.unlink()
                elif change == 'hardlink':
                    os.link(path, path.parent / 'link')
                elif change == 'symlink':
                    other = path.parent / 'actual'
                    os.replace(path, other)
                    path.symlink_to(other)
                elif change == 'fifo':
                    path.unlink()
                    os.mkfifo(path, mode=0o600)
                elif change == 'grow':
                    path.write_bytes(b'first plus')
                elif change == 'shrink':
                    path.write_bytes(b'firs')
                else:
                    path.write_bytes(b'First')
                    captures[-2].path.write_bytes(b'Last')
                expected = outcome(lambda: serial(captures))
                self.assertNotEqual(expected[0], 'accepted')
                self.assertEqual(outcome(lambda: serial(ordered)), expected)
                self.assertTrue(pool.failed)
                self.close_and_assert(pool)

    def test_slow_first_failure_collects_later_submissions_without_reordering_error(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            MODE = 'delay-first'
            captures[0].path.write_bytes(b'First')
            captures[-2].path.write_bytes(b'Last')
            expected = outcome(lambda: serial(captures))
            self.clear_trace()
            self.assertEqual(outcome(lambda: serial(ordered)), expected)
            rows = self.trace_rows()
            self.assertTrue(any(Path(row['path']).name == 'z.bin' for row in rows))
            self.assertTrue(all(row['pid'] != os.getpid() for row in rows))
            self.assertTrue(pool.failed)
            self.close_and_assert(pool)

    def test_non_frozen_boundary_stays_between_original_prefix_and_suffix(self):
        class Boundary:
            def recheck(self):
                raise ValueError('original intervening capture refused')
        boundary = Boundary()
        with tempfile.TemporaryDirectory() as temporary:
            hook = lambda files, _trees: (*files[:4], boundary, *files[4:])
            captures, ordered, batches, _trees, pool = self.fixture(
                temporary, trace=True, captures_hook=hook)
            self.assertEqual(len(batches), 2)
            self.assertIs(ordered[1], boundary)
            expected = outcome(lambda: serial(captures))
            self.clear_trace()
            self.assertEqual(outcome(lambda: serial(ordered)), expected)
            self.assertEqual(sorted(row['path'] for row in self.trace_rows()),
                             sorted(str(item.path) for item in captures[:4]))
            self.close_and_assert(pool)

    def test_original_first_file_failure_precedes_later_tree_binding_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            hook = lambda files, trees: (*files, *trees)
            captures, ordered, _batches, trees, pool = self.fixture(temporary, captures_hook=hook)
            captures[0].path.write_bytes(b'First')
            trees[0].rows = tuple(list(trees[0].rows))
            expected = outcome(lambda: captures[0].recheck())
            self.assertEqual(outcome(lambda: serial(ordered)), expected)
            self.close_and_assert(pool)

    def test_original_nonlexical_sequence_and_duplicate_error_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary:
            hook = lambda files, _trees: (files[-2], files[0], files[-2], *files[1:-2])
            captures, ordered, _batches, _trees, pool = self.fixture(temporary, captures_hook=hook)
            captures[0].path.write_bytes(b'Last')
            captures[1].path.write_bytes(b'First')
            expected = outcome(lambda: serial(captures))
            self.assertIn('/z.bin', expected[1])
            self.assertEqual(outcome(lambda: serial(ordered)), expected)
            self.close_and_assert(pool)

    def test_full_changed_tail_is_rejected_even_with_original_nine_fields(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            captures, ordered, _batches, _trees, pool = self.fixture(temporary, large=True, trace=True)
            MODE = 'corrupt-tail'
            expected = outcome(lambda: serial(captures))
            self.assertNotEqual(expected[0], 'accepted')
            self.clear_trace()
            self.assertEqual(outcome(lambda: serial(ordered)), expected)
            self.assertTrue(any(row['bytes'] > 1 << 20 for row in self.trace_rows()))
            self.close_and_assert(pool)

    def test_equal_mutable_or_equal_container_rebinding_refuses_before_fork(self):
        for change in ('bytearray', 'identity', 'path', 'rows'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                captures, ordered, batches, _trees, pool = self.fixture(temporary)
                item = captures[0]
                if change == 'bytearray':
                    object.__setattr__(item, 'raw', bytearray(item.raw))
                elif change == 'identity':
                    object.__setattr__(item, 'identity', tuple(list(item.identity)))
                elif change == 'path':
                    object.__setattr__(item, 'path', Path(str(item.path)))
                else:
                    batches[0].rows = tuple(list(batches[0].rows))
                with self.assertRaisesRegex(ValueError, 'binding changed'):
                    serial(ordered)
                self.assertIsNone(pool.executor._processes or None)
                self.close_and_assert(pool)

    def test_parent_reader_and_equality_substitution_cannot_use_old_worker_code(self):
        for change in ('capture', 'recheck', 'equality'):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                _captures, ordered, _batches, _trees, pool = self.fixture(temporary)
                serial(ordered)
                if change == 'capture':
                    patch = mock.patch.object(selection, 'capture_file', traced_capture)
                elif change == 'recheck':
                    patch = mock.patch.object(selection.FrozenFile, 'recheck', lambda self: None)
                else:
                    patch = mock.patch.object(selection.FrozenFile, '__eq__', lambda self, other: True)
                with patch:
                    with self.assertRaisesRegex(ValueError, 'reader binding changed'):
                        serial(ordered)
                self.close_and_assert(pool)

    def test_worker_abrupt_exit_permanently_refuses_without_parent_fallback(self):
        global MODE
        from concurrent.futures.process import BrokenProcessPool
        with tempfile.TemporaryDirectory() as temporary:
            _captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            MODE = 'exit-first'
            with self.assertRaises(BrokenProcessPool):
                serial(ordered)
            self.assertTrue(pool.failed)
            with self.assertRaisesRegex(ValueError, 'not live'):
                serial(ordered)
            self.assertTrue(all(row['pid'] != os.getpid() for row in self.trace_rows()))
            self.close_and_assert(pool)

    def test_malformed_worker_count_is_not_accepted_or_retried(self):
        with tempfile.TemporaryDirectory() as temporary:
            _captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            with mock.patch.object(a, '_read_complete_frozen_slice', bad_result):
                with self.assertRaisesRegex(ValueError, 'omitted or changed'):
                    serial(ordered)
            self.assertTrue(pool.failed)
            self.assertEqual(self.trace_rows(), [])
            with self.assertRaisesRegex(ValueError, 'not live'):
                serial(ordered)
            self.close_and_assert(pool)

    def test_submission_error_collects_previously_submitted_actual_readers(self):
        with tempfile.TemporaryDirectory() as temporary:
            captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            captures[0].path.write_bytes(b'First')
            expected = outcome(lambda: serial(captures))
            self.clear_trace()
            original = pool.executor.submit
            submitted = []
            def submit(function, *args):
                if len(submitted) == 2:
                    raise RuntimeError('third submission failed')
                future = original(function, *args)
                submitted.append(future)
                return future
            with mock.patch.object(pool.executor, 'submit', submit):
                self.assertEqual(outcome(lambda: serial(ordered)), expected)
            self.assertEqual(len(submitted), 2)
            self.assertTrue(all(future.done() for future in submitted))
            self.assertTrue(pool.failed)
            self.close_and_assert(pool)

    def test_foreign_thread_refuses_without_starting_any_readers(self):
        with tempfile.TemporaryDirectory() as temporary:
            _captures, ordered, _batches, _trees, pool = self.fixture(temporary)
            outcomes = []
            thread = threading.Thread(target=lambda: outcomes.append(outcome(lambda: serial(ordered))))
            thread.start()
            thread.join()
            self.assertEqual(len(outcomes), 1)
            self.assertIn('original owner', outcomes[0][1])
            self.assertIsNone(pool.executor._processes or None)
            self.close_and_assert(pool)

    def test_foreign_pid_refuses_without_starting_any_readers(self):
        with tempfile.TemporaryDirectory() as temporary:
            _captures, ordered, _batches, _trees, pool = self.fixture(temporary)
            read_fd, write_fd = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(read_fd)
                result = outcome(lambda: serial(ordered))
                os.write(write_fd, json.dumps(result).encode())
                os.close(write_fd)
                os._exit(0)
            os.close(write_fd)
            try:
                raw = os.read(read_fd, 8192)
            finally:
                os.close(read_fd)
                got, status = os.waitpid(pid, 0)
            self.assertEqual((got, status), (pid, 0))
            result = json.loads(raw)
            self.assertEqual(result[0], 'ValueError')
            self.assertIn('original owner', result[1])
            self.assertIsNone(pool.executor._processes or None)
            self.close_and_assert(pool)

    def test_closed_and_active_read_owner_cannot_fallback_to_serial(self):
        with tempfile.TemporaryDirectory() as temporary:
            _captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            pool.active = True
            with self.assertRaisesRegex(ValueError, 'already active'):
                serial(ordered)
            pool.active = False
            self.close_and_assert(pool)
            with self.assertRaisesRegex(ValueError, 'not live'):
                serial(ordered)
            self.assertEqual(self.trace_rows(), [])

    def test_session_keeps_original_bindings_and_one_shared_read_owner(self):
        with tempfile.TemporaryDirectory() as temporary:
            context, session, values, _domain, _physical, output = legacy.ConstructionSessionControls.fixture(self, temporary)
            original = context.captures
            session.enable_parallel_reads(4)
            self.addCleanup(session.close)
            pool = session.read_pool
            batches = tuple(item for item in context.captures if type(item) is a.FrozenFileReadBatch)
            self.assertEqual(len(batches), 1)
            self.assertIs(batches[0].rows[0][0], original[0])
            self.assertIs(batches[0].parallel, pool)
            for tree in pool.trees:
                self.assertIs(tree.parallel, pool)
            target = output / 'request'
            target.mkdir()
            with session.request():
                self.assertIs(session.admit(*values, target), context)
            saved = context.captures
            context.captures = tuple(list(saved))
            with self.assertRaisesRegex(ValueError, 'session binding changed'):
                session.recheck()
            context.captures = saved
            processes = tuple(pool.executor._processes.values())
            session.close()
            self.assertTrue(all(p.exitcode is not None and not p.is_alive() for p in processes))

    def test_actual_original_timeout_owner_reaps_frozen_read_grandchildren(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            admission = Path(a.__file__)
            code = (
                "import json,sys,time,types\nfrom pathlib import Path\n"
                + "sys.path.insert(0," + repr(str(legacy.ARGS.compiler_root.resolve())) + ")\n"
                + "from experiments.hia_compiler_modules_v5_workspace import owner_selection as selection\n"
                + "a=types.ModuleType('_actual_frozen_reader_child');a.__file__=" + repr(str(admission)) + "\n"
                + "sys.modules[a.__name__]=a;exec(compile(Path(a.__file__).read_bytes(),a.__file__,'exec'),a.__dict__)\n"
                + "root=Path(" + repr(str(root)) + ");trees=[]\n"
                + "for name in ('baseline','generations'):\n"
                + " p=root/name;p.mkdir(mode=0o700);(p/'input').write_bytes(b'complete')\n"
                + " trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(p,selection)))\n"
                + "path=root/'original';path.write_bytes(b'complete original bytes')\n"
                + "item=selection.capture_file(path,128);batch=a.FrozenFileReadBatch(selection,(item,item))\n"
                + "pool=a.CompleteEvidenceReadPool(tuple(trees),4,frozen_batches=(batch,));batch.recheck()\n"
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


    def test_first_original_file_failure_precedes_later_frozen_witness_rebinding(self):
        for started in (False, True):
            for change in ('raw', 'identity', 'path'):
                with self.subTest(started=started, change=change), tempfile.TemporaryDirectory() as temporary:
                    captures, ordered, _batches, _trees, pool = self.fixture(temporary)
                    try:
                        if started:
                            serial(ordered)
                        item = captures[5]
                        if change == 'raw':
                            object.__setattr__(item, 'raw', bytearray(item.raw))
                        elif change == 'identity':
                            object.__setattr__(item, 'identity', tuple(list(item.identity)))
                        else:
                            object.__setattr__(item, 'path', Path(str(item.path)))
                        captures[0].path.write_bytes(b'First')
                        expected = outcome(lambda: captures[0].recheck())
                        self.assertNotEqual(expected[0], 'accepted')
                        self.assertEqual(outcome(lambda: serial(ordered)), expected)
                        self.assertTrue(pool.failed)
                    finally:
                        self.close_and_assert(pool)

    def test_parent_late_binding_refusal_follows_the_complete_original_prefix(self):
        for started in (False, True):
            for change in ('raw', 'identity', 'path'):
                with self.subTest(started=started, change=change), tempfile.TemporaryDirectory() as temporary:
                    captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
                    try:
                        if started:
                            serial(ordered)
                        self.clear_trace()
                        item = captures[5]
                        if change == 'raw':
                            object.__setattr__(item, 'raw', bytearray(item.raw))
                        elif change == 'identity':
                            object.__setattr__(item, 'identity', tuple(list(item.identity)))
                        else:
                            object.__setattr__(item, 'path', Path(str(item.path)))
                        with self.assertRaisesRegex(ValueError, 'witness binding changed'):
                            serial(ordered)
                        actual = self.trace_rows()
                        self.assertEqual(sorted((row['path'], row['bytes']) for row in actual),
                                         sorted((str(item.path), len(item.raw)) for item in captures[:5]))
                        self.assertTrue(all(row['pid'] != os.getpid() for row in actual))
                        self.assertTrue(pool.failed)
                    finally:
                        self.close_and_assert(pool)

    def test_serial_batch_keeps_earlier_original_read_before_later_binding_refusal(self):
        with tempfile.TemporaryDirectory() as temporary:
            captures, _ordered, _batches, _trees, pool = self.fixture(temporary)
            self.close_and_assert(pool)
            batch = a.FrozenFileReadBatch(selection, captures)
            object.__setattr__(captures[5], 'identity', tuple(list(captures[5].identity)))
            captures[0].path.write_bytes(b'First')
            expected = outcome(lambda: captures[0].recheck())
            self.assertNotEqual(expected[0], 'accepted')
            self.assertEqual(outcome(batch.recheck), expected)

    def test_first_parent_rebinding_after_fork_does_not_read_an_inherited_witness(self):
        with tempfile.TemporaryDirectory() as temporary:
            captures, ordered, _batches, _trees, pool = self.fixture(temporary, trace=True)
            serial(ordered)
            self.clear_trace()
            object.__setattr__(captures[0], 'raw', bytearray(captures[0].raw))
            with mock.patch.object(pool.executor, 'submit', wraps=pool.executor.submit) as submit:
                with self.assertRaisesRegex(ValueError, 'witness binding changed'):
                    serial(ordered)
                submit.assert_not_called()
            self.assertEqual(self.trace_rows(), [])
            self.close_and_assert(pool)



if __name__ == '__main__':
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(FrozenFileProcessControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit('every original-frozen-file process control must execute')
    raise SystemExit(0 if result.wasSuccessful() else 1)
