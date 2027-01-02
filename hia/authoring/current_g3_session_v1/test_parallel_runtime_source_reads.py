#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Complete Runtime read equivalence and real worker lifetimes; no native qualification."""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

legacy = types.ModuleType("_runtime_read_original_controls")
legacy.__file__ = str(Path(__file__).with_name("source_controls.py"))
exec(compile(Path(legacy.__file__).read_bytes(), legacy.__file__, "exec"), legacy.__dict__)
a, selection = legacy.a, legacy.selection
ROOT = Path(__file__).resolve().parents[2]
member = legacy.module("_runtime_source_read_candidate", ROOT / "scripts/public_current_member_compiler.py")
reference_path = Path(__file__).parent / "runtime_source_reference/public_current_member_compiler_106c.py"
reference_raw = reference_path.read_bytes()
if hashlib.sha256(reference_raw).hexdigest() != "17ec1f2a41cf84082b406bf93d4130a59a97c25e6eaed4b1c9b033d74ff7bc9f":
    raise ValueError("complete 106c Runtime source reference changed")
reference = legacy.module("_runtime_source_read_reference", reference_path)
# Execute the exact original loop body. Setup supplies its original self,
# Git row and binding variables; no original predicate or exception is replaced.
reference_class = next(node for node in ast.parse(reference_raw).body
                       if isinstance(node, ast.ClassDef) and node.name == "CurrentPublicCompiler")
reference_check = next(node for node in reference_class.body
                       if isinstance(node, ast.FunctionDef) and node.name == "check_runtime")
reference_loop = next(node for node in reference_check.body
                      if isinstance(node, ast.For) and ast.unparse(node.iter) == "sorted(names)")
setup = ast.parse("""def original_member(root, name, mode, blob, source_bindings, binding_name):
    self = types.SimpleNamespace(runtime=root, binding={"sources": source_bindings})
    git_files = {name: (mode, blob)}
    BINDING = binding_name
""")
setup.body[0].body.extend(copy.deepcopy(reference_loop.body))
setup.body[0].body.append(ast.Return(value=ast.Call(func=ast.Name(id="len", ctx=ast.Load()),
                                                   args=[ast.Name(id="raw", ctx=ast.Load())],
                                                   keywords=[])))
ast.fix_missing_locations(setup)
exec(compile(setup, str(reference_path), "exec"), reference.__dict__)
ORIGINAL_READ = member.read
PARENT = os.getpid()
TRACE = None
MODE = None


def traced_read(path):
    if os.getpid() != PARENT and Path(path).name == "a.hepta":
        if MODE == "delay-first":
            time.sleep(0.1)
        if MODE == "exit-first":
            os._exit(7)
    raw = ORIGINAL_READ(path)
    if TRACE is not None:
        row = (json.dumps({"pid": os.getpid(), "path": str(path), "bytes": len(raw)}) + "\n").encode()
        fd = os.open(TRACE / (str(os.getpid()) + ".jsonl"),
                     os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.write(fd, row)
        finally:
            os.close(fd)
    return raw


def bad_runtime_result(index, rows, source_bindings, binding_name):
    return index, True, 0


ORIGINAL_RUNTIME_RESULT = a._read_complete_runtime_sources
BAD_RESULT_MODE = None


def bad_runtime_byte_result(index, rows, source_bindings, binding_name):
    if BAD_RESULT_MODE == "zero":
        return index, len(rows), 0
    index, count, size = ORIGINAL_RUNTIME_RESULT(index, rows, source_bindings, binding_name)
    if BAD_RESULT_MODE == "short":
        size -= 1
    elif BAD_RESULT_MODE == "extra":
        size += 1
    elif BAD_RESULT_MODE == "boolean":
        size = False
    elif BAD_RESULT_MODE == "omit-binding":
        size -= sum(a._READ_RUNTIME_INPUTS[4] for name, _mode, _blob in rows
                    if name == binding_name)
    else:
        raise AssertionError("explicit malformed byte receipt required")
    return index, count, size


def outcome(call):
    try:
        return "accepted", call()
    except Exception as error:
        return type(error).__name__, str(error)


def serial_rows(root, rows, bindings, binding_name):
    for name, mode, blob in rows:
        reference.original_member(root, name, mode, blob, bindings, binding_name)


class CompleteRuntimeSourceReadControls(unittest.TestCase):
    def fixture(self, temporary, *, trace=False, bind=True):
        global TRACE, MODE
        root = Path(temporary)
        TRACE, MODE = root / "traces", None
        TRACE.mkdir()
        runtime = root / "runtime"
        runtime.mkdir(mode=0o700)
        binding_name = "z-binding.json"
        contents = [
            ("a.hepta", b"first source", 0o644),
            ("b.hepta", b"", 0o644),
            ("c.hepta", b"c" * ((1 << 20) + 19), 0o644),
            ("d.py", b"executable source", 0o755),
            ("e.hepta", b"fifth source", 0o644),
            ("f.hepta", b"sixth source", 0o644),
            ("g.hepta", b"last bound source", 0o644),
            (binding_name, b"complete binding file", 0o644),
        ]
        rows, bindings = [], {}
        for name, raw, mode in contents:
            path = runtime / name
            path.write_bytes(raw)
            path.chmod(mode)
            git_blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest().encode()
            rows.append((name, b"100755" if mode == 0o755 else b"100644", git_blob))
            if name != binding_name:
                bindings[name] = reference.pin(raw)
        trees = []
        for name in ("baseline", "generations"):
            folder = root / name
            folder.mkdir(mode=0o700)
            (folder / "complete.bin").write_bytes(b"complete original evidence")
            trees.append(a.RetainedEvidenceBytes(a.EvidenceTree(folder, selection)))
        if trace:
            self.enterContext(mock.patch.object(member, "read", traced_read))
            self.enterContext(mock.patch.object(reference, "read", traced_read))
        pool = a.CompleteEvidenceReadPool(tuple(trees), 4)
        self.addCleanup(pool.close)
        if bind:
            pool.bind_runtime_sources(runtime, member.read_runtime_source_member,
                                      member.runtime_source_reader_binding(),
                                       binding_name=binding_name,
                                       binding_bytes=next(len(raw) for name, raw, _mode in contents
                                                          if name == binding_name))
        return runtime, tuple(rows), bindings, binding_name, tuple(trees), pool

    def trace_rows(self):
        return [json.loads(line) for path in TRACE.iterdir()
                for line in path.read_text().splitlines()]

    def clear_trace(self):
        for path in TRACE.iterdir():
            path.unlink()

    def close_and_assert(self, pool):
        processes = tuple((pool.executor._processes or {}).values())
        pool.close()
        self.assertTrue(all(not process.is_alive() and process.exitcode is not None
                            for process in processes))
        self.assertFalse(pool.active)

    def test_all_bytes_empty_large_executable_binding_and_duplicate_reread_twice(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, trees, pool = self.fixture(temporary, trace=True)
            repeated = (*rows, rows[0])
            expected = [(str(root / row[0]), (root / row[0]).stat().st_size)
                        for row in repeated] * 2
            try:
                for _ in range(2):
                    pool.read_runtime_sources(root, repeated, bindings, binding_name)
                observed = self.trace_rows()
                self.assertEqual(sorted((row["path"], row["bytes"]) for row in observed),
                                 sorted(expected))
                self.assertTrue(all(row["pid"] != PARENT for row in observed))
                self.assertEqual(len(pool.executor._processes), 4)
                # Selecting Runtime reads did not replace either original tree.
                for tree in trees:
                    tree.recheck()
            finally:
                self.close_and_assert(pool)

    def test_original_byte_mode_link_and_bound_source_refusals_match(self):
        changes = ("bytes", "restored_mtime", "mode", "missing", "hardlink", "symlink",
                   "fifo", "grow", "shrink", "git_blob", "source_pin", "equal_inode")
        for change in changes:
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
                path = root / rows[0][0]
                before = path.stat()
                if change in ("bytes", "restored_mtime"):
                    path.write_bytes(b"First source")
                    if change == "restored_mtime":
                        os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns))
                elif change == "mode":
                    path.chmod(0o640)
                elif change == "missing":
                    path.unlink()
                elif change == "hardlink":
                    os.link(path, root / "extra-link")
                elif change == "symlink":
                    other = root / "actual"
                    os.replace(path, other)
                    path.symlink_to(other)
                elif change == "fifo":
                    path.unlink()
                    os.mkfifo(path, mode=0o600)
                elif change == "grow":
                    path.write_bytes(b"first source with extra bytes")
                elif change == "shrink":
                    path.write_bytes(b"first")
                elif change == "git_blob":
                    rows = ((rows[0][0], rows[0][1], b"0" * 40), *rows[1:])
                elif change == "source_pin":
                    bindings[rows[0][0]] = {"bytes": before.st_size, "sha256": "0" * 64}
                else:
                    other = root / "replacement"
                    other.write_bytes(path.read_bytes())
                    other.chmod(0o644)
                    os.replace(other, path)
                try:
                    expected = outcome(lambda: serial_rows(root, rows, bindings, binding_name))
                    actual = outcome(lambda: pool.read_runtime_sources(root, rows, bindings, binding_name))
                    self.assertEqual(actual, expected)
                    if change == "equal_inode":
                        # The original reader binds each live descriptor; it does
                        # not retain a cross-call inode witness in check_runtime.
                        self.assertEqual(actual, ("accepted", None))
                    else:
                        self.assertNotEqual(expected[0], "accepted")
                        self.assertTrue(pool.failed)
                finally:
                    self.close_and_assert(pool)

    def test_earlier_read_error_precedes_later_binding_lookup_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
            (root / rows[0][0]).write_bytes(b"First source")
            del bindings["g.hepta"]
            try:
                expected = outcome(lambda: serial_rows(root, rows, bindings, binding_name))
                self.assertIn("a.hepta", expected[1])
                self.assertEqual(outcome(lambda: pool.read_runtime_sources(
                    root, rows, bindings, binding_name)), expected)
            finally:
                self.close_and_assert(pool)

    def test_slow_first_error_keeps_original_order_and_finishes_submitted_readers(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, trace=True)
            MODE = "delay-first"
            (root / "a.hepta").write_bytes(b"First source")
            (root / "g.hepta").write_bytes(b"Last bound source")
            expected = outcome(lambda: serial_rows(root, rows, bindings, binding_name))
            self.clear_trace()
            try:
                self.assertEqual(outcome(lambda: pool.read_runtime_sources(
                    root, rows, bindings, binding_name)), expected)
                self.assertTrue(any(Path(row["path"]).name == "g.hepta" for row in self.trace_rows()))
                self.assertTrue(pool.failed)
            finally:
                self.close_and_assert(pool)

    def test_runtime_selection_is_once_before_any_fork(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
            try:
                with self.assertRaisesRegex(ValueError, "selected once"):
                    pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                              member.runtime_source_reader_binding())
                pool.read_runtime_sources(root, rows, bindings, binding_name)
                with self.assertRaisesRegex(ValueError, "selected once"):
                    pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                              member.runtime_source_reader_binding())
            finally:
                self.close_and_assert(pool)
        with tempfile.TemporaryDirectory() as temporary:
            root, _rows, _bindings, _binding_name, trees, pool = self.fixture(temporary, bind=False)
            try:
                trees[0].recheck()
                with self.assertRaisesRegex(ValueError, "selected once"):
                    pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                              member.runtime_source_reader_binding())
            finally:
                self.close_and_assert(pool)

    def test_parent_reader_rebinding_after_fork_cannot_use_old_worker_code(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
            try:
                pool.read_runtime_sources(root, rows, bindings, binding_name)
                replacement = types.FunctionType(member.read.__code__, member.read.__globals__,
                                                 name=member.read.__name__)
                with mock.patch.object(member, "read", replacement):
                    with self.assertRaisesRegex(ValueError, "reader execution changed"):
                        pool.read_runtime_sources(root, rows, bindings, binding_name)
                self.assertTrue(pool.failed)
                with self.assertRaisesRegex(ValueError, "not live"):
                    pool.read_runtime_sources(root, rows, bindings, binding_name)
            finally:
                self.close_and_assert(pool)

    def test_foreign_runtime_root_and_rebound_slot_refuse(self):
        for operation in ("root", "slot"):
            with self.subTest(operation=operation), tempfile.TemporaryDirectory() as temporary:
                root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
                try:
                    if operation == "root":
                        with self.assertRaisesRegex(ValueError, "domain changed"):
                            pool.read_runtime_sources(root.parent, rows, bindings, binding_name)
                    else:
                        pool._runtime_box = list(pool._runtime_box)
                        with self.assertRaisesRegex(ValueError, "not live"):
                            pool.read_runtime_sources(root, rows, bindings, binding_name)
                finally:
                    self.close_and_assert(pool)

    def test_foreign_thread_refuses_before_submission(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
            errors = []
            def foreign():
                errors.append(outcome(lambda: pool.read_runtime_sources(
                    root, rows, bindings, binding_name)))
            try:
                worker = threading.Thread(target=foreign)
                worker.start()
                worker.join()
                self.assertEqual(errors[0][0], "ValueError")
                self.assertIn("not live", errors[0][1])
                self.assertFalse(pool.started)
            finally:
                self.close_and_assert(pool)

    def test_malformed_worker_count_refuses_without_retry(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary)
            try:
                with mock.patch.object(a, "_read_complete_runtime_sources", bad_runtime_result):
                    with self.assertRaisesRegex(ValueError, "omitted a member"):
                        pool.read_runtime_sources(root, rows, bindings, binding_name)
                self.assertTrue(pool.failed)
                with self.assertRaisesRegex(ValueError, "not live"):
                    pool.read_runtime_sources(root, rows, bindings, binding_name)
            finally:
                self.close_and_assert(pool)

    def test_actual_worker_exit_refuses_without_parent_reader_fallback(self):
        global MODE
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, trace=True)
            MODE = "exit-first"
            try:
                with self.assertRaises(Exception):
                    pool.read_runtime_sources(root, rows, bindings, binding_name)
                self.assertTrue(pool.failed)
                self.assertFalse(any(row["pid"] == PARENT for row in self.trace_rows()))
                with self.assertRaisesRegex(ValueError, "not live"):
                    pool.read_runtime_sources(root, rows, bindings, binding_name)
            finally:
                self.close_and_assert(pool)

    def git_fixture(self, temporary, *, trace=False):
        root, _rows, _bindings, _binding_name, trees, pool = self.fixture(
            temporary, trace=trace, bind=False)
        binding = {"schema": "hepta.runtime.public-source-closure.v2", "sources": {
            path.relative_to(root).as_posix(): member.pin(path.read_bytes())
            for path in sorted(root.iterdir())}}
        path = root / member.BINDING
        path.parent.mkdir(mode=0o755)
        raw = (json.dumps(binding, sort_keys=True, indent=2) + "\n").encode()
        path.write_bytes(raw)
        path.chmod(0o644)
        env = dict(os.environ, GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0")
        for argv in (["git", "init", "--quiet", str(root)],
                     ["git", "-C", str(root), "add", "--all"],
                     ["git", "-C", str(root), "-c", "user.name=Runtime source controls",
                      "-c", "user.email=runtime-source-controls@example.invalid",
                      "commit", "--quiet", "-m", "Exact complete source fixture"]):
            subprocess.run(argv, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           env=env, timeout=10)
        expected = {key: subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", rev], env=env, timeout=10).decode().strip()
            for key, rev in (("commit", "HEAD"), ("tree", "HEAD^{tree}"))}
        def owner(cls):
            result = cls.__new__(cls)
            result.runtime, result.expected_runtime = root, expected
            result.binding, result.binding_raw = binding, raw
            return result
        old = owner(reference.CurrentPublicCompiler)
        new = owner(member.CurrentPublicCompiler)
        new._v2 = True
        core_calls = []
        def core_recheck():
            pool.check_scope()
            for tree in trees:
                tree.recheck()
            core_calls.append("complete-core")
        new._core = types.SimpleNamespace(admission=a, _source_read_pool=pool,
                         driver_session=types.SimpleNamespace(read_pool=pool), _recheck=core_recheck)
        new.runtime_tuple = expected
        new.captured = {member.BINDING: raw}
        pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                  member.runtime_source_reader_binding(),
                                   binding_name=member.BINDING, binding_bytes=len(raw))
        self.clear_trace()
        return root, old, new, pool, core_calls

    def test_original_git_source_gate_and_all_sixteen_boundaries_execute(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, old, new, pool, core_calls = self.git_fixture(temporary, trace=True)
            try:
                self.assertEqual(old.check_runtime(), new.check_runtime(_read_pool=pool))
                self.clear_trace()
                for _ in range(16):
                    new._recheck()
                self.assertEqual(core_calls, ["complete-core"] * 16)
                child = [row for row in self.trace_rows() if row["pid"] != PARENT]
                expected_paths = sorted(str(root / name) for name in
                                        set(new.binding["sources"]) | {member.BINDING})
                self.assertEqual(sorted(row["path"] for row in child), sorted(expected_paths * 16))
                self.assertEqual(len(pool.executor._processes), 4)
            finally:
                self.close_and_assert(pool)

    def test_original_git_clean_mode_and_binding_failures_match(self):
        for change in ("tracked-bytes", "untracked", "physical-mode", "missing-bound-member"):
            with self.subTest(change=change), tempfile.TemporaryDirectory() as temporary:
                root, old, new, pool, _core_calls = self.git_fixture(temporary)
                if change == "tracked-bytes":
                    (root / "a.hepta").write_bytes(b"First source")
                elif change == "untracked":
                    (root / "unexpected").write_bytes(b"new")
                elif change == "physical-mode":
                    (root / "a.hepta").chmod(0o600)
                else:
                    old.binding["sources"]["absent.hepta"] = {"bytes": 0, "sha256": "0" * 64}
                try:
                    expected = outcome(old.check_runtime)
                    self.assertNotEqual(expected[0], "accepted")
                    self.assertEqual(outcome(lambda: new.check_runtime(_read_pool=pool)), expected)
                finally:
                    self.close_and_assert(pool)

    def test_core_failure_remains_before_runtime_or_captured_source_checks(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, _old, new, pool, _core_calls = self.git_fixture(temporary, trace=True)
            (root / "a.hepta").write_bytes(b"First source")
            sentinel = ValueError("original core products or retained inputs changed")
            new._core._recheck = mock.Mock(side_effect=sentinel)
            try:
                with self.assertRaises(ValueError) as caught:
                    new._recheck()
                self.assertIs(caught.exception, sentinel)
                self.assertEqual(self.trace_rows(), [])
                self.assertFalse(pool.started)
            finally:
                self.close_and_assert(pool)


    def test_complete_runtime_byte_totals_refuse_zero_short_extra_and_boolean(self):
        global BAD_RESULT_MODE
        for mode in ("zero", "short", "extra", "boolean"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as temporary:
                root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, trace=True)
                BAD_RESULT_MODE = mode
                try:
                    with mock.patch.object(a, "_read_complete_runtime_sources", bad_runtime_byte_result):
                        with self.assertRaisesRegex(ValueError, "omitted"):
                            pool.read_runtime_sources(root, rows, bindings, binding_name)
                    self.assertTrue(pool.failed)
                    with self.assertRaisesRegex(ValueError, "not live"):
                        pool.read_runtime_sources(root, rows, bindings, binding_name)
                    observed = self.trace_rows()
                    if mode == "zero":
                        self.assertEqual(observed, [])
                    else:
                        self.assertEqual(sorted(row["path"] for row in observed),
                                         sorted(str(root / row[0]) for row in rows))
                        self.assertTrue(all(row["pid"] != PARENT for row in observed))
                finally:
                    self.close_and_assert(pool)

    def test_binding_file_bytes_are_counted_for_every_duplicate_member(self):
        global BAD_RESULT_MODE
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, trace=True)
            repeated = (rows[-1], rows[1], rows[-1], rows[-1])
            BAD_RESULT_MODE = "omit-binding"
            try:
                with mock.patch.object(a, "_read_complete_runtime_sources", bad_runtime_byte_result):
                    with self.assertRaisesRegex(ValueError, "complete bytes"):
                        pool.read_runtime_sources(root, repeated, bindings, binding_name)
                self.assertTrue(pool.failed)
                self.assertEqual(sorted(row["path"] for row in self.trace_rows()),
                                 sorted(str(root / row[0]) for row in repeated))
            finally:
                self.close_and_assert(pool)

    def test_original_binding_extent_requires_exact_scalar_before_first_fork(self):
        for size in (True, -1, "21", None):
            with self.subTest(size=size), tempfile.TemporaryDirectory() as temporary:
                root, _rows, _bindings, binding_name, _trees, pool = self.fixture(temporary, bind=False)
                try:
                    with self.assertRaisesRegex(ValueError, "binding required"):
                        pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                                  member.runtime_source_reader_binding(),
                                                  binding_name=binding_name, binding_bytes=size)
                    self.assertFalse(pool.started)
                    self.assertIsNone(pool.runtime_inputs)
                    self.assertIsNone(pool.executor._processes or None)
                finally:
                    self.close_and_assert(pool)

    def test_later_binding_extent_refusal_follows_earlier_original_read_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, bind=False)
            pool.bind_runtime_sources(root, member.read_runtime_source_member,
                                      member.runtime_source_reader_binding(), binding_name=binding_name,
                                      binding_bytes=(root / binding_name).stat().st_size + 1)
            (root / "a.hepta").write_bytes(b"First source")
            try:
                expected = outcome(lambda: serial_rows(root, rows, bindings, binding_name))
                self.assertIn("a.hepta", expected[1])
                self.assertEqual(outcome(lambda: pool.read_runtime_sources(
                    root, rows, bindings, binding_name)), expected)
                self.assertTrue(pool.failed)
            finally:
                self.close_and_assert(pool)

    def test_binding_only_empty_and_repeated_domains_keep_all_complete_reads(self):
        with tempfile.TemporaryDirectory() as temporary:
            root, rows, bindings, binding_name, _trees, pool = self.fixture(temporary, trace=True)
            repeated = (rows[-1], rows[-1], rows[1])
            try:
                pool.read_runtime_sources(root, repeated, bindings, binding_name)
                self.assertEqual(sorted((row["path"], row["bytes"]) for row in self.trace_rows()),
                                 sorted((str(root / row[0]), (root / row[0]).stat().st_size)
                                        for row in repeated))
                self.assertFalse(pool.failed)
                self.assertTrue(all(row["pid"] != PARENT for row in self.trace_rows()))
            finally:
                self.close_and_assert(pool)


if __name__ == "__main__":
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(CompleteRuntimeSourceReadControls))
    if result.skipped or result.expectedFailures or result.unexpectedSuccesses:
        raise SystemExit("every complete Runtime source read control must actually execute")
    raise SystemExit(0 if result.wasSuccessful() else 1)
