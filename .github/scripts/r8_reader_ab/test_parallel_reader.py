"""New scheduler controls only: no native program or original gate is run.

The actual frozen 144-statement AST and eight original Owner methods are bound
in full. Small engine fixtures replace evidence calls only in scheduler tests.
"""
from __future__ import annotations
import ast
import builtins
import copy
import ctypes
import errno
import importlib.util
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("candidate_parallel_reader", ROOT / "parallel_reader.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
SOURCE = (ROOT / "frozen_compare.py").read_bytes()
PLAN = (ROOT / "plan.json").read_bytes()
OWNER = (ROOT / "prepare.py").read_bytes()


def code_named(compiled, name):
    return next(row for row in compiled.co_consts if type(row) is types.CodeType and row.co_name == name)


def original_owner():
    code = compile(OWNER, str(ROOT / "prepare.py"), "exec", dont_inherit=True, optimize=0)
    env = dict(__name__="frozen_owner_controls", ctypes=ctypes, os=os, signal=signal,
               Path=Path, sys=sys, time=time, subprocess=subprocess)
    for name in ("require", "proc_table"):
        env[name] = types.FunctionType(code_named(code, name), env)
    return builtins.__build_class__(types.FunctionType(code_named(code, "Owner"), env), "Owner")


def program():
    code = compile(SOURCE, str(ROOT / "frozen_compare.py"), "exec", dont_inherit=True, optimize=0)
    original = types.FunctionType(code_named(code, "check_input_pins"), {"Path": Path})
    return m.Program(original, SOURCE, PLAN)


def engine_fixture(callback=None):
    p = program()
    def compile_fixture(group, begin, end, observed):
        def execute(output, report):
            for index in p.indexes(group):
                begin(index)
                def actual():
                    if callback is not None:
                        callback(group, index, output, report)
                    return {"index": index, "all_bytes": [0, 255, "\u03b1"], "exact_integer": 2**63 + 17}
                value = observed(str(index) + ":control", actual)
                if value["index"] != index:
                    raise AssertionError("fixture full value differs")
                end(index)
        return execute, {"scope": "scheduler-controls-only", "original_gate_executed": False,
                         "original_statement_indices": p.indexes(group)}
    p.compile_group = compile_fixture
    return p


class OriginalSourceControls(unittest.TestCase):
    def test_complete_source_and_plan_are_required(self):
        p = program()
        for source, plan in ((SOURCE + b"\n", PLAN), (SOURCE, PLAN + b" ")):
            with self.assertRaisesRegex(ValueError, "differs"):
                m.Program(p.original, source, plan)

    def test_actual_loaded_function_code_is_required(self):
        p = program()
        changed = p.original.__code__.replace(co_consts=p.original.__code__.co_consts + ("changed",))
        with self.assertRaisesRegex(ValueError, "executed original checker code"):
            m.Program(types.FunctionType(changed, p.original.__globals__), SOURCE, PLAN)

    def test_all_144_statement_bodies_inverse_exactly(self):
        p = program()
        seen = []
        for group in ("serial_admission", *m.GROUPS, "serial_final"):
            _, generated = p.compile_group(group, lambda i: None, lambda i: None, lambda *a: None)
            fn = next(n for n in ast.parse(generated["generated_source"]).body if isinstance(n, ast.FunctionDef))
            indexes = p.indexes(group)
            self.assertEqual(len(fn.body), len(indexes) * 3)
            for start, index in zip(range(0, len(fn.body), 3), indexes):
                node = m.Unobserve().visit(copy.deepcopy(fn.body[start + 1]))
                self.assertEqual(m.full_ast(node), m.full_ast(p.function.body[index]))
                self.assertEqual(fn.body[start].value.func.id, "_begin_reader_statement")
                self.assertEqual(fn.body[start + 2].value.func.id, "_end_reader_statement")
            seen.extend(indexes)
        self.assertEqual(sorted(seen), list(range(144)))

    def test_all_original_owner_methods_are_bound(self):
        cls = original_owner()
        self.assertEqual(len(m.original_owner(cls, OWNER)["class_methods"]), 8)
        cls.tick = lambda self: None
        with self.assertRaisesRegex(ValueError, "owner method"):
            m.original_owner(cls, OWNER)

    def test_semantic_calls_cover_workers_and_parent_checks(self):
        p = program()
        calls = []
        for group in ("serial_admission", *m.GROUPS, "serial_final"):
            _, generated = p.compile_group(group, lambda i: None, lambda i: None, lambda *a: None)
            calls += [row["call"] for row in generated["call_descriptors"]]
        for name in ("sources", "verify_pipeline_receipts", "verify_collected_receipts",
                     "check_original_sources", "validate_cold_evidence", "retained_filesystem_parity",
                     "filesystem_public_original", "service_pipeline.original_fixture_transport",
                     "retained_config_original", "retained_execution_original", "check_compiled_modules"):
            self.assertIn(name, calls)


class DirectoryControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-directory-control-")
        self.root = Path(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()

    def test_parent_rename_symlink_never_writes_outside(self):
        inside = self.root / "inside"; inside.mkdir()
        outside = self.root / "outside"; outside.mkdir(mode=0o751)
        d = m.Directory(inside / "owned", create=True)
        inside.rename(self.root / "moved")
        inside.symlink_to(outside, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, "ancestor"):
                d.save("must-not-exist", b"new")
            with self.assertRaises(ValueError):
                d.close()
            self.assertFalse((outside / "must-not-exist").exists())
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o751)
        finally:
            d.close(verify=False)

    def test_same_bytes_inode_replacement_refuses(self):
        d = m.Directory(self.root / "owned", create=True)
        d.save("value", b"pinned")
        original_read, swapped = os.read, False
        def read(fd, count):
            nonlocal swapped
            raw = original_read(fd, count)
            if not swapped:
                swapped = True
                (d.path / "value").unlink()
                (d.path / "value").write_bytes(b"pinned")
            return raw
        try:
            with patch.object(m.os, "read", side_effect=read):
                with self.assertRaisesRegex(ValueError, "changed"):
                    d.read("value", limit=32)
        finally:
            d.close()

    def test_hardlink_fifo_symlink_are_rejected(self):
        d = m.Directory(self.root / "owned", create=True)
        d.save("original", b"value")
        os.link(d.path / "original", d.path / "hard")
        os.mkfifo(d.path / "fifo")
        (d.path / "symlink").symlink_to(d.path / "original")
        try:
            for name in ("hard", "fifo", "symlink"):
                with self.assertRaises((ValueError, OSError)):
                    d.read(name, limit=32)
        finally:
            d.close()

    def test_create_only_keeps_first_failure(self):
        d = m.Directory(self.root / "owned", create=True)
        try:
            d.save("first", b"original-failure")
            with self.assertRaises(FileExistsError):
                d.save("first", b"replacement")
            self.assertEqual(d.read("first", limit=100), b"original-failure")
        finally:
            d.close()

    def test_mode_change_refuses_and_closes_all_owned_fds(self):
        baseline = set(os.listdir("/proc/self/fd"))
        d = m.Directory(self.root / "owned", create=True)
        os.chmod(d.path, 0o750)
        with self.assertRaisesRegex(ValueError, "directory identity"):
            d.close()
        self.assertEqual(set(os.listdir("/proc/self/fd")), baseline)

    def test_relative_dirfd_write_is_rejected(self):
        d = m.Directory(self.root / "owned", create=True)
        try:
            with m.ReadOnlyCalls():
                with self.assertRaisesRegex(ValueError, "filesystem write"):
                    os.open("outside", os.O_WRONLY | os.O_CREAT, 0o600, dir_fd=d.fd)
            self.assertFalse((d.path / "outside").exists())
        finally:
            d.close()


class SchedulerControls(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="reader-scheduler-control-")
        self.root = Path(self.temp.name)
        self.report = {"scope": "engine-control", "large_integer": 2**63 + 1}
        self.owner = original_owner()
    def tearDown(self):
        self.assertFalse(m.descendants(), "control left a live or unreaped child")
        self.temp.cleanup()

    def run_selected(self, name="parallel", *, callback=None, mode="parallel", allowance=8):
        return m.run(engine_fixture(callback), self.root, self.report, self.root / name,
                     time.monotonic() + allowance, self.owner, OWNER, mode=mode)

    def test_serial_parallel_full_results_and_144_statements_equal(self):
        serial = self.run_selected("serial", mode="serial")
        parallel = self.run_selected("parallel")
        self.assertEqual(m.semantic_results(self.root / "serial"), m.semantic_results(self.root / "parallel"))
        self.assertEqual(len(m.semantic_results(self.root / "parallel")["complete_reader_values"]), 144)
        self.assertEqual(len(serial["children"]), 1)
        self.assertEqual(len(parallel["children"]), 2)
        self.assertTrue(parallel["cleanup"]["observed_echild"])
        self.assertFalse(parallel["original_stage_qualification"])
        for row in parallel["children"].values():
            self.assertGreater(row["start_ticks"], 0)
            self.assertEqual(row["pid"], row["group"])
            self.assertEqual(row["pid"], row["session"])

    def test_first_reader_failure_and_partial_results_are_preserved(self):
        def error(group, index, output, report):
            if group == "readers_a" and index == 50:
                raise LookupError("first-reader-error")
        with self.assertRaisesRegex(ValueError, "group failed"):
            self.run_selected(callback=error)
        terminal = json.loads((self.root / "parallel/readers_a/terminal.json").read_bytes())
        self.assertEqual(terminal["status"], "HOLD")
        self.assertEqual(terminal["error"]["message"], "first-reader-error")
        self.assertEqual(terminal["completed_statements"], [])
        self.assertEqual(terminal["entered_statements"], [50])
        rows = list(map(json.loads, (self.root / "parallel/readers_a/readers.jsonl").read_bytes().splitlines()))
        self.assertEqual(rows[-1]["event"], "reader_error")
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertEqual(owner["status"], "HOLD")
        self.assertIn("terminal.json", owner["group_files"]["readers_a"])

    def test_report_mutation_refuses_private_child_memory(self):
        def change(group, index, output, report):
            if group == "readers_a" and index == 50:
                report["large_integer"] = 0
        with self.assertRaises(ValueError):
            self.run_selected(callback=change)
        terminal = json.loads((self.root / "parallel/readers_a/terminal.json").read_bytes())
        self.assertIn("input report", terminal["error"]["message"])
        self.assertEqual(self.report["large_integer"], 2**63 + 1)

    def test_shared_source_write_refuses_before_modification(self):
        source = self.root / "source"; source.write_bytes(b"frozen")
        before = m.identity(source.stat())
        def change(group, index, output, report):
            if group == "readers_a" and index == 50:
                source.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            self.run_selected(callback=change)
        self.assertEqual(source.read_bytes(), b"frozen")
        self.assertEqual(m.identity(source.stat()), before)

    def test_parent_cancellation_reaps_both_readers(self):
        def cancel(group, index, output, report):
            if group == "readers_a" and index == 50:
                os.kill(os.getppid(), signal.SIGTERM)
                time.sleep(0.2)
        with self.assertRaises(InterruptedError):
            self.run_selected(callback=cancel)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertEqual(owner["cleanup"]["remaining_children"], [])
        self.assertEqual(owner["cleanup"]["cleanup_seconds"], 3)

    def test_term_ignoring_new_session_descendant_is_killed_reaped(self):
        def orphan(group, index, output, report):
            if group == "readers_a" and index == 50:
                child = os.fork()
                if child == 0:
                    os.setsid()
                    signal.signal(signal.SIGTERM, signal.SIG_IGN)
                    time.sleep(20)
                    os._exit(0)
                time.sleep(0.03)
                raise RuntimeError("fail-after-new-session-child")
        with self.assertRaises(ValueError):
            self.run_selected(callback=orphan)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertLess(owner["cleanup"]["elapsed_seconds"], 3)
        killed = {row["pid"] for row in owner["events"]
                  if row["kind"] == "cleanup_signal" and row["signal"] == signal.SIGKILL}
        reaped = {row["pid"] for row in owner["events"] if row["kind"] == "reaped"}
        self.assertTrue(killed)
        self.assertTrue(killed <= reaped)

    def test_absolute_deadline_has_no_per_worker_reset(self):
        def pause(group, index, output, report):
            if group.startswith("readers"):
                time.sleep(0.05)
        started = time.monotonic()
        with self.assertRaises((TimeoutError, ValueError)):
            self.run_selected(callback=pause, allowance=0.3)
        self.assertLess(time.monotonic() - started, 3.6)
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])

    def test_caller_fds_signals_and_subreaper_are_preserved(self):
        fd = os.open(self.root / "caller", os.O_WRONLY | os.O_CREAT, 0o600)
        previous = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM, signal.SIGALRM)}
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        subreaper = m.subreaper()
        fds = set(os.listdir("/proc/self/fd"))
        try:
            self.run_selected()
            os.write(fd, b"caller-still-owns-this")
            self.assertEqual(set(os.listdir("/proc/self/fd")), fds)
            self.assertEqual({s: signal.getsignal(s) for s in previous}, previous)
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
            self.assertEqual(m.subreaper(), subreaper)
        finally:
            os.close(fd)

    def test_late_save_keeps_first_owner_and_refuses(self):
        original = m.Directory.save
        deadline = time.monotonic() + 0.7
        def delayed(directory, name, raw):
            original(directory, name, raw)
            if name == "owner.json":
                time.sleep(max(0, deadline - time.monotonic()) + 0.01)
        with patch.object(m.Directory, "save", delayed):
            with self.assertRaisesRegex(ValueError, "deadline"):
                m.run(engine_fixture(), self.root, self.report, self.root / "late", deadline,
                      self.owner, OWNER, mode="parallel")
        raw = (self.root / "late/owner.json").read_bytes()
        late = json.loads((self.root / "late/terminal-hold.json").read_bytes())
        self.assertEqual(late["status"], "HOLD")
        self.assertEqual(late["first_owner"], m.pin(raw))
        with self.assertRaisesRegex(ValueError, "late HOLD"):
            m.semantic_results(self.root / "late")

    def test_pidfd_open_first_failure_still_reaps_registered_child(self):
        original = os.pidfd_open
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        refused = False
        def fail_once(pid, *args):
            nonlocal refused
            if not refused:
                refused = True
                raise OSError(errno.EMFILE, "controlled first pidfd refusal")
            return original(pid, *args)
        with patch.object(m.os, "pidfd_open", fail_once):
            with self.assertRaisesRegex(OSError, "first pidfd refusal"):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertTrue(owner["cleanup"]["observed_echild"])
        self.assertEqual(len(owner["direct_children"]), 1)
        reaped = {row["pid"] for row in owner["events"] if row["kind"] == "reaped"}
        self.assertTrue(set(owner["direct_children"].values()) <= reaped)
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)

    def test_signal_before_fork_returns_cannot_unwind_parent_caller(self):
        original = os.fork
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        def signal_before_return():
            child = original()
            if child == 0:
                os.kill(os.getpid(), signal.SIGTERM)
            return child
        with patch.object(m.os, "fork", signal_before_return):
            with self.assertRaisesRegex(ValueError, "child readiness"):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])
        self.assertTrue(owner["cleanup"]["observed_echild"])
        self.assertEqual(len(owner["direct_children"]), 1)
        self.assertEqual(list(owner["exit_codes"].values()), [-signal.SIGTERM])
        self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
        self.assertTrue(self.root.is_dir())

    def test_fork_failure_restores_mask_and_closes_only_owned_fds(self):
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        descriptor = os.open(self.root / "caller", os.O_WRONLY | os.O_CREAT, 0o600)
        before = set(os.listdir("/proc/self/fd"))
        try:
            with patch.object(m.os, "fork", side_effect=OSError(errno.EAGAIN, "controlled fork refusal")):
                with self.assertRaisesRegex(OSError, "controlled fork refusal"):
                    self.run_selected()
            owner = json.loads((self.root / "parallel/owner.json").read_bytes())
            self.assertEqual(owner["status"], "HOLD")
            self.assertEqual(owner["direct_children"], {})
            self.assertTrue(owner["cleanup"]["complete"])
            self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, set()), previous_mask)
            self.assertEqual(set(os.listdir("/proc/self/fd")), before)
            os.write(descriptor, b"caller-owned")
        finally:
            os.close(descriptor)

    def test_data_reader_rejects_failed_exit_cleanup_and_extra_group_file(self):
        self.run_selected()
        path = self.root / "parallel/owner.json"
        original = path.read_bytes()
        owner = json.loads(original)
        for key, value in (("complete", False), ("observed_echild", False),
                           ("errors", ["controlled"]), ("remaining_children", [12345])):
            altered = copy.deepcopy(owner)
            altered["cleanup"][key] = value
            path.write_bytes(m.encoded(altered))
            with self.assertRaisesRegex(ValueError, "cleanup"):
                m.semantic_results(self.root / "parallel")
        altered = copy.deepcopy(owner)
        altered["exit_codes"][next(iter(altered["exit_codes"]))] = 1
        path.write_bytes(m.encoded(altered))
        with self.assertRaisesRegex(ValueError, "exited zero"):
            m.semantic_results(self.root / "parallel")
        path.write_bytes(original)
        (self.root / "parallel/readers_a/worker-error.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "worker error"):
            m.semantic_results(self.root / "parallel")

    def test_terminal_save_failure_cannot_succeed(self):
        original = m.Directory.create
        def failed(directory, name):
            if name == "terminal.json" and directory.path.name == "readers_a":
                raise OSError(errno.ENOSPC, "controlled terminal persistence refusal")
            return original(directory, name)
        with patch.object(m.Directory, "create", failed):
            with self.assertRaises(ValueError):
                self.run_selected()
        owner = json.loads((self.root / "parallel/owner.json").read_bytes())
        self.assertEqual(owner["status"], "HOLD")
        self.assertTrue(owner["cleanup"]["complete"])

    def test_existing_child_is_refused_without_signalling_it(self):
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", "import time; time.sleep(10)"])
        try:
            with self.assertRaisesRegex(ValueError, "quiescent"):
                self.run_selected()
            self.assertIsNone(child.poll())
        finally:
            child.terminate(); child.wait(timeout=3)

    def test_existing_thread_is_refused_before_fork(self):
        event = threading.Event()
        thread = threading.Thread(target=event.wait)
        thread.start()
        try:
            with self.assertRaisesRegex(ValueError, "single-threaded"):
                self.run_selected()
        finally:
            event.set(); thread.join(timeout=1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
