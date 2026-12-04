"""Actual process/FD controls for optional overlapping parent materialization.

No original native, Rust or archived program is executed. The original Owner,
full statement plan and frozen AST are used with explicit small reader bodies.
"""
from __future__ import annotations
import copy
import importlib.util
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("overlap_original_controls", ROOT / "test_parallel_reader.py")
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)
m = t.m


class ParentOverlapControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="reader-overlap-controls-")
        self.root = Path(self.temporary.name)
        self.output = self.root / "output"
        self.bootstrap = self.output / "build/bootstrap"
        self.bootstrap.mkdir(mode=0o700, parents=True)
        image = b"complete-original-compiler-control\x00\xff"
        receipt = b'{"explicit":"source-control-only"}\n'
        for name in ("B1.image.bin", "B2.image.bin", "B3.image.bin"):
            (self.bootstrap / name).write_bytes(image)
        (self.bootstrap / "bootstrap.json").write_bytes(receipt)
        self.report = {"compiler_image_sha256": m.pin(image)["sha256"],
                       "compiler_bootstrap_sha256": m.pin(receipt)["sha256"],
                       "exact_integer": 2**63 + 19}
        self.caller_fd = os.open(self.bootstrap / "bootstrap.json", os.O_RDONLY)

    def tearDown(self):
        os.fstat(self.caller_fd)
        os.close(self.caller_fd)
        self.temporary.cleanup()

    def selected(self, name, callback=None, *, overlap=True, mode="parallel", seconds=5):
        return m.run(t.engine_fixture(callback), self.output, copy.deepcopy(self.report), self.root / name,
                     time.monotonic() + seconds, t.original_owner(), t.OWNER,
                     mode=mode, parent_overlap=overlap)

    def owner(self, name):
        return json.loads((self.root / name / "owner.json").read_bytes())

    def assert_reaped(self, value):
        self.assertTrue(value["cleanup"]["complete"])
        self.assertTrue(value["cleanup"]["observed_echild"])
        self.assertEqual(value["cleanup"]["remaining_children"], [])
        self.assertEqual(value["cleanup"]["errors"], [])
        self.assertEqual(value["cleanup"]["cleanup_seconds"], 3)
        self.assertLessEqual(value["cleanup"]["elapsed_seconds"], 3)
        for pid in value["direct_children"].values():
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

    def test_actual_parent_overlaps_both_workers_and_retains_all_values(self):
        read, write = os.pipe()
        parent = os.getpid()
        materialized = []
        started = set()
        first_indexes = {group: t.program().indexes(group)[0] for group in m.GROUPS}
        def callback(group, index, output, report):
            if group in first_indexes and index == first_indexes[group]:
                os.write(write, b"A" if group == "readers_a" else b"B")
            if group == "serial_materialization" and index == 56:
                self.assertEqual(os.getpid(), parent)
                limit = time.monotonic() + 1
                while len(started) < 2:
                    ready, _, _ = select.select([read], [], [], max(0, limit - time.monotonic()))
                    self.assertTrue(ready, "both readers must actually start before parent materialization")
                    started.update(os.read(read, 2))
            if group == "serial_materialization" and index in (76, 77):
                self.assertEqual(os.getpid(), parent)
                with tempfile.TemporaryDirectory(prefix="view-original-materialization-", dir=self.root) as temporary:
                    directory = Path(temporary)
                    self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                    (directory / "crate").mkdir()
                    carrier = directory / "crate/carrier"
                    carrier.write_bytes(bytes(range(256)))
                    self.assertEqual(carrier.read_bytes(), bytes(range(256)))
                    materialized.append(directory)
            if group == "serial_materialization" and index == 120:
                before = m.identity((output / "build").stat())
                (output / "build").mkdir(mode=0o700, parents=True, exist_ok=True)
                self.assertEqual(m.identity((output / "build").stat()), before)
        try:
            value = self.selected("overlap", callback)
        finally:
            os.close(read); os.close(write)
        self.assertEqual(started, {ord("A"), ord("B")})
        self.assertTrue(all(not path.exists() for path in materialized))
        self.assertEqual(value["parent_schedule"], "after_reader_release_before_join")
        self.assertTrue(value["materialization_inputs"]["complete_before"])
        self.assertTrue(value["materialization_inputs"]["complete_after"])
        events = value["events"]
        released = [row["at_ns"] for row in events if row["kind"] == "reader_fork_admitted"]
        parent_start = next(row["at_ns"] for row in events if row["kind"] == "parent_materialization_started")
        self.assertLess(max(released), parent_start)
        self.assert_reaped(value)
        self.selected("serial", overlap=False, mode="serial")
        self.assertEqual(m.semantic_results(self.root / "overlap"), m.semantic_results(self.root / "serial"))

    def test_failing_reader_interrupts_parent_and_preserves_first_failure(self):
        read, write = os.pipe()
        paths = []
        first_indexes = {group: t.program().indexes(group)[0] for group in m.GROUPS}
        def callback(group, index, output, report):
            if group in first_indexes and index == first_indexes[group]:
                os.read(read, 1)
                if group == "readers_a":
                    os._exit(7)
                time.sleep(2)
            if group == "serial_materialization" and index == 56:
                with tempfile.TemporaryDirectory(prefix="runtime-mcp-original-source-", dir=self.root) as temporary:
                    paths.append(Path(temporary))
                    (Path(temporary) / "carrier").write_bytes(b"original-materialization")
                    os.write(write, b"GG")
                    time.sleep(2)
        started = time.monotonic()
        try:
            with self.assertRaisesRegex(m.ReaderExitFailure, "readers_a failed"):
                self.selected("reader-failed", callback)
        finally:
            os.close(read); os.close(write)
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertTrue(all(not path.exists() for path in paths))
        value = self.owner("reader-failed")
        self.assertEqual(value["status"], "HOLD")
        self.assertEqual(value["error"]["type"], "ReaderExitFailure")
        self.assertIn(7, value["exit_codes"].values())
        self.assert_reaped(value)
        with self.assertRaises(ValueError):
            m.semantic_results(self.root / "reader-failed")

    def test_sigchld_observer_does_not_steal_parent_popen_exit_status(self):
        seen = []
        def callback(group, index, output, report):
            if group == "serial_materialization" and index == 56:
                for _ in range(4):
                    result = subprocess.run([sys.executable, "-I", "-B", "-c", "raise SystemExit(17)"],
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=1)
                    self.assertEqual((result.returncode, result.stdout, result.stderr), (17, b"", b""))
                    seen.append(result.returncode)
        value = self.selected("popen", callback)
        self.assertEqual(seen, [17] * 4)
        self.assertTrue(any(row["kind"] == "reader_exit_observed_without_reaping" for row in value["events"]))
        self.assert_reaped(value)

    def test_child_exit_during_parent_exception_save_keeps_original_failure(self):
        read, write = os.pipe()
        first_indexes = {group: t.program().indexes(group)[0] for group in m.GROUPS}
        first_error = LookupError("first-parent-error-must-survive-child-exit")
        def callback(group, index, output, report):
            if group in first_indexes and index == first_indexes[group]:
                os.read(read, 1)
                os._exit(7)
            if group == "serial_materialization" and index == 56:
                raise first_error
        original_failure = m.failure
        released = False
        def save_failure(error):
            nonlocal released
            if isinstance(error, LookupError) and not released:
                released = True
                os.write(write, b"GG")
                time.sleep(0.1)
            return original_failure(error)
        try:
            with patch.object(m, "failure", save_failure):
                with self.assertRaisesRegex(LookupError, "first-parent-error-must-survive") as captured:
                    self.selected("first-exception", callback)
                self.assertIs(captured.exception, first_error)
        finally:
            os.close(read); os.close(write)
        value = self.owner("first-exception")
        self.assertEqual(value["error"]["type"], "LookupError")
        self.assertTrue(any(row["kind"] == "reader_exit_deferred_for_active_parent_exception"
                            for row in value["events"]))
        self.assert_reaped(value)

    def test_child_failure_inside_handled_parent_error_refuses_next_statement(self):
        read, write = os.pipe()
        first_indexes = {group: t.program().indexes(group)[0] for group in m.GROUPS}
        visited = []
        def callback(group, index, output, report):
            if group in first_indexes and index == first_indexes[group]:
                os.read(read, 1)
                os._exit(9)
            if group == "serial_materialization":
                visited.append(index)
                if index == 56:
                    try:
                        raise KeyError("expected-original-parent-branch")
                    except KeyError:
                        os.write(write, b"GG")
                        time.sleep(0.1)
        try:
            with self.assertRaisesRegex(m.ReaderExitFailure, "failed during parent materialization"):
                self.selected("handled-error", callback)
        finally:
            os.close(read); os.close(write)
        self.assertEqual(visited, [56])
        value = self.owner("handled-error")
        self.assertEqual(value["error"]["type"], "ReaderExitFailure")
        self.assertTrue(any(row["kind"] == "reader_exit_deferred_for_active_parent_exception"
                            for row in value["events"]))
        self.assert_reaped(value)

    def test_child_exit_during_terminal_encoding_keeps_latched_parent_error(self):
        read, write = os.pipe()
        first_indexes = {group: t.program().indexes(group)[0] for group in m.GROUPS}
        first_error = LookupError("first-parent-error-before-terminal-encoding")
        released = False
        def callback(group, index, output, report):
            if group in first_indexes and index == first_indexes[group]:
                os.read(read, 1)
                os._exit(7)
            if group == "serial_materialization" and index == 56:
                raise first_error
        original_encoded = m.encoded
        def encode_terminal(value):
            nonlocal released
            if (type(value) is dict and value.get("group") == "serial_materialization"
                    and value.get("error", {}).get("type") == "LookupError" and not released):
                self.assertIsNone(sys.exception(), "this control must exercise the post-except window")
                released = True
                os.write(write, b"GG")
                time.sleep(0.1)
            return original_encoded(value)
        try:
            with patch.object(m, "encoded", encode_terminal):
                with self.assertRaisesRegex(LookupError, "before-terminal-encoding") as captured:
                    self.selected("terminal-encoding", callback)
                self.assertIs(captured.exception, first_error)
        finally:
            os.close(read); os.close(write)
        self.assertTrue(released)
        value = self.owner("terminal-encoding")
        self.assertEqual(value["error"]["type"], "LookupError")
        self.assertTrue(any(row["kind"] == "reader_exit_deferred_for_active_parent_exception"
                            and row["parent_error_type"] == "LookupError" for row in value["events"]))
        self.assert_reaped(value)

    def test_parent_failure_reaps_already_started_workers(self):
        first_error = LookupError("original-parent-error-remains-first")
        def callback(group, index, output, report):
            if group in m.GROUPS:
                time.sleep(0.02)
            if group == "serial_materialization" and index == 56:
                raise first_error
        with self.assertRaisesRegex(LookupError, "original-parent-error-remains-first") as captured:
            self.selected("parent-failed", callback)
        self.assertIs(captured.exception, first_error)
        value = self.owner("parent-failed")
        self.assertEqual(value["error"]["type"], "LookupError")
        self.assertEqual(len(value["children"]), 2)
        self.assert_reaped(value)

    def test_missing_existing_constructor_input_refuses_before_fork(self):
        (self.bootstrap / "bootstrap.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.selected("missing")
        value = self.owner("missing")
        self.assertEqual(value["children"], {})
        self.assertFalse(value["materialization_inputs"]["complete_before"])
        self.assertTrue(value["cleanup"]["observed_echild"])
        self.assertFalse((self.bootstrap / "bootstrap.json").exists())

    def test_same_bytes_rewrite_of_bootstrap_identity_is_refused(self):
        path = self.bootstrap / "B1.image.bin"
        raw = path.read_bytes()
        def callback(group, index, output, report):
            if group == "serial_materialization" and index == 120:
                path.write_bytes(raw)
        with self.assertRaisesRegex(ValueError, "constructor input bytes or identity"):
            self.selected("same-bytes-rewrite", callback)
        self.assertEqual(path.read_bytes(), raw)
        self.assert_reaped(self.owner("same-bytes-rewrite"))

    def test_build_directory_replacement_and_symlink_are_refused_without_external_write(self):
        outside = self.root / "outside"; outside.mkdir(mode=0o751)
        sentinel = outside / "sentinel"; sentinel.write_bytes(b"unchanged-outside")
        before = m.identity(outside.stat()), m.identity(sentinel.stat())
        build, held = self.output / "build", self.output / "held-build"
        def callback(group, index, output, report):
            if group == "serial_materialization" and index == 120:
                build.rename(held)
                build.symlink_to(outside, target_is_directory=True)
        try:
            with self.assertRaisesRegex(ValueError, "(ancestor|directory).*changed|ancestor.*replaced"):
                self.selected("replaced", callback)
            self.assertEqual((m.identity(outside.stat()), m.identity(sentinel.stat())), before)
            self.assertEqual(sentinel.read_bytes(), b"unchanged-outside")
            self.assert_reaped(self.owner("replaced"))
        finally:
            if build.is_symlink(): build.unlink()
            if held.exists(): held.rename(build)

    def test_worker_filesystem_writes_still_refuse_during_overlap(self):
        target = self.output / "must-not-be-written"
        def callback(group, index, output, report):
            if group == "readers_b" and index == 11:
                target.write_bytes(b"forbidden")
        with self.assertRaises((m.ReaderExitFailure, ValueError)):
            self.selected("worker-write", callback)
        self.assertFalse(target.exists())
        value = self.owner("worker-write")
        self.assertEqual(value["status"], "HOLD")
        self.assert_reaped(value)

    def test_same_deadline_covers_parent_materialization_and_workers(self):
        def callback(group, index, output, report):
            if group == "serial_materialization" and index == 56:
                time.sleep(2)
            if group in m.GROUPS:
                time.sleep(0.05)
        started = time.monotonic()
        with self.assertRaises((TimeoutError, ValueError)):
            self.selected("deadline", callback, seconds=0.4)
        value = self.owner("deadline")
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertEqual(value["status"], "HOLD")
        self.assert_reaped(value)

    def test_parent_cancellation_during_overlap_reaps_both_workers(self):
        def callback(group, index, output, report):
            if group in m.GROUPS:
                time.sleep(0.02)
            if group == "serial_materialization" and index == 56:
                os.kill(os.getpid(), signal.SIGTERM)
        before = signal.getsignal(signal.SIGCHLD)
        with self.assertRaises(InterruptedError):
            self.selected("cancelled", callback)
        self.assertEqual(signal.getsignal(signal.SIGCHLD), before)
        self.assert_reaped(self.owner("cancelled"))

    def test_unknown_sigchld_handler_is_preserved_and_refused(self):
        original = signal.getsignal(signal.SIGCHLD)
        def other_owner(signum, frame):
            pass
        signal.signal(signal.SIGCHLD, other_owner)
        try:
            with self.assertRaisesRegex(ValueError, "another child observer"):
                self.selected("other-observer")
            self.assertIs(signal.getsignal(signal.SIGCHLD), other_owner)
            self.assert_reaped(self.owner("other-observer"))
        finally:
            signal.signal(signal.SIGCHLD, original)

    def test_serial_mode_cannot_implicitly_enable_parent_overlap(self):
        with self.assertRaisesRegex(ValueError, "explicit two-reader"):
            self.selected("invalid-serial", mode="serial")
        self.assertFalse((self.root / "invalid-serial").exists())

    def test_each_handler_restore_failure_keeps_parent_error_and_attempts_remaining_restores(self):
        real_mask, real_signal = signal.pthread_sigmask, signal.signal
        old_mask = real_mask(signal.SIG_BLOCK, set())
        old_handler = signal.getsignal(signal.SIGCHLD)
        for target in ("block_restore_window", "restore_handler", "restore_mask"):
            with self.subTest(boundary=target):
                calls, counts = [], {"mask": 0, "handler": 0}
                first = LookupError("first-parent-error-before-" + target)
                owner = types.SimpleNamespace(direct_pidfds={}, events=[])
                def mask(how, selected):
                    counts["mask"] += 1
                    number = counts["mask"]
                    calls.append(("mask", number))
                    if (target == "block_restore_window" and number == 3
                            or target == "restore_mask" and number == 4):
                        raise OSError(5, "explicit-mask-restoration-fault")
                    return real_mask(how, selected)
                def handler(signum, selected):
                    counts["handler"] += 1
                    calls.append(("handler", counts["handler"]))
                    if target == "restore_handler" and counts["handler"] == 2:
                        raise OSError(5, "explicit-handler-restoration-fault")
                    return real_signal(signum, selected)
                try:
                    with patch.object(signal, "pthread_sigmask", mask), patch.object(signal, "signal", handler):
                        with self.assertRaises(LookupError) as captured:
                            with m.reader_exit_during_materialization(owner, {}):
                                raise first
                    self.assertIs(captured.exception, first)
                    self.assertEqual(counts, {"mask": 4, "handler": 2})
                    errors = [row for row in owner.events
                              if row["kind"] == "additional_child_handler_restore_error"]
                    self.assertEqual(len(errors), 1)
                    self.assertEqual(errors[0]["boundary"], target)
                    self.assertEqual(errors[0]["type"], "OSError")
                finally:
                    real_signal(signal.SIGCHLD, old_handler)
                    real_mask(signal.SIG_SETMASK, old_mask)


if __name__ == "__main__":
    unittest.main(verbosity=2)
