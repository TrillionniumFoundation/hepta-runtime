# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Real Linux FD/process controls for the original-byte native input pump."""
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import threading
import time
import unittest
from unittest import mock

_spec = importlib.util.spec_from_file_location(
    "hia_native_read_pipe_under_test", Path(__file__).with_name("hia_native_read_pipe.py"))
pump = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pump)


class Proxy:
    def __init__(self, original, **overrides):
        self.original, self.overrides = original, overrides

    def __getattr__(self, name):
        return self.overrides[name] if name in self.overrides else getattr(self.original, name)


def fd_snapshot():
    result = {}
    for name in os.listdir("/proc/self/fd"):
        try:
            value = os.fstat(int(name))
            result[int(name)] = (value.st_dev, value.st_ino, stat.S_IFMT(value.st_mode))
        except OSError as error:
            if error.errno != errno.EBADF:
                raise
    return result


class NativeReadInputPipeTests(unittest.TestCase):
    def setUp(self):
        self.before = fd_snapshot()
        self.fds, self.pumps, self.children = [], [], []

    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=3)
        for item in self.pumps:
            item.cancel()
            try:
                item.close(cleanup_deadline=time.monotonic() + 3)
            except pump.NativeReadPipeRefused:
                pass  # cleanup faults remain refusal; actual FD equality is still required
            self.assertFalse(item.observation()["writer_alive"])
        for fd in reversed(self.fds):
            os.close(fd)
        self.assertEqual(fd_snapshot(), self.before, "real descriptor leaked or changed")

    def own(self, fd):
        self.fds.append(fd)
        return fd

    def retire(self, fd):
        self.fds.remove(fd)
        os.close(fd)

    def sealed(self, raw=b"request", seals=True):
        fd = self.own(os.memfd_create("native-read-test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING))
        offset = 0
        while offset < len(raw):
            offset += os.write(fd, raw[offset:])
        os.fchmod(fd, 0o400)
        if seals:
            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, pump._NRP_SEALS)
        return fd

    def prepare(self, raw=b"request", *, fd=None, seconds=3):
        fd = self.sealed(raw) if fd is None else fd
        item = pump.NativeReadInputPipe(fd, expected_bytes=len(raw),
                                       expected_sha256=hashlib.sha256(raw).hexdigest(),
                                       deadline=time.monotonic() + seconds)
        self.pumps.append(item)
        return item

    def child(self, item, exit_code=0, program=None):
        program = program or (
            "import os,stat,sys\n"
            "assert stat.S_ISFIFO(os.fstat(0).st_mode) and os.get_blocking(0)\n"
            "raw=sys.stdin.buffer.read()\n"
            "sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()\n"
            "sys.exit(" + str(exit_code) + ")\n")
        child = subprocess.Popen([sys.executable, "-I", "-B", "-c", program],
                                 stdin=item.read_fd, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, close_fds=True)
        self.children.append(child)
        return child

    def finish(self, item):
        return item.finish(cleanup_deadline=time.monotonic() + 3)

    def wait_written(self, item):
        until = time.monotonic() + 1
        while item.observation()["bytes_written"] == 0:
            if item.observation()["writer_done"] or time.monotonic() >= until:
                self.fail("writer did not reach an actual partial prefix")
            time.sleep(0.002)

    def drain(self, fd):
        chunks = []
        while True:
            raw = os.read(fd, 65536)
            if not raw:
                return b"".join(chunks)
            chunks.append(raw)

    def test_full_512k_binary_bytes_blocking_fifo_and_eof(self):
        raw = bytes(range(256)) * 2048
        item = self.prepare(raw)
        child = self.child(item)
        item.start()
        stdout, stderr = child.communicate(timeout=3)
        row = self.finish(item)
        self.assertEqual((child.returncode, stdout, stderr), (0, raw, b""))
        self.assertEqual(row["bytes_written"], len(raw))
        self.assertEqual(row["written_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertTrue(row["input_complete"])
        self.assertFalse(row["child_success_proved"])
        self.assertLessEqual(row["writer_finished_monotonic"], row["deadline_monotonic"])
        self.assertTrue(all(row[key + "_closed"] for key in item._pending))

    def test_source_offset_unchanged_and_original_fd_reuse_is_safe(self):
        raw = b"\xff\x00not-json\r\n" * 2048
        fd = self.sealed(raw)
        os.lseek(fd, 7, os.SEEK_SET)
        item = self.prepare(raw, fd=fd)
        self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 7)
        self.retire(fd)
        replacement = self.own(os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC))
        self.assertEqual(replacement, fd)
        before = os.fstat(replacement)
        child = self.child(item)
        item.start()
        self.assertEqual(child.communicate(timeout=3), (raw, b""))
        self.assertTrue(self.finish(item)["input_complete"])
        self.assertEqual(os.fstat(replacement), before)

    def test_completed_input_does_not_claim_child_exit_success(self):
        item = self.prepare()
        child = self.child(item, exit_code=9)
        item.start()
        self.assertEqual(child.communicate(timeout=3), (b"request", b""))
        self.assertEqual(child.returncode, 9)
        row = self.finish(item)
        self.assertTrue(row["input_complete"])
        self.assertIs(row["child_success_proved"], False)

    def test_empty_input_does_not_invent_request_validation(self):
        item = self.prepare(b"")
        child = self.child(item)
        item.start()
        self.assertEqual(child.communicate(timeout=3), (b"", b""))
        self.assertEqual(self.finish(item)["bytes_written"], 0)

    def test_public_limit_and_metadata_reject_before_duplication(self):
        fd = self.sealed()
        for size, digest, deadline in [
                (524289, "0" * 64, time.monotonic() + 3),
                (-1, "0" * 64, time.monotonic() + 3),
                (True, "0" * 64, time.monotonic() + 3),
                (7, "A" * 64, time.monotonic() + 3),
                (7, "0" * 63, time.monotonic() + 3),
                (7, "0" * 64, float("nan")),
                (7, "0" * 64, float("inf")), (7, "0" * 64, True)]:
            with self.subTest(size=size, digest=digest, deadline=deadline):
                with mock.patch.object(pump, "_nrp_fcntl", Proxy(fcntl, fcntl=mock.Mock(
                        side_effect=AssertionError("must not allocate")))):
                    with self.assertRaises(pump.NativeReadPipeRefused):
                        pump.NativeReadInputPipe(fd, expected_bytes=size,
                                                 expected_sha256=digest, deadline=deadline)

    def test_expired_deadline_rejects_before_capture(self):
        fd = self.sealed()
        with mock.patch.object(pump, "_nrp_os", Proxy(os, fstat=mock.Mock(
                side_effect=AssertionError("must not capture")))):
            with self.assertRaises(TimeoutError):
                pump.NativeReadInputPipe(fd, expected_bytes=7, expected_sha256="0" * 64,
                                         deadline=time.monotonic() - 1)

    def test_wrong_size_and_sha_leave_original_untouched(self):
        fd = self.sealed()
        for size, digest in [(6, hashlib.sha256(b"request").hexdigest()), (7, "0" * 64)]:
            with self.subTest(size=size):
                before = fd_snapshot()
                with self.assertRaises(pump.NativeReadPipeRefused):
                    pump.NativeReadInputPipe(fd, expected_bytes=size, expected_sha256=digest,
                                             deadline=time.monotonic() + 3)
                self.assertEqual(fd_snapshot(), before)
                self.assertEqual(os.pread(fd, 7, 0), b"request")

    def test_unsealed_and_nonregular_input_are_refused(self):
        fd = self.sealed(seals=False)
        pipe_fds = os.pipe2(os.O_CLOEXEC)
        self.fds.extend(pipe_fds)
        for original in (fd, pipe_fds[0]):
            before = fd_snapshot()
            with self.assertRaises(pump.NativeReadPipeRefused):
                pump.NativeReadInputPipe(original, expected_bytes=7,
                                         expected_sha256=hashlib.sha256(b"request").hexdigest(),
                                         deadline=time.monotonic() + 3)
            self.assertEqual(fd_snapshot(), before)

    def test_missing_seal_seal_is_refused(self):
        fd = self.sealed(seals=False)
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, pump._NRP_SEALS & ~fcntl.F_SEAL_SEAL)
        with self.assertRaises(pump.NativeReadPipeRefused):
            self.prepare(fd=fd)

    def test_source_mode_change_after_capture_is_refused(self):
        fd = self.sealed()
        item = self.prepare(fd=fd)
        held = self.own(os.dup(item.read_fd))
        os.fchmod(fd, 0o600)
        item.start()
        with self.assertRaisesRegex(pump.NativeReadPipeRefused, "identity changed"):
            self.finish(item)
        self.assertEqual(self.drain(held), b"")

    def test_actual_partial_writes_and_eintr_preserve_every_byte(self):
        raw = bytes(range(256)) * 512
        item = self.prepare(raw)
        child = self.child(item)
        counter = [0]
        def write(fd, data):
            counter[0] += 1
            if counter[0] % 9 == 1:
                raise InterruptedError(errno.EINTR, "injected interruption")
            return os.write(fd, data[:137])
        with mock.patch.object(pump, "_nrp_os", Proxy(os, write=write)):
            item.start()
            self.assertEqual(child.communicate(timeout=3), (raw, b""))
            self.assertTrue(self.finish(item)["input_complete"])
        self.assertGreater(counter[0], 900)

    def test_epipe_refuses_even_child_exit_zero(self):
        item = self.prepare(b"x" * (512 << 10))
        child = self.child(item, program="import os;os.close(0)")
        self.assertEqual(child.communicate(timeout=3), (b"", b""))
        self.assertEqual(child.returncode, 0)
        item.start()
        with self.assertRaises(BrokenPipeError) as caught:
            self.finish(item)
        self.assertIs(caught.exception, item._failure)
        self.assertFalse(item.observation()["input_complete"])

    def test_blocked_pipe_original_timeout_retains_exact_prefix(self):
        raw = bytes(range(256)) * 2048
        item = self.prepare(raw, seconds=0.12)
        held = self.own(os.dup(item.read_fd))
        deadline = item.observation()["deadline_monotonic"]
        item.start()
        with self.assertRaises(TimeoutError):
            self.finish(item)
        row, prefix = item.observation(), self.drain(held)
        self.assertGreater(len(prefix), 0)
        self.assertLess(len(prefix), len(raw))
        self.assertEqual(prefix, raw[:len(prefix)])
        self.assertEqual(row["bytes_written"], len(prefix))
        self.assertEqual(row["written_sha256"], hashlib.sha256(prefix).hexdigest())
        self.assertEqual(row["deadline_monotonic"], deadline)
        self.assertFalse(row["input_complete"])

    def test_cross_thread_cancel_never_closes_reused_writer_number(self):
        item = self.prepare(b"c" * (512 << 10))
        held = self.own(os.dup(item.read_fd))
        writer, source = item._pending["writer"], item._pending["sealed_copy"]
        calls = []
        def close(fd):
            calls.append((fd, threading.get_ident()))
            return os.close(fd)
        with mock.patch.object(pump, "_nrp_os", Proxy(os, close=close)):
            item.start()
            self.wait_written(item)
            canceller = threading.Thread(target=item.cancel)
            canceller.start()
            canceller.join(1)
            self.assertFalse(canceller.is_alive())
            with self.assertRaises(pump.NativeReadPipeCancelled):
                self.finish(item)
            self.assertEqual([tid for fd, tid in calls if fd in (writer, source)],
                             [item._thread.ident, item._thread.ident])
            reuse = self.own(os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC))
            if reuse != writer:
                os.dup2(reuse, writer, inheritable=False)
                self.own(writer)
            identity = os.fstat(writer)
            item.cancel()
            item.close(cleanup_deadline=time.monotonic() + 1)
            self.assertEqual(os.fstat(writer), identity)
        self.assertGreater(len(self.drain(held)), 0)

    def test_close_joins_without_taking_writer_descriptor(self):
        item = self.prepare(b"z" * (512 << 10))
        held = self.own(os.dup(item.read_fd))
        writer, closed = item._pending["writer"], []
        def close(fd):
            closed.append((fd, threading.get_ident()))
            os.close(fd)
        with mock.patch.object(pump, "_nrp_os", Proxy(os, close=close)):
            item.start()
            self.wait_written(item)
            row = item.close(cleanup_deadline=time.monotonic() + 1)
        self.assertFalse(row["writer_alive"])
        self.assertEqual([tid for fd, tid in closed if fd == writer], [item._thread.ident])
        self.assertGreater(len(self.drain(held)), 0)

    def test_expired_join_bound_does_not_close_live_writer(self):
        item = self.prepare(b"z" * (512 << 10))
        held = self.own(os.dup(item.read_fd))
        item.start()
        self.wait_written(item)
        with self.assertRaises(TimeoutError):
            item.finish(cleanup_deadline=time.monotonic() - 1)
        self.assertTrue(item.observation()["writer_alive"])
        item.cancel()
        with self.assertRaises(pump.NativeReadPipeCancelled):
            self.finish(item)
        self.assertGreater(len(self.drain(held)), 0)

    def test_duplicate_start_never_creates_second_writer(self):
        item = self.prepare()
        child = self.child(item)
        item.start()
        original = item._thread
        with self.assertRaises(pump.NativeReadPipeRefused):
            item.start()
        self.assertIs(item._thread, original)
        self.assertEqual(child.communicate(timeout=3), (b"request", b""))
        self.assertTrue(self.finish(item)["input_complete"])
        with self.assertRaises(pump.NativeReadPipeRefused):
            item.start()

    def test_cancel_before_start_cleans_pending_and_preserves_failure(self):
        item = self.prepare()
        item.cancel()
        with self.assertRaises(pump.NativeReadPipeCancelled) as caught:
            item.start()
        with self.assertRaises(pump.NativeReadPipeCancelled) as finished:
            self.finish(item)
        self.assertIs(caught.exception, finished.exception)
        self.assertTrue(all(item.observation()[key + "_closed"] for key in item._pending))

    def test_unspawned_close_and_finish_are_not_input_success(self):
        item = self.prepare()
        with self.assertRaises(pump.NativeReadPipeRefused):
            self.finish(item)
        row = item.close(cleanup_deadline=time.monotonic() + 1)
        self.assertFalse(row["input_complete"])
        with self.assertRaises(pump.NativeReadPipeRefused):
            _ = item.read_fd
        with self.assertRaises(pump.NativeReadPipeRefused):
            item.start()

    def test_start_checks_original_deadline_after_constructor(self):
        item = self.prepare(seconds=0.02)
        time.sleep(0.03)
        with self.assertRaises(TimeoutError):
            item.start()
        self.assertFalse(item.observation()["writer_started"])
        self.assertTrue(all(item.observation()[key + "_closed"] for key in item._pending))

    def test_acquisition_identity_failures_close_both_new_pipe_ends(self):
        fd = self.sealed()
        for at in (1, 2, 3):
            original, calls = pump._nrp_fd_identity, [0]
            fault = OSError(errno.EIO, "identity acquisition")
            def identity(value):
                calls[0] += 1
                if calls[0] == at:
                    raise fault
                return original(value)
            before = fd_snapshot()
            with self.subTest(at=at), mock.patch.object(pump, "_nrp_fd_identity", identity):
                with self.assertRaises(OSError) as caught:
                    self.prepare(fd=fd)
                self.assertIs(caught.exception, fault)
            self.assertEqual(fd_snapshot(), before)

    def test_pipe_creation_failure_closes_sealed_duplicate(self):
        fd = self.sealed()
        fault = OSError(errno.EMFILE, "pipe allocation")
        with mock.patch.object(pump, "_nrp_os", Proxy(os, pipe2=mock.Mock(side_effect=fault))):
            with self.assertRaises(OSError) as caught:
                self.prepare(fd=fd)
            self.assertIs(caught.exception, fault)

    def test_nonblocking_flag_failure_cleans_all_three_allocations(self):
        fd = self.sealed()
        fault = OSError(errno.EIO, "set flags")
        with mock.patch.object(pump, "_nrp_os", Proxy(os, set_blocking=mock.Mock(side_effect=fault))):
            with self.assertRaises(OSError) as caught:
                self.prepare(fd=fd)
            self.assertIs(caught.exception, fault)

    def test_thread_construction_failure_preserves_primary_and_cleans(self):
        item = self.prepare()
        fault = RuntimeError("thread construction")
        with mock.patch.object(pump, "_nrp_threading", Proxy(threading, Thread=mock.Mock(side_effect=fault))):
            with self.assertRaises(RuntimeError) as caught:
                item.start()
            self.assertIs(caught.exception, fault)
        self.assertTrue(all(item.observation()[key + "_closed"] for key in item._pending))

    def test_thread_start_failure_before_launch_preserves_primary(self):
        item = self.prepare()
        fault = RuntimeError("thread not started")
        def factory(**kwargs):
            original = threading.Thread(**kwargs)
            original.start = mock.Mock(side_effect=fault)
            return original
        with mock.patch.object(pump, "_nrp_threading", Proxy(threading, Thread=factory)):
            with self.assertRaises(RuntimeError) as caught:
                item.start()
            self.assertIs(caught.exception, fault)
        with self.assertRaises(RuntimeError) as finished:
            self.finish(item)
        self.assertIs(finished.exception, fault)
        self.assertTrue(all(item.observation()[key + "_closed"] for key in item._pending))

    def test_thread_start_failure_after_launch_never_double_closes(self):
        item = self.prepare()
        fault, closed = RuntimeError("error after thread launch"), []
        def factory(**kwargs):
            original = threading.Thread(**kwargs)
            real_start = original.start
            def start():
                real_start()
                raise fault
            original.start = start
            return original
        def close(fd):
            closed.append(fd)
            return os.close(fd)
        with mock.patch.object(pump, "_nrp_threading", Proxy(threading, Thread=factory)), \
                mock.patch.object(pump, "_nrp_os", Proxy(os, close=close)):
            with self.assertRaises(RuntimeError) as caught:
                item.start()
            self.assertIs(caught.exception, fault)
            item.close(cleanup_deadline=time.monotonic() + 1)
        self.assertEqual(len(closed), 3)
        self.assertEqual(len(set(closed)), 3)
        self.assertFalse(item._thread.is_alive())

    def test_reader_close_primary_and_secondary_cleanup_fault_preserved(self):
        item = self.prepare()
        reader, writer = item._pending["reader"], item._pending["writer"]
        first, second = OSError(errno.EIO, "reader close"), OSError(errno.ENOSPC, "writer close")
        calls = []
        def close(fd):
            calls.append(fd)
            os.close(fd)
            if fd == reader:
                raise first
            if fd == writer:
                raise second
        with mock.patch.object(pump, "_nrp_os", Proxy(os, close=close)):
            with self.assertRaises(OSError) as caught:
                item.start()
            self.assertIs(caught.exception, first)
        self.assertEqual(len(calls), 3)
        self.assertEqual(len(set(calls)), 3)
        self.assertTrue(item.observation()["sealed_copy_closed"])
        self.assertTrue(any("writer close" in note for note in first.__notes__))
        with self.assertRaises(OSError) as finished:
            self.finish(item)
        self.assertIs(finished.exception, first)
        with self.assertRaises(pump.NativeReadPipeRefused):
            item.close(cleanup_deadline=time.monotonic() + 1)

    def test_writer_primary_and_cleanup_fault_keep_original_prefix(self):
        item = self.prepare(b"abcdefghijklmnopqrstuv")
        child = self.child(item)
        writer = item._pending["writer"]
        first, second, writes = OSError(errno.EIO, "write primary"), OSError(errno.ENOSPC, "cleanup"), [0]
        def write(fd, data):
            writes[0] += 1
            if writes[0] == 1:
                return os.write(fd, data[:17])
            raise first
        def close(fd):
            os.close(fd)
            if fd == writer:
                raise second
        with mock.patch.object(pump, "_nrp_os", Proxy(os, write=write, close=close)):
            item.start()
            self.assertEqual(child.communicate(timeout=3), (b"abcdefghijklmnopq", b""))
            with self.assertRaises(OSError) as caught:
                self.finish(item)
            self.assertIs(caught.exception, first)
        row = item.observation()
        self.assertEqual(row["bytes_written"], 17)
        self.assertEqual(row["written_sha256"], hashlib.sha256(b"abcdefghijklmnopq").hexdigest())
        self.assertTrue(row["sealed_copy_closed"])
        self.assertFalse(row["input_complete"])
        self.assertTrue(any("cleanup" in note for note in first.__notes__))

    def test_cleanup_failure_refuses_even_with_complete_bytes(self):
        item = self.prepare()
        child = self.child(item)
        writer = item._pending["writer"]
        def close(fd):
            os.close(fd)
            if fd == writer:
                raise OSError(errno.EIO, "completed but close failed")
        with mock.patch.object(pump, "_nrp_os", Proxy(os, close=close)):
            item.start()
            self.assertEqual(child.communicate(timeout=3), (b"request", b""))
            with self.assertRaises(pump.NativeReadPipeRefused):
                self.finish(item)
        self.assertEqual(item.observation()["bytes_written"], 7)
        self.assertFalse(item.observation()["input_complete"])
        self.assertTrue(item.observation()["sealed_copy_closed"])

    def test_illegal_zero_write_is_refused(self):
        item = self.prepare()
        held = self.own(os.dup(item.read_fd))
        with mock.patch.object(pump, "_nrp_os", Proxy(os, write=lambda fd, data: 0)):
            item.start()
            with self.assertRaises(pump.NativeReadPipeRefused):
                self.finish(item)
        self.assertEqual(self.drain(held), b"")

    def test_observation_copy_and_foreign_lifecycle_refusal(self):
        item = self.prepare()
        copy = item.observation()
        copy["expected_sha256"] = "0" * 64
        copy["cleanup_errors"].append("not real")
        self.assertNotEqual(item.observation()["expected_sha256"], copy["expected_sha256"])
        self.assertEqual(item.observation()["cleanup_errors"], [])
        failures = []
        def other_thread():
            for operation in (lambda: item.read_fd, item.start,
                              lambda: item.close(cleanup_deadline=time.monotonic() + 1),
                              lambda: item.finish(cleanup_deadline=time.monotonic() + 1)):
                try:
                    operation()
                except pump.NativeReadPipeRefused as error:
                    failures.append(error)
        thread = threading.Thread(target=other_thread)
        thread.start()
        thread.join(1)
        self.assertEqual(len(failures), 4)
        self.assertEqual(item.observation()["state"], "prepared")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(NativeReadInputPipeTests)
    expected = suite.countTestCases()
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps({"expected": expected, "tests_run": result.testsRun,
                      "failures": len(result.failures), "errors": len(result.errors),
                      "skips": len(result.skipped), "native_child_success_claimed": False},
                     sort_keys=True), flush=True)
    raise SystemExit(0 if expected > 0 and result.testsRun == expected
                     and result.wasSuccessful() and not result.skipped else 1)
