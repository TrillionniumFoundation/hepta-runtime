# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""Adapter admission and actual child-lifecycle controls.

Capture-only ELF fixtures are never executed. Python child fixtures exercise
pipes and ownership only; they do not qualify an HIA producer. The separate
native gate must use the original source-built worker-prepare capsule.
"""
from __future__ import annotations
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

SOURCE = Path(__file__).with_name("hia_exit_witness.py")
spec = importlib.util.spec_from_file_location("_exit_witness_under_test", SOURCE)
adapter = importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)
PROCESS_FIXTURES = []


def capture_only_elf():
    # Structural capture fixture, never a production capsule or execution subject.
    raw = bytearray(144)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHI", raw, 16, 2, 62, 1)
    struct.pack_into("<QQ", raw, 24, 0x400080, 64)
    struct.pack_into("<HHH", raw, 52, 64, 56, 1)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0, 0x400000, 0x400000,
                     len(raw), len(raw), 4096)
    return bytes(raw)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hia-witness-admission-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.count = 0

    def selected(self, raw=None):
        self.count += 1
        image = self.root / ("capture-only-%d" % self.count)
        image.write_bytes(capture_only_elf() if raw is None else raw)
        image.chmod(0o500)
        return {"profile": adapter.PROFILE, "executable": str(image),
                "sha256": hashlib.sha256(image.read_bytes()).hexdigest()}

    def capture(self, selection=None):
        value = adapter.Encoder(self.selected() if selection is None else selection)
        self.addCleanup(value.close)
        return value

    def test_selection_is_closed_and_pin_is_complete(self):
        selected = self.selected()
        for value in [
            {**selected, "profile": "worker-prepare-exit-witness-v2"},
            {**selected, "sha256": "a" * 63}, {**selected, "sha256": "A" * 64},
            {**selected, "sha256": "0" * 64}, {**selected, "sha256": False},
            {**selected, "sha256": "f" * 64}, {**selected, "timeout_seconds": 600},
            {k: v for k, v in selected.items() if k != "profile"},
        ]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                adapter.Encoder(value)

    def test_capture_holds_exact_bytes_and_kernel_seals(self):
        value = self.capture()
        value.recheck(time.monotonic() + adapter.EXECUTION_SECONDS)
        self.assertEqual(os.pread(value.image_fd, 1024, 0), capture_only_elf())
        seals = fcntl.F_SEAL_SEAL | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW | fcntl.F_SEAL_WRITE
        self.assertEqual(fcntl.fcntl(value.image_fd, fcntl.F_GET_SEALS), seals)
        for action in (lambda: os.write(value.image_fd, b"x"),
                       lambda: os.ftruncate(value.image_fd, 1)):
            with self.assertRaises(OSError) as raised:
                action()
            self.assertEqual(raised.exception.errno, errno.EPERM)

    def test_locator_cannot_be_relative_symlink_hardlink_or_writable(self):
        for kind in ("relative", "dot", "duplicate", "link", "parent_link", "hardlink", "writable"):
            selected = self.selected()
            image = Path(selected["executable"])
            if kind == "relative":
                selected["executable"] = image.name
            elif kind == "dot":
                selected["executable"] = str(self.root) + "/./" + image.name
            elif kind == "duplicate":
                selected["executable"] = str(self.root) + "//" + image.name
            elif kind == "link":
                link = self.root / ("link-" + image.name)
                link.symlink_to(image)
                selected["executable"] = str(link)
            elif kind == "parent_link":
                link = self.root / ("parent-" + image.name)
                link.symlink_to(self.root, target_is_directory=True)
                selected["executable"] = str(link / image.name)
            elif kind == "hardlink":
                os.link(image, self.root / ("hard-" + image.name))
            else:
                image.chmod(0o522)
            with self.subTest(kind=kind), self.assertRaises((ValueError, OSError)):
                adapter.Encoder(selected)

    def test_static_image_header_and_segment_bounds_are_enforced(self):
        for kind in ("magic", "machine", "relocatable", "zero_headers", "interpreter", "truncated"):
            raw = bytearray(capture_only_elf())
            if kind == "magic":
                raw[0] = 0
            elif kind == "machine":
                struct.pack_into("<H", raw, 18, 183)
            elif kind == "relocatable":
                struct.pack_into("<H", raw, 16, 1)
            elif kind == "zero_headers":
                struct.pack_into("<H", raw, 56, 0)
            elif kind == "interpreter":
                struct.pack_into("<I", raw, 64, 3)
            else:
                struct.pack_into("<Q", raw, 96, len(raw) + 1)
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                adapter.Encoder(self.selected(bytes(raw)))

    def test_same_bytes_at_a_new_inode_do_not_rebind_a_captured_author(self):
        value = self.capture()
        original = Path(value.selection["executable"])
        replacement = self.root / "same-bytes-new-owner"
        replacement.write_bytes(original.read_bytes())
        replacement.chmod(0o500)
        os.replace(replacement, original)
        with self.assertRaises(ValueError):
            value.recheck(time.monotonic() + adapter.EXECUTION_SECONDS)

    def test_changed_original_descriptor_is_rejected_even_after_restoring_bytes(self):
        value = self.capture()
        original = Path(value.selection["executable"])
        raw = original.read_bytes()
        original.chmod(0o600)
        original.write_bytes(raw + b"x")
        original.write_bytes(raw)
        original.chmod(0o500)
        with self.assertRaises(ValueError):
            value.recheck(time.monotonic() + adapter.EXECUTION_SECONDS)

    def test_frame_and_expected_witness_bind_original_persisted_bytes(self):
        value = self.capture()
        for raw in (b'{"b": 2, "a":1}\n', b'{\n"a":1,"b":2}\n',
                    b'{"pad":"' + b"x" * (adapter.MAX_EXIT_BYTES - 11) + b'"}\n'):
            expected = (json.dumps({"terminal_publication_protocol": 1, "job_id": "job-123",
                "launch_nonce": "a" * 32, "exit_sha256": hashlib.sha256(raw).hexdigest()},
                sort_keys=True) + "\n").encode()
            frames = []
            def observed(frame, deadline):
                frames.append(frame)
                self.assertGreater(deadline, time.monotonic())
                return expected
            with mock.patch.object(value, "invoke", side_effect=observed):
                self.assertEqual(value.encode("job-123", "a" * 32, raw), expected)
            self.assertEqual(frames, [b"HIAJWE01" + struct.pack("<Q", 7) + b"a" * 32
                                      + b"job-123" + raw])
        self.assertEqual(len(raw), adapter.MAX_EXIT_BYTES)

    def test_invalid_raw_input_is_rejected_before_any_child(self):
        value = self.capture()
        for job, nonce, raw in (
            ("", "a" * 32, b"{}\n"), ("x" * 129, "a" * 32, b"{}\n"),
            ("é", "a" * 32, b"{}\n"), ("job", "A" * 32, b"{}\n"),
            ("job", "a" * 31, b"{}\n"), ("job", "a" * 32, bytearray(b"{}\n")),
            ("job", "a" * 32, b"{}"), ("job", "a" * 32, b" {}\n"),
            ("job", "a" * 32, b"{}\nx"),
            ("job", "a" * 32, b"{" + b"x" * adapter.MAX_EXIT_BYTES + b"}\n"),
        ):
            with self.subTest(job=job, length=len(raw)), mock.patch.object(value, "invoke") as invoke:
                with self.assertRaises((ValueError, UnicodeError)):
                    value.encode(job, nonce, raw)
                invoke.assert_not_called()

    def test_native_output_cannot_replace_the_original_raw_byte_binding(self):
        value = self.capture()
        with mock.patch.object(value, "invoke", return_value=b'{"forged":true}\n'):
            with self.assertRaisesRegex(ValueError, "original raw-byte binding"):
                value.encode("job-123", "a" * 32, b"{}\n")


class ProcessTests(unittest.TestCase):
    """Real child pipes/waits, with an explicit Python test executable."""
    def setUp(self):
        self.value = object.__new__(adapter.Encoder)
        self.value.image_fd = os.open(sys.executable, os.O_RDONLY | os.O_CLOEXEC)
        self.addCleanup(os.close, self.value.image_fd)
        self.children = []
        self.original_popen = subprocess.Popen

    def tearDown(self):
        for child in self.children:
            if child.returncode is None:
                adapter.Encoder.reap_owned(child)

    def launch(self, program):
        def start(argv, **kwargs):
            self.assertEqual(argv, ["/proc/self/fd/%d" % self.value.image_fd])
            self.assertEqual(kwargs["pass_fds"], (self.value.image_fd,))
            self.assertIs(kwargs["start_new_session"], True)
            self.assertEqual(kwargs["env"], {"LANG": "C", "LC_ALL": "C"})
            child = self.original_popen([sys.executable, "-I", "-S", "-c", program], **kwargs)
            self.children.append(child)
            PROCESS_FIXTURES.append(child.pid)
            return child
        return mock.patch.object(adapter.subprocess, "Popen", side_effect=start)

    def reaped(self):
        for child in self.children:
            self.assertIsNotNone(child.returncode)
            with self.assertRaises(ChildProcessError):
                os.waitpid(child.pid, os.WNOHANG)

    def test_actual_child_receives_complete_input_and_is_reaped(self):
        code = "import sys;raw=sys.stdin.buffer.read();assert len(raw)==1048576;sys.stdout.buffer.write(b'complete\\n')"
        with self.launch(code):
            raw = self.value.invoke(b"x" * (1 << 20), time.monotonic() + adapter.EXECUTION_SECONDS)
        self.assertEqual(raw, b"complete\n")
        self.assertEqual(self.children[0].returncode, 0)
        self.reaped()

    def test_actual_excess_output_stderr_and_abnormal_exit_refuse(self):
        for tail, message in [
            ("sys.stdout.buffer.write(b'x'*385)", "output exceeds"),
            ("sys.stderr.buffer.write(b'x')", "unexpected encoder stderr"),
            ("raise SystemExit(17)", "did not consume"),
        ]:
            with self.subTest(tail=tail), self.launch("import sys;sys.stdin.buffer.read();" + tail):
                with self.assertRaisesRegex(ValueError, message):
                    self.value.invoke(b"original", time.monotonic() + adapter.EXECUTION_SECONDS)
            self.reaped()

    def test_actual_timeout_reaps_the_original_child_once(self):
        with self.launch("import time;time.sleep(30)"), \
                mock.patch.object(self.value, "reap_owned", wraps=self.value.reap_owned) as reap:
            with self.assertRaisesRegex(ValueError, "execution deadline"):
                self.value.invoke(b"original", time.monotonic() + 0.15)
            self.assertEqual(reap.call_count, 1)
        self.assertEqual(self.children[0].returncode, -signal.SIGKILL)
        self.reaped()

    def test_lost_wait_ownership_never_signals_a_reusable_pid(self):
        child = self.original_popen([sys.executable, "-I", "-S", "-c", "raise SystemExit(0)"],
                                   start_new_session=True)
        self.children.append(child)
        PROCESS_FIXTURES.append(child.pid)
        child.wait(timeout=2)
        with mock.patch.object(adapter.os, "killpg") as kill:
            with self.assertRaises(ChildProcessError):
                adapter.Encoder.reap_owned(child)
            kill.assert_not_called()
        self.reaped()

    def test_failed_cleanup_does_not_restart_its_budget(self):
        try:
            with self.launch("import sys;sys.stdin.buffer.read()"), \
                    mock.patch.object(self.value, "reap_owned",
                                      side_effect=ValueError("injected single cleanup failure")) as reap:
                with self.assertRaisesRegex(ValueError, "single cleanup failure"):
                    self.value.invoke(b"original", time.monotonic() + adapter.EXECUTION_SECONDS)
                self.assertEqual(reap.call_count, 1)
        finally:
            for child in self.children:
                if child.returncode is None:
                    adapter.Encoder.reap_owned(child)
        self.reaped()

    def test_ignored_sigchld_refuses_before_launch(self):
        with mock.patch.object(adapter.signal, "getsignal", return_value=signal.SIG_IGN), \
                mock.patch.object(adapter.subprocess, "Popen") as launch:
            with self.assertRaisesRegex(ValueError, "wait ownership"):
                self.value.invoke(b"original", time.monotonic() + adapter.EXECUTION_SECONDS)
            launch.assert_not_called()


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2).run(suite)
    print(json.dumps({"schema": "hepta.runtime.native-exit-witness.adapter-controls.v1",
        "passed": result.wasSuccessful(), "tests": result.testsRun,
        "failures": len(result.failures), "errors": len(result.errors),
        "skipped": len(result.skipped), "hia_native_calls": 0,
        "python_process_fixtures": len(PROCESS_FIXTURES),
        "source_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest()}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() and result.testsRun == 15
                     and not result.skipped and len(PROCESS_FIXTURES) == 7 else 1)
