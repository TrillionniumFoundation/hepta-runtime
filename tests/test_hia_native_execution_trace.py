#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Trace custody controls, including a real compiled non-HIA control fixture."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import struct
import sys
import tempfile
import unittest


SPEC = importlib.util.spec_from_file_location(
    "native_execution_trace", Path(__file__).with_name("hia_native_execution_trace.py"))
observer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(observer)


class TraceReadbackTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.path = self.root / "trace"
        self.entry = self.root / "entry"
        self.lines = [f'101 execve("{self.entry}", ["fixture"], 0x0 /* 0 vars */) = 0\n',
            '102 execveat(5, "", ["child"], 0x0 /* 0 vars */, AT_EMPTY_PATH <unfinished ...>\n',
            '102 <... execveat resumed>) = 0\n', '102 +++ exited with 0 +++\n',
            '101 --- SIGCHLD {si_signo=SIGCHLD, si_pid=102} ---\n', '101 +++ exited with 0 +++\n']

    def parse(self, lines=None, **kwargs):
        self.path.write_text("".join(self.lines if lines is None else lines))
        return observer.trace_summary(self.path, self.entry, expected_pid=101, **kwargs)

    def test_split_descriptor_call_and_actual_terminal_pids_are_bound(self):
        result = self.parse(required_pids=[102])
        self.assertEqual((result["execve"], result["execveat"], result["executed_processes"]), (1, 1, 2))
        with self.assertRaisesRegex(RuntimeError, "retained native owner"):
            self.parse(required_pids=[999])

    def test_foreign_path_execution_and_descriptor_flag_spoof_are_refused(self):
        replacements = [
            '102 execve("/usr/bin/python3", ["python3"], 0x0) = 0\n',
            '102 execveat(5, "/tmp/not-empty", ["child"], 0x0, AT_EMPTY_PATH) = 0\n',
            '102 execveat(5, "", ["AT_EMPTY_PATH"], 0x0, 0) = 0\n']
        for row in replacements:
            with self.subTest(row=row), self.assertRaises(RuntimeError):
                self.parse([self.lines[0], row, *self.lines[3:]])

    def test_unmatched_resumes_truncation_and_missing_terminals_are_refused(self):
        cases = [self.lines[0:1] + self.lines[2:], self.lines[:-1],
                 self.lines[:3] + self.lines[4:], self.lines[:2] + self.lines[3:],
                 self.lines[:-1] + [self.lines[-1].rstrip("\n")]]
        for rows in cases:
            with self.subTest(rows=rows), self.assertRaises(RuntimeError):
                self.parse(rows)

    def test_trace_symlink_and_duplicate_receipt_keys_are_refused(self):
        self.path.write_text("".join(self.lines))
        link = self.root / "link"
        link.symlink_to(self.path)
        with self.assertRaisesRegex(RuntimeError, "symlinks"):
            observer.trace_summary(link, self.entry)
        self.path.write_text('{"status":"PASS","status":"HOLD"}')
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            observer.read_json(self.path)

    def observation_fixture(self):
        self.entry.write_bytes(b"non-executable custody fixture")
        directory = self.root / "observation"
        directory.mkdir()
        trace = directory / "execution.trace"
        trace.write_text("".join([*self.lines[:3],
            '103 execveat(7, "", ["fixture-leader"], 0x0, AT_EMPTY_PATH) = 0\n',
            '103 +++ exited with 0 +++\n', *self.lines[3:]]))
        (directory / "stdout").write_bytes(b"fixture result")
        (directory / "stderr").write_bytes(b"")
        row = {"schema": observer.SCHEMA, "status": "OBSERVED_NATIVE_EXECUTION_PASS",
               "source_commit": "1" * 40, "stage": "cold", "argv": [str(self.entry)],
               "trace_argv": observer.command([str(self.entry)], directory),
               "environment": dict(observer.ENVIRONMENT), "returncode": 0, "pid": 101,
               "observed_entry_process_terminal": True, "observer_timeout": False,
               "observer_termination_requests": [], "observer": observer.pin(observer.__file__),
               "whole_stack_native": False, "entry": observer.pin(self.entry),
               "stdout": observer.pin(directory / "stdout"), "stderr": observer.pin(directory / "stderr"),
               "trace_raw": observer.pin(trace), "trace": observer.trace_summary(trace, self.entry)}
        (directory / "observation.json").write_text(json.dumps(row))
        return directory, row

    def test_owner_pid_budget_flags_and_exact_extent_are_bound(self):
        directory, row = self.observation_fixture()
        owner = self.root / "owner"
        words = [int.from_bytes(b"HIACOR01", "little"), 0, 102, 101, 1000, 180000001000,
                 180, 3000000000, 103, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, 2000,
                 3000002000, 0, 1, 3000, 0, 4096, 16384, 65536, 1, 0, 0, 0]
        owner.write_bytes(struct.pack("<32Q", *words))
        expected = {"expected_argv": row["argv"], "expected_entry": row["entry"]}
        observer.admit_execution(directory, source="1" * 40, stage="cold", owner_receipt=owner, **expected)
        for index, value in [(3, 999), (6, 181), (5, 180000001001), (12, 0), (18, 1)]:
            changed = words.copy()
            changed[index] = value
            owner.write_bytes(struct.pack("<32Q", *changed))
            with self.subTest(index=index), self.assertRaisesRegex(RuntimeError, "native owner"):
                observer.admit_execution(directory, source="1" * 40, stage="cold", owner_receipt=owner, **expected)

    def test_self_reported_entry_and_full_argv_cannot_replace_trusted_inputs(self):
        directory, row = self.observation_fixture()
        original = json.loads(json.dumps(row))
        expected = {"expected_argv": [str(self.entry)], "expected_entry": observer.pin(self.entry)}
        observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)
        foreign = self.root / "foreign-entry"
        foreign.write_bytes(self.entry.read_bytes())
        for argv in ([str(foreign)], [str(self.entry), "--source", "/foreign/source"],
                     [str(self.entry), "--timeout-seconds", "181"]):
            row = {**original, "argv": argv, "trace_argv": observer.command(argv, directory)}
            (directory / "observation.json").write_text(json.dumps(row))
            with self.subTest(argv=argv), self.assertRaisesRegex(RuntimeError, "trusted invocation"):
                observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)
        self.entry.write_bytes(b"different purported ELF at the same selected path")
        row = {**original, "entry": observer.pin(self.entry)}
        (directory / "observation.json").write_text(json.dumps(row))
        with self.assertRaisesRegex(RuntimeError, "independently admitted tool"):
            observer.admit_execution(directory, source="1" * 40, stage="cold", **expected)

    def test_real_audit_rejection_cannot_leak_an_open_evidence_descriptor(self):
        source = Path(observer.__file__).absolute()
        helper = source.with_name("hia_native_helper_mcp_integration.py")
        self.path.write_bytes(b"audit descriptor fixture")
        code = r'''
import errno, importlib.util, os, sys
loaded = []
for index, path in enumerate(sys.argv[1:3]):
    spec = importlib.util.spec_from_file_location("audit_control_" + str(index), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    loaded.append(module)
blocked = []
def audit(event, args):
    if event == "open" and type(args[0]) is int:
        blocked.append(args[0])
        raise PermissionError("real audit fdopen refusal")
sys.addaudithook(audit)
for index, module in enumerate(loaded):
    try:
        if index == 0:
            module.pin(sys.argv[3])
        else:
            module.ordinary_bytes(sys.argv[3], 1024)
    except PermissionError as error:
        assert str(error) == "real audit fdopen refusal"
    else:
        raise AssertionError("audit hook did not reject fdopen")
    assert len(blocked) == index + 1
    try:
        os.fstat(blocked[-1])
    except OSError as error:
        assert error.errno == errno.EBADF
    else:
        raise AssertionError("evidence descriptor leaked after audit refusal")
print("two real fdopen audit refusals closed both original descriptors")
'''
        result = subprocess.run([sys.executable, "-I", "-B", "-c", code, str(source), str(helper), str(self.path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("closed both original descriptors", result.stdout)


class ActualExternalObserverControls(unittest.TestCase):
    """The C fixture tests tracing only; it is never a HIA qualification product."""
    @classmethod
    def setUpClass(cls):
        retained = os.environ.get("HIA_NATIVE_EXECUTION_CONTROL_EVIDENCE")
        cls.temporary = None if retained else tempfile.TemporaryDirectory()
        cls.root = Path(retained if retained else cls.temporary.name).resolve()
        if retained:
            cls.root.mkdir(mode=0o700, exist_ok=False)
        cls.source = cls.root / "external-observer-control.c"
        cls.entry = cls.root / "external-observer-control"
        cls.source.write_text(r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
int main(int argc, char **argv) {
  if (argc != 2) return 64;
  if (!strcmp(argv[1], "--child")) return 0;
  if (!strcmp(argv[1], "--failure")) return 7;
  if (!strcmp(argv[1], "--sleep")) { sleep(10); return 0; }
  int source = open(argv[0], O_RDONLY), image = memfd_create("trace-control", MFD_CLOEXEC);
  if (source < 0 || image < 0) return 65;
  char buffer[4096]; ssize_t size;
  while ((size = read(source, buffer, sizeof buffer)) > 0)
    if (write(image, buffer, size) != size) return 66;
  close(source);
  int child = fork();
  if (child == 0) {
    char *args[] = {"trace-control-child", "--child", NULL};
    char *env[] = {NULL};
    execveat(image, "", args, env, AT_EMPTY_PATH);
    _exit(67);
  }
  int status = 0;
  if (child < 0 || waitpid(child, &status, 0) != child || status != 0) return 68;
  const char data[] = "external control only\n";
  int output = open(argv[1], O_WRONLY|O_CREAT|O_EXCL, 0600);
  if (output < 0 || write(output, data, sizeof data - 1) != sizeof data - 1) return 69;
  close(output);
  return write(1, data, sizeof data - 1) == sizeof data - 1 ? 0 : 70;
}
''')
        subprocess.run(["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", str(cls.source),
                        "-o", str(cls.entry)], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        if cls.temporary is not None:
            cls.temporary.cleanup()

    def test_real_detached_trace_is_admitted_then_source_result_and_log_tampering_refused(self):
        output, result = self.root / "success", self.root / "result"
        expected = {"expected_argv": [str(self.entry), str(result)], "expected_entry": observer.pin(self.entry)}
        row = observer.observe([str(self.entry), str(result)], directory=output,
            source="1" * 40, stage="cold", timeout=10, result=result)
        self.assertEqual(row["returncode"], 0)
        admitted = observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)
        self.assertFalse(admitted["whole_stack_native"])
        self.assertEqual(admitted["trace"]["execveat"], 1)
        with self.assertRaisesRegex(RuntimeError, "another source"):
            observer.admit_execution(output, source="2" * 40, stage="cold", expected_result=result, **expected)
        changed = {**expected, "expected_argv": [str(self.entry), str(result), "--foreign-source"]}
        with self.assertRaisesRegex(RuntimeError, "trusted invocation"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **changed)
        raw = result.read_bytes()
        result.write_bytes(b"substituted result")
        with self.assertRaisesRegex(RuntimeError, "result bytes"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)
        result.write_bytes(raw)
        trace = output / "execution.trace"
        trace.write_bytes(trace.read_bytes() + b'999 execve("/bin/sh", [], 0x0) = 0\n')
        with self.assertRaisesRegex(RuntimeError, "foreign path"):
            observer.admit_execution(output, source="1" * 40, stage="cold", expected_result=result, **expected)

    def test_real_valid_elf_substitution_is_refused_by_independent_entry_identity(self):
        entry, output, result = self.root / "substituted-entry", self.root / "substituted-execution", self.root / "substituted-result"
        expected = observer.pin(self.entry)
        entry.write_bytes(self.entry.read_bytes() + b"different valid ELF custody control\n")
        entry.chmod(0o700)
        argv = [str(entry), str(result)]
        row = observer.observe(argv, directory=output, source="1" * 40, stage="prebuild", timeout=10, result=result)
        self.assertEqual(row["returncode"], 0)
        self.assertGreater(row["trace"]["execveat"], 0)
        with self.assertRaisesRegex(RuntimeError, "independently admitted tool"):
            observer.admit_execution(output, source="1" * 40, stage="prebuild", expected_argv=argv,
                                     expected_entry=expected, expected_result=result)

    def test_real_failure_and_observer_timeout_preserve_actual_terminal_receipts(self):
        for name, argument, timeout, expected in [
                ("failure", "--failure", 10, 7), ("timeout", "--sleep", 0.1, -15)]:
            directory = self.root / name
            with self.subTest(name=name), self.assertRaises(Exception):
                observer.observe([str(self.entry), argument], directory=directory,
                    source="1" * 40, stage="cold", timeout=timeout)
            row = json.loads((directory / "observation.json").read_bytes())
            self.assertEqual(row["status"], "HOLD")
            self.assertEqual(row["returncode"], expected)
            self.assertTrue(row["observed_entry_process_terminal"])
            self.assertEqual(row["observer_timeout"], name == "timeout")
            self.assertIn("stdout", row)
            self.assertIn("stderr", row)


# Additional owned-process cancellation controls. The original ten tests above
# remain byte-for-byte unchanged and still run against the same observer module.
import signal
import threading
import time
from unittest import mock


class ActualCancellationControls(unittest.TestCase):
    """Real synchronized children; no HIA/compiler or native qualification."""

    @classmethod
    def setUpClass(cls):
        retained = os.environ.get("HIA_NATIVE_EXECUTION_CANCELLATION_EVIDENCE")
        cls.temporary = None if retained else tempfile.TemporaryDirectory()
        cls.root = Path(retained if retained else cls.temporary.name).resolve()
        if retained:
            cls.root.mkdir(mode=0o700, exist_ok=False)
        cls.entry = cls.root / "cancellation-control"
        source = cls.root / "cancellation-control.c"
        source.write_text(r'''
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
static int term_fd = -1, group_mode = 0;
static volatile sig_atomic_t stopped = 0;
static void survive_term(int signum) {
  (void)signum;
  if (term_fd >= 0) (void)write(term_fd, "T", 1);
  if (group_mode) stopped = 1;
}
int main(int argc, char **argv) {
  if (argc != 4) return 64;
  if (!strcmp(argv[1], "--success")) return 0;
  alarm(15); /* A failed observer control cannot leave this fixture unbounded. */
  term_fd = open(argv[3], O_WRONLY|O_CREAT|O_EXCL, 0600);
  if (term_fd < 0) return 65;
  if (!strcmp(argv[1], "--ignore-term")) signal(SIGTERM, SIG_IGN);
  if (!strcmp(argv[1], "--survive-term")) signal(SIGTERM, survive_term);
  pid_t child = 0;
  sigset_t term_mask, old_mask;
  if (!strcmp(argv[1], "--group")) {
    group_mode = 1;
    sigemptyset(&term_mask); sigaddset(&term_mask, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &term_mask, &old_mask)) return 66;
    signal(SIGTERM, survive_term);
    int ack[2];
    if (pipe(ack)) return 67;
    child = fork();
    if (child < 0) return 68;
    if (child == 0) {
      alarm(15);
      close(ack[0]);
      signal(SIGTERM, SIG_DFL);
      if (sigprocmask(SIG_SETMASK, &old_mask, NULL)) _exit(69);
      if (write(ack[1], "R", 1) != 1) _exit(70);
      close(ack[1]);
      for (;;) pause();
    }
    close(ack[1]);
    char value = 0;
    if (read(ack[0], &value, 1) != 1 || value != 'R') return 71;
    close(ack[0]);
  }
  if (write(1, "cleanup stdout\n", 15) != 15 ||
      write(2, "cleanup stderr\n", 15) != 15) return 72;
  int ready = open(argv[2], O_WRONLY|O_CREAT|O_EXCL, 0600);
  if (ready < 0 || dprintf(ready, "%ld %ld\n", (long)getpid(), (long)child) < 1 ||
      fsync(ready) || close(ready)) return 73;
  if (group_mode) {
    while (!stopped) sigsuspend(&old_mask);
    int status = 0;
    while (waitpid(child, &status, 0) < 0)
      if (errno != EINTR) return 74;
    signal(SIGTERM, SIG_DFL);
    if (sigprocmask(SIG_SETMASK, &old_mask, NULL)) return 75;
    raise(SIGTERM);
    return 76;
  }
  for (;;) pause();
}
''')
        result = subprocess.run(
            ["/usr/bin/cc", "-Wall", "-Wextra", "-Werror", str(source), "-o", str(cls.entry)],
            capture_output=True, timeout=10)
        (cls.root / "compile.stdout").write_bytes(result.stdout)
        (cls.root / "compile.stderr").write_bytes(result.stderr)
        if result.returncode:
            raise AssertionError(result.stdout + result.stderr)

    @classmethod
    def tearDownClass(cls):
        if cls.temporary is not None:
            cls.temporary.cleanup()

    def case(self, name=None):
        root = self.root / (name or self._testMethodName)
        root.mkdir(mode=0o700)
        return root, root / "ready", root / "term", root / "observation"

    def ready(self, path, timeout=5):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                raw = path.read_bytes()
                if raw.endswith(b"\n"):
                    words = [int(word) for word in raw.split()]
                    self.assertEqual(len(words), 2)
                    self.assertGreater(words[0], 0)
                    return words
            time.sleep(.005)
        self.fail("real entry did not publish its complete ready record")

    def sender(self, root, pid, ready, term, *, first="SIGALRM", repeated=False):
        code = r'''
import json, os, signal, sys, time
from pathlib import Path
pid = int(sys.argv[1]); ready = Path(sys.argv[2]); term = Path(sys.argv[3])
deadline = time.monotonic() + 10
def wait(predicate):
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("synchronized cancellation sender")
        time.sleep(.005)
wait(lambda: ready.exists() and ready.read_bytes().endswith(b"\n"))
sent = []
def send(name):
    os.kill(pid, getattr(signal, name))
    sent.append({"signal": name, "monotonic_ns": str(time.monotonic_ns())})
send(sys.argv[4])
if sys.argv[5] == "repeat":
    wait(lambda: term.exists() and bool(term.read_bytes()))
    for name in ("SIGALRM", "SIGTERM", "SIGHUP"):
        send(name)
print(json.dumps({"sent": sent}), flush=True)
'''
        (root / "sender.py").write_text(code)
        return subprocess.Popen(
            [sys.executable, "-I", "-B", "-c", code, str(pid), str(ready), str(term),
             first, "repeat" if repeated else "once"],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True)

    def finish_sender(self, root, sender):
        try:
            stdout, stderr = sender.communicate(timeout=3)
        except BaseException:
            if sender.poll() is None:
                os.killpg(sender.pid, signal.SIGKILL)
            stdout, stderr = sender.communicate(timeout=3)
            (root / "sender.stdout").write_bytes(stdout)
            (root / "sender.stderr").write_bytes(stderr)
            raise
        (root / "sender.stdout").write_bytes(stdout)
        (root / "sender.stderr").write_bytes(stderr)
        self.assertEqual(sender.returncode, 0, stdout + stderr)
        return json.loads(stdout)

    def checked_hold(self, root, ready, output, returncode):
        row = json.loads((output / "observation.json").read_bytes())
        self.assertEqual(row["status"], "HOLD")
        self.assertEqual(row["returncode"], returncode)
        self.assertTrue(row["observed_entry_process_terminal"])
        self.assertFalse(row["observer_timeout"])
        cleanup = row["observer_cleanup"]
        self.assertIsNotNone(cleanup)
        self.assertTrue(cleanup["complete"], cleanup)
        self.assertIsNone(cleanup["error"])
        self.assertTrue(cleanup["leader_reaped"])
        self.assertTrue(cleanup["owned_group_absent"])
        self.assertTrue(cleanup["waitable_child_ownership"])
        self.assertEqual(int(cleanup["deadline_monotonic_ns"])
                         - int(cleanup["started_monotonic_ns"]), 3000000000)
        self.assertLessEqual(int(cleanup["elapsed_nanoseconds"]), 3000000000)
        self.assertEqual(row["observer_termination_requests"], ["SIGTERM", "SIGKILL"])
        pid, descendant = self.ready(ready)
        self.assertEqual(pid, row["pid"])
        for member in (pid, descendant):
            if member:
                with self.assertRaises(ProcessLookupError):
                    os.kill(member, 0)
        with self.assertRaises(ProcessLookupError):
            os.killpg(pid, 0)
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        self.assertTrue((output / "stdout").read_bytes().startswith(b"cleanup stdout\n"))
        self.assertTrue((output / "stderr").read_bytes().startswith(b"cleanup stderr\n"))
        self.assertEqual(row["stdout"], observer.pin(output / "stdout"))
        self.assertEqual(row["stderr"], observer.pin(output / "stderr"))
        self.assertEqual(row["trace_raw"], observer.pin(output / "execution.trace"))
        return row

    def alarm_case(self, mode, expected, *, repeated=False):
        root, ready, term, output = self.case()
        old = {sig: signal.getsignal(sig)
               for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGALRM)}
        calls = []
        def alarm(signum, frame):
            calls.append(signum)
            raise RuntimeError("actual external alarm after entry ready")
        signal.signal(signal.SIGALRM, alarm)
        sender = self.sender(root, os.getpid(), ready, term, repeated=repeated)
        try:
            with self.assertRaisesRegex(RuntimeError, "actual external alarm"):
                observer.observe([str(self.entry), mode, str(ready), str(term)],
                    directory=output, source="1" * 40, stage="cold", timeout=10)
            self.assertIs(signal.getsignal(signal.SIGALRM), alarm)
            for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                self.assertIs(signal.getsignal(sig), old[sig])
            sent = self.finish_sender(root, sender)
            row = self.checked_hold(root, ready, output, expected)
            self.assertEqual(calls, [signal.SIGALRM])
            self.assertEqual(row["error"]["type"], "RuntimeError")
            self.assertIn("SIGALRM", row["observer_cancellation_signals"])
            if repeated:
                self.assertEqual(len(sent["sent"]), 4)
                self.assertIn("SIGTERM", row["observer_cancellation_signals"])
                self.assertIn("SIGHUP", row["observer_cancellation_signals"])
                self.assertGreaterEqual(row["observer_cancellation_signals"].count("SIGALRM"), 2)
            return row
        finally:
            if sender.poll() is None:
                self.finish_sender(root, sender)
            for sig, handler in old.items():
                signal.signal(sig, handler)

    def test_external_alarm_reaps_actual_entry_and_descendant_group_and_restores_handlers(self):
        self.alarm_case("--group", -15)

    def test_ignored_sigterm_is_killed_and_reaped_in_the_same_three_seconds(self):
        row = self.alarm_case("--ignore-term", -9)
        self.assertGreaterEqual(int(row["observer_cleanup"]["elapsed_nanoseconds"]), 900000000)

    def test_repeated_cancel_during_cleanup_never_reopens_the_three_second_window(self):
        self.alarm_case("--survive-term", -9, repeated=True)

    def test_cli_sigterm_and_sighup_preserve_real_cancellation_receipts(self):
        for signame in ("SIGTERM", "SIGHUP"):
            with self.subTest(signal=signame):
                root, ready, term, output = self.case(self._testMethodName + "-" + signame)
                argv = [sys.executable, "-I", "-B", observer.__file__, "--output", str(output),
                        "--source-commit", "1" * 40, "--stage", "cold", "--",
                        str(self.entry), "--wait", str(ready), str(term)]
                child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, start_new_session=True)
                try:
                    self.ready(ready)
                    os.kill(child.pid, getattr(signal, signame))
                    stdout, stderr = child.communicate(timeout=5)
                    (root / "controller.stdout").write_bytes(stdout)
                    (root / "controller.stderr").write_bytes(stderr)
                    self.assertNotEqual(child.returncode, 0)
                    row = self.checked_hold(root, ready, output, -15)
                    self.assertEqual(row["observer_cancellation_signals"], [signame])
                    self.assertEqual(row["error"]["type"], "NativeExecutionCancelled")
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.communicate(timeout=3)

    def test_signal_during_real_popen_return_is_deferred_until_owned_child_is_recorded(self):
        root, ready, term, output = self.case()
        actual = subprocess.Popen
        def launch(*args, **kwargs):
            child = actual(*args, **kwargs)
            try:
                self.ready(ready)
                os.kill(os.getpid(), signal.SIGTERM)
                return child
            except BaseException:
                if child.poll() is None:
                    os.killpg(child.pid, signal.SIGKILL)
                child.wait(timeout=3)
                raise
        with mock.patch.object(observer.subprocess, "Popen", side_effect=launch):
            with self.assertRaises(observer.NativeExecutionCancelled):
                observer.observe([str(self.entry), "--wait", str(ready), str(term)],
                    directory=output, source="1" * 40, stage="cold", timeout=10)
        row = self.checked_hold(root, ready, output, -15)
        self.assertEqual(row["observer_cancellation_signals"], ["SIGTERM"])

    def test_non_timeout_exception_after_launch_preserves_raw_streams_and_reaps(self):
        root, ready, term, output = self.case()
        actual = Path.write_text
        fired = []
        def write(path, data, *args, **kwargs):
            if path == output / "observation.json" and '"pid":' in data and not fired:
                self.ready(ready)
                fired.append(True)
                raise OSError("actual postlaunch receipt-write refusal")
            return actual(path, data, *args, **kwargs)
        with mock.patch.object(Path, "write_text", write):
            with self.assertRaisesRegex(OSError, "postlaunch receipt-write refusal"):
                observer.observe([str(self.entry), "--wait", str(ready), str(term)],
                    directory=output, source="1" * 40, stage="cold", timeout=10)
        self.assertEqual(fired, [True])
        row = self.checked_hold(root, ready, output, -15)
        self.assertEqual(row["error"]["type"], "OSError")
        self.assertEqual(row["observer_cancellation_signals"], [])

    def test_ignored_sigchld_is_refused_before_launch_with_a_durable_hold(self):
        root, ready, term, output = self.case()
        old = signal.signal(signal.SIGCHLD, signal.SIG_IGN)
        try:
            with self.assertRaisesRegex(RuntimeError, "default SIGCHLD"):
                observer.observe([str(self.entry), "--wait", str(ready), str(term)],
                    directory=output, source="1" * 40, stage="cold", timeout=10)
            row = json.loads((output / "observation.json").read_bytes())
            self.assertEqual(row["status"], "HOLD")
            self.assertIsNone(row["observer_cleanup"])
            self.assertNotIn("pid", row)
            self.assertFalse(ready.exists())
            self.assertIn("default SIGCHLD", row["error"]["message"])
            self.assertIs(signal.getsignal(signal.SIGCHLD), signal.SIG_IGN)
        finally:
            signal.signal(signal.SIGCHLD, old)

    def test_non_main_thread_is_refused_before_launch_with_a_durable_hold(self):
        root, ready, term, output = self.case()
        errors = []
        def run():
            try:
                observer.observe([str(self.entry), "--wait", str(ready), str(term)],
                    directory=output, source="1" * 40, stage="cold", timeout=10)
            except BaseException as error:
                errors.append(error)
        thread = threading.Thread(target=run)
        thread.start(); thread.join(timeout=3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(errors), 1)
        row = json.loads((output / "observation.json").read_bytes())
        self.assertEqual(row["status"], "HOLD")
        self.assertIsNone(row["observer_cleanup"])
        self.assertNotIn("pid", row)
        self.assertFalse(ready.exists())
        self.assertIn("sole main thread", row["error"]["message"])

    def test_normal_completion_restores_all_custom_caller_handlers(self):
        root, ready, term, output = self.case()
        old = {sig: signal.getsignal(sig)
               for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT, signal.SIGALRM)}
        def retained_handler(signum, frame):
            raise AssertionError("no signal should occur in this positive control")
        try:
            for sig in old:
                signal.signal(sig, retained_handler)
            row = observer.observe([str(self.entry), "--success", str(ready), str(term)],
                directory=output, source="1" * 40, stage="cold", timeout=10)
            self.assertEqual(row["status"], "OBSERVED_NATIVE_EXECUTION_PASS")
            self.assertEqual(row["observer_cancellation_signals"], [])
            self.assertIsNone(row["observer_cleanup"])
            for sig in old:
                self.assertIs(signal.getsignal(sig), retained_handler)
        finally:
            for sig, handler in old.items():
                signal.signal(sig, handler)



if __name__ == "__main__":
    unittest.main()
