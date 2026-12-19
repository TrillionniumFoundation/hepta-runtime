# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise the actual staged supervisor loader against inert private fixtures.

Only the loader expression is extracted from the compiled START_CODE. The start
helper, service manager, supervisor and user workload are never dispatched here.
The original worker qualification remains a separate required integration gate.
"""
import ast
import builtins
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


START_SHA = "bccc25224b52ab236cea3d6a888f1bb378412471a0feac601cfe041fe8ce17fc"
DIRECTORY_SHA = "0444e9700e0bb9e44b8cd1e1b904e27a78c6b1f7008924e4080b99ebc7e81964"
SOURCE_CAP = 1048576
ARGV_CAP = 16384
PAYLOAD = None
EXPRESSION = None
DISPATCH_ATTEMPTS = []


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def stamp(info):
    return [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def inert_source(size):
    tail = (b"WITNESS.append({'argv':list(sys.argv),"
            b"'loader_keys':sorted(k for k in globals() if k.startswith('_hepta_runner'))})\n")
    if size <= len(tail) + 2:
        raise ValueError("fixture source must include a complete body")
    return b"#" + b"x" * (size - len(tail) - 2) + b"\n" + tail


def deny_dispatch(*args, **kwargs):
    DISPATCH_ATTEMPTS.append("unexpected dispatch")
    raise AssertionError("no external backend or workload is allowed in loader controls")


class Result(unittest.TextTestResult):
    successful_subtests = 0

    def addSubTest(self, test, subtest, error):
        super().addSubTest(test, subtest, error)
        if error is None:
            self.successful_subtests += 1


class TransportControls(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="hepta-runner-transport-control-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve(strict=True)
        self.state = self.root / "private-state"
        self.jobs = self.state / "jobs"
        self.job = self.jobs / "fixture"
        for directory in (self.state, self.jobs, self.job):
            directory.mkdir(mode=0o700)
        self.runner = self.job / "runner.py"
        self.source = inert_source(200000)
        self.write_source(self.source)
        info = self.job.stat()
        self.binding = {"device": info.st_dev, "inode": info.st_ino,
                        "job_id": "fixture", "launch_nonce": "a" * 32,
                        "request_fingerprint": "fixture-original-binding"}

    def write_source(self, source):
        if self.runner.exists() or self.runner.is_symlink():
            self.runner.unlink()
        fd = os.open(self.runner, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        with os.fdopen(fd, "wb") as stream:
            stream.write(source)
            os.fchmod(stream.fileno(), 0o700)
            stream.flush()
            os.fsync(stream.fileno())
        self.expected = {"bytes": len(source), "sha256": sha(source),
                         "stamp": stamp(self.runner.stat())}

    def bootstrap(self, expected=None):
        expected = self.expected if expected is None else expected
        value = eval(EXPRESSION, {"REMOTE_DIRECTORY_SOURCE": PAYLOAD["directory"],
                                  "runner_pin": expected, "repr": repr,
                                  "__builtins__": {}})
        self.assertIs(type(value), str)
        self.assertLess(len(value.encode()), ARGV_CAP)
        return value

    def invoke(self, *, expected=None, binding=None, backend="systemd", tail=None):
        if tail is None:
            tail = [str(self.job), json.dumps(self.binding if binding is None else binding), backend]
        witness = []
        scope = {"__name__": "__main__", "WITNESS": witness}
        previous_argv, previous_cwd = sys.argv, os.open(".", os.O_RDONLY)
        error = None
        try:
            sys.argv = ["-c", *tail]
            with contextlib.ExitStack() as stack:
                for name in ("fork", "forkpty", "execv", "execve", "execvp",
                             "execvpe", "posix_spawn", "posix_spawnp"):
                    if hasattr(os, name):
                        stack.enter_context(mock.patch.object(os, name, deny_dispatch))
                stack.enter_context(mock.patch.object(subprocess, "Popen", deny_dispatch))
                stack.enter_context(mock.patch.object(subprocess, "run", deny_dispatch))
                builtins.exec(self.bootstrap(expected), scope)
        except (Exception, SystemExit) as stopped:
            error = stopped
        finally:
            sys.argv = previous_argv
            os.fchdir(previous_cwd)
            os.close(previous_cwd)
        return error, witness, scope

    def refused(self, outcome, *, syntax=False):
        error, witness, scope = outcome
        allowed = (SystemExit, OSError, ValueError, KeyError, TypeError)
        if syntax:
            allowed += (SyntaxError,)
        self.assertIsInstance(error, allowed)
        self.assertEqual(witness, [])
        self.assertEqual(scope.get("_hepta_directory_pins"), [])
        self.assertNotIn("_hepta_runner_expected", scope)
        self.assertEqual(DISPATCH_ATTEMPTS, [])

    def test_large_complete_source_both_markers_and_original_tail(self):
        self.assertGreater(len(self.source), 131072)
        for backend in ("systemd", "detached"):
            with self.subTest(backend=backend):
                before = self.runner.read_bytes(), stamp(self.runner.stat())
                error, witness, scope = self.invoke(backend=backend)
                self.assertIsNone(error, repr(error))
                self.assertEqual(witness, [{"argv": ["-c", str(self.job),
                    json.dumps(self.binding), backend], "loader_keys": []}])
                self.assertEqual(scope["_hepta_directory_pins"], [])
                self.assertEqual((self.runner.read_bytes(), stamp(self.runner.stat())), before)

    def test_exact_source_cap_and_one_byte_over(self):
        self.write_source(inert_source(SOURCE_CAP))
        error, witness, _ = self.invoke()
        self.assertIsNone(error, repr(error))
        self.assertEqual(len(witness), 1)
        self.write_source(inert_source(SOURCE_CAP + 1))
        self.refused(self.invoke())

    def test_exact_whole_sha_size_stamp_and_closed_transport_fields(self):
        original = dict(self.expected)
        variants = [
            {**original, "sha256": "0" * 64},
            {**original, "sha256": "g" * 64},
            {**original, "bytes": True},
            {**original, "bytes": 0},
            {**original, "bytes": original["bytes"] - 1},
            {**original, "stamp": original["stamp"][:-1]},
            {**original, "extra": False},
        ]
        missing = dict(original)
        del missing["sha256"]
        variants.append(missing)
        for index, expected in enumerate(variants):
            with self.subTest(variant=index):
                self.refused(self.invoke(expected=expected))
        # The complete original stamp refuses even a same-size changed inode.
        self.runner.write_bytes(self.source[:-1] + b" ")
        self.refused(self.invoke(expected=original))

    def test_missing_linked_nonregular_or_wrong_mode_source_refuses(self):
        for kind in ("missing", "symlink", "hardlink", "fifo", "mode"):
            with self.subTest(kind=kind):
                self.write_source(self.source)
                expected = dict(self.expected)
                other = self.root / ("other-" + kind)
                if kind == "mode":
                    self.runner.chmod(0o600)
                elif kind == "hardlink":
                    os.link(self.runner, other)
                else:
                    self.runner.unlink()
                    if kind == "symlink":
                        other.write_bytes(self.source)
                        other.chmod(0o700)
                        self.runner.symlink_to(other)
                    elif kind == "fifo":
                        os.mkfifo(self.runner, 0o700)
                self.refused(self.invoke(expected=expected))
                if self.runner.exists() or self.runner.is_symlink():
                    self.runner.unlink()

    def test_original_job_and_ancestor_directory_identity_is_required(self):
        self.refused(self.invoke(binding={**self.binding, "inode": self.binding["inode"] + 1}))
        old = self.root / "retained-job"
        self.job.rename(old)
        self.job.mkdir(mode=0o700)
        try:
            self.write_source(self.source)
            self.refused(self.invoke())
        finally:
            self.runner.unlink()
            self.job.rmdir()
            old.rename(self.job)
        self.expected = {"bytes": len(self.source), "sha256": sha(self.source),
                         "stamp": stamp(self.runner.stat())}
        moved = self.root / "retained-state"
        self.state.rename(moved)
        self.state.symlink_to(moved, target_is_directory=True)
        try:
            self.refused(self.invoke())
        finally:
            self.state.unlink()
            moved.rename(self.state)

    def test_mutation_or_named_replacement_during_complete_read_refuses(self):
        original_read = os.read
        for kind in ("mutate", "replace"):
            with self.subTest(kind=kind):
                self.write_source(self.source)
                observed = []
                def interrupted_read(fd, size):
                    data = original_read(fd, size)
                    if data and not observed:
                        observed.append(True)
                        if kind == "mutate":
                            with self.runner.open("r+b") as stream:
                                stream.seek(len(self.source) - 1)
                                stream.write(b" ")
                                stream.flush()
                                os.fsync(stream.fileno())
                        else:
                            self.runner.rename(self.root / "retained-runner.py")
                            saved = dict(self.expected)
                            self.write_source(self.source)
                            self.expected = saved
                    return data
                with mock.patch.object(os, "read", interrupted_read):
                    self.refused(self.invoke())
                self.assertEqual(observed, [True])

    def test_bad_backend_tail_or_directory_binding_refuses(self):
        tails = [
            [str(self.job), json.dumps(self.binding), "unknown"],
            [str(self.job), json.dumps(self.binding), "systemd", "extra"],
            [str(self.job), json.dumps(self.binding)],
            [str(self.job), "{", "systemd"],
            [str(self.job), json.dumps({}), "systemd"],
        ]
        for index, tail in enumerate(tails):
            with self.subTest(variant=index):
                self.refused(self.invoke(tail=tail))

    def test_inert_compiler_refusal_and_no_dispatch_or_permission_repair(self):
        self.write_source(b"def invalid(:\n")
        self.refused(self.invoke(), syntax=True)
        self.write_source(self.source)
        self.job.chmod(0o750)
        before = self.runner.read_bytes(), stat.S_IMODE(self.job.stat().st_mode)
        try:
            self.refused(self.invoke())
            self.assertEqual((self.runner.read_bytes(), stat.S_IMODE(self.job.stat().st_mode)), before)
            self.assertEqual(DISPATCH_ATTEMPTS, [])
        finally:
            self.job.chmod(0o700)


def main():
    global PAYLOAD, EXPRESSION
    PAYLOAD = json.load(sys.stdin)
    assert set(PAYLOAD) == {"schema", "directory", "start"}
    assert PAYLOAD["schema"] == "hepta.runner-file-transport-control-input.v1"
    assert sha(PAYLOAD["start"].encode()) == START_SHA
    assert sha(PAYLOAD["directory"].encode()) == DIRECTORY_SHA
    tree = ast.parse(PAYLOAD["start"])
    values = [node.value for node in tree.body if isinstance(node, ast.Assign)
              and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
              and node.targets[0].id == "runner_bootstrap"]
    assert len(values) == 1
    expression = ast.Expression(body=values[0])
    assert {node.id for node in ast.walk(expression) if isinstance(node, ast.Name)} == {
        "REMOTE_DIRECTORY_SOURCE", "runner_pin", "repr"}
    assert all(isinstance(node.func, ast.Name) and node.func.id == "repr"
               for node in ast.walk(expression) if isinstance(node, ast.Call))
    EXPRESSION = compile(expression, "<compiled START loader expression>", "eval",
                         dont_inherit=True, optimize=0)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=Result).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(TransportControls))
    diagnostic = stream.getvalue()
    sys.stderr.write(diagnostic)
    report = {"schema": "hepta.runner-file-transport-controls-result.v1",
              "methods": result.testsRun, "subtests": result.successful_subtests,
              "failures": len(result.failures), "errors": len(result.errors),
              "skips": len(result.skipped), "all_passed": result.wasSuccessful(),
              "current_start_sha256": START_SHA, "directory_sha256": DIRECTORY_SHA,
              "source_cap": SOURCE_CAP, "single_argv_cap": ARGV_CAP,
              "actual_provider_or_workload_dispatches": len(DISPATCH_ATTEMPTS),
              "original_supervisor_or_service_manager_executed": False,
              "log_sha256": sha(diagnostic.encode())}
    print(json.dumps(report, sort_keys=True))
    return 0 if result.wasSuccessful() and result.testsRun == 8 and not result.skipped \
        and not DISPATCH_ATTEMPTS else 1


if __name__ == "__main__":
    raise SystemExit(main())
