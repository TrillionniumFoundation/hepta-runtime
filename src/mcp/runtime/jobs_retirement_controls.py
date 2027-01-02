# Copyright 2026-2027 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Recovered real-filesystem controls and current-launcher compatibility.

The historical archive is immutable input. Only its four test inputs are read;
the historical deployment/build scripts are never executed. Every launcher
uses a temporary owner and a systemd-run shim which refuses all dispatch.
"""
from pathlib import Path
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import types
import unittest


ARCHIVE_SHA = "65bfc0b02f7cdd9d0ca7774d3c474566132179b14713f64e7b72742b678a41f5"
LEGACY_START_SHA = "b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec"
CURRENT_START_SHA = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
CLOSURE_SHA = "5dab2fadc1183f55ee1156faf89618cf0c20575bb331e6bca40c115d26901bed"
PREVIOUS_START_SHA = "56faef6410ed49b4a9b96af6ef7617b17627c0f1f7cd1929bce72dfd8706e40e"
PREVIOUS_CLOSURE_SHA = "b4101151e5e7a6ddba79cfd8e87746d79cc47c010a0c3b28e06edb46b4adb63e"
PREVIOUS_HELPER_SHA = "60d550719a3ce830b2e9503cb70971dbd9b51d2ff62bab7a2209b6638846aaef"
RETAINED_START_SHA = "e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167"
RETAINED_CLOSURE_SHA = "b0687ba1388094a5e90977dd5d189d7ce7f4acd765da25aa3effb8358f15b79c"
RETAINED_HELPER_SHA = "16f9f5dc69829c936d11643c0a9cf7dc7c75b48d1e3a304d935f793d674a0b67"
PRE_DIAGNOSTIC_START_SHA = "e7553bc03e50bef586c6d21e3a67640312b768f1cda9f6224decdf5ee64ca167"
PRE_DIAGNOSTIC_CLOSURE_SHA = "136ec808a18b97a338237b15a7a3c801731f4a7f1214591006332c48f6ffde67"
PRE_DIAGNOSTIC_HELPER_SHA = "e3e8d59204a61eefe0ba58bbbcd853ee5a8208ebcb3f50f00535da29933eb8fc"
SINGLE_COMPILER_START_SHA = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
SINGLE_COMPILER_CLOSURE_SHA = "ce4abbdb2e18c0678968cd6f77599cc4e0b1503787ea82d40a0c98100ef474f5"
SINGLE_COMPILER_HELPER_SHA = "4472fa235843d510d8f72070e293a973a35ba878d4de1ffd804bee646f93da86"
PRE_INSTALLED_START_SHA = "62836c4de2095ee9e0a42ff8dd8c21b6547807c6f9bea1bd22ec8b3dc2c535a2"
PRE_INSTALLED_CLOSURE_SHA = "97e1725a803e5cf9cfd0df1e68d1c00c1e2ff6f2d97306f925b1a4cf9e726dbc"
PRE_INSTALLED_HELPER_SHA = "d6f4d550a40675c786fbb5551a60aaa26059e178510dcf5c5b1322b84d06335a"
PRE_COMPATIBILITY_START_SHA = CURRENT_START_SHA
PRE_COMPATIBILITY_CLOSURE_SHA = "61175be35c9d71edd7abaa332f7e2854f3b9b85838072793981c83252e252da5"
PRE_COMPATIBILITY_HELPER_SHA = "262facb9f27121bfa38191e258f0440a0e5fa804dd288b868da2e22267300166"
PROFILE = {
    "retirement_profile": "hepta.launch-retirement-qualified-helpers.v2",
    "qualified_current_start_helper_sha256": CURRENT_START_SHA,
    "qualified_legacy_start_helper_sha256": LEGACY_START_SHA,
    "qualified_current_start_closure_sha256": CLOSURE_SHA,
}
PREVIOUS_PROFILE = dict(PROFILE, qualified_current_start_helper_sha256=PREVIOUS_START_SHA,
                        qualified_current_start_closure_sha256=PREVIOUS_CLOSURE_SHA)
RETAINED_PROFILE = dict(PROFILE, qualified_current_start_helper_sha256=RETAINED_START_SHA,
                        qualified_current_start_closure_sha256=RETAINED_CLOSURE_SHA)
PRE_DIAGNOSTIC_PROFILE = dict(PROFILE,
    qualified_current_start_helper_sha256=PRE_DIAGNOSTIC_START_SHA,
    qualified_current_start_closure_sha256=PRE_DIAGNOSTIC_CLOSURE_SHA)
SINGLE_COMPILER_PROFILE = dict(PROFILE,
    qualified_current_start_helper_sha256=SINGLE_COMPILER_START_SHA,
    qualified_current_start_closure_sha256=SINGLE_COMPILER_CLOSURE_SHA)
PRE_INSTALLED_PROFILE = dict(PROFILE,
    qualified_current_start_helper_sha256=PRE_INSTALLED_START_SHA,
    qualified_current_start_closure_sha256=PRE_INSTALLED_CLOSURE_SHA)
PRE_COMPATIBILITY_PROFILE = dict(PROFILE,
    qualified_current_start_helper_sha256=PRE_COMPATIBILITY_START_SHA,
    qualified_current_start_closure_sha256=PRE_COMPATIBILITY_CLOSURE_SHA)
INPUTS = {
    "inputs/installed/source/src/mcp/runtime/jobs.rs":
        "be63d9bb9aabd49229ec36cf1b97fa302369322edb85128ff750145f90e89440",
    "inputs/candidate_v2/src/mcp/runtime/jobs.rs":
        "b66cc894bea7d9155a905df770bd2bb6fc36727a7d3e1a058f3c4fb6d49cc040",
    "inputs/candidate_v2/src/mcp/runtime/launch_retirement.py":
        "eaabdc3065ec4650625ff375bbcf9683d16357a42a40f257109d60f3bfe031ef",
    "inputs/test_retirement_v2.py":
        "a6c9355669db6d55ab8678bdb4f96f37d445f1b83709815504a98f906c6167fd",
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def current_query(original):
    result = dict(original)
    result.pop("old_start_helper_sha256")
    result.update(PROFILE)
    return result


def recovered_module(root, name):
    path = root / "inputs/test_retirement_v2.py"
    module = types.ModuleType(name)
    module.__file__ = str(path)
    # __name__ is not __main__: execute the unmodified test definitions only.
    exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
    return module


def run_suite(label, case, result_class, reports):
    class DiagnosticResult(result_class):
        def addFailure(self, test, error):
            super().addFailure(test, error)
            try:
                self._observe_original_failure(test)
            except Exception as diagnostic_error:
                # Observation must not interrupt the original fixture cleanup.
                try:
                    self.stream.writeln("original fixture diagnostic unavailable: "
                                        + type(diagnostic_error).__name__)
                except Exception:
                    pass

        def _observe_original_failure(self, test):
            # Preserve original child diagnostics when a real barrier fails.
            # Neither its deadline nor its assertions are changed or retried.
            fixture = getattr(test, "f", None)
            for child in getattr(fixture, "children", ()):
                status = child.poll()
                self.stream.writeln("original fixture child returncode=" + repr(status))
                if status is not None:
                    output, diagnostic = child.communicate(timeout=1)
                    self.stream.writeln("original child stdout=" + repr(output))
                    self.stream.writeln("original child stderr=" + repr(diagnostic))
                else:
                    # This remains our unreaped direct child. Retain bounded
                    # progress facts before the original fixture cleanup; no
                    # signal, wait, retry or test deadline is introduced.
                    for name in ("stat", "wchan", "syscall"):
                        try:
                            fd = os.open("/proc/" + str(child.pid) + "/" + name,
                                os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK)
                            try:
                                raw = os.read(fd, 4097)
                            finally:
                                os.close(fd)
                            self.stream.writeln("original child " + name + "="
                                + repr(raw[:4096]) + " complete=" + str(len(raw) <= 4096))
                        except OSError as error:
                            self.stream.writeln("original child " + name
                                + " unavailable errno=" + repr(error.errno))
                    for name in ("request.json", "runner.py", "launch.json", "owner-intent.json"):
                        path = fixture.job / name
                        try:
                            info = path.stat(follow_symlinks=False)
                            self.stream.writeln("original staged " + name + " bytes="
                                + str(info.st_size) + " inode=" + str(info.st_ino))
                        except OSError as error:
                            self.stream.writeln("original staged " + name
                                + " unavailable errno=" + repr(error.errno))

    stream = io.StringIO()
    begin = time.monotonic()
    result = unittest.TextTestRunner(stream=stream, verbosity=2,
                                    resultclass=DiagnosticResult).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(case))
    sys.stderr.write(label + "\n" + stream.getvalue())
    report = {"suite": label, "methods": result.testsRun,
              "subtests": result.successful_subtests,
              "failures": len(result.failures), "errors": len(result.errors),
              "skips": len(result.skipped), "passed": result.wasSuccessful(),
              "wall_seconds": time.monotonic() - begin,
              "log_sha256": sha(stream.getvalue().encode())}
    reports.append(report)
    return report


BASELINE_FAILURE_OBSERVER = r"""import base64, hashlib, json, os, pathlib, stat, subprocess, sys, time, types, unittest

EXPECTED_TEST_SHA = "a6c9355669db6d55ab8678bdb4f96f37d445f1b83709815504a98f906c6167fd"
PREFIX = b"RETIREMENT_BASELINE_CHILD_DIAGNOSTICS "
MAX_STREAM = 65536
MAX_TOTAL = 131072
MAX_CHILDREN = 64
MISSING = object()


class FailureObserver:
    def __init__(self, source_path):
        self.source_path = str(source_path)
        self.records = []
        self.failures = []
        self.errors = []
        self.children = {}
        self.restores = []
        self.remaining = MAX_TOTAL
        self.hooks = []
        self.emitted = False

    def error(self, operation, error):
        try:
            if len(self.errors) < 32:
                try:
                    message = repr(error)[:2048]
                except Exception:
                    message = type(error).__name__
                self.errors.append({"operation": operation, "error": message})
        except Exception:
            pass

    def stream(self, value, complete):
        if value is None:
            return {"kind": "none", "complete": False, "retained_bytes": 0}
        kind = "text-return-value" if isinstance(value, str) else "bytes-return-value"
        if not isinstance(value, (str, bytes)):
            return {"kind": type(value).__name__, "complete": False,
                    "unavailable": "unexpected communicate result"}
        count = len(value)
        bounded = value[:MAX_STREAM]
        raw = bounded.encode("utf-8", "surrogatepass") if isinstance(value, str) else bounded
        entirely_encoded = count <= MAX_STREAM
        total_bytes = len(raw) if entirely_encoded else (count if isinstance(value, bytes) else None)
        retained = raw[:min(MAX_STREAM, self.remaining)]
        self.remaining -= len(retained)
        full = entirely_encoded and len(retained) == len(raw)
        return {"kind": kind, "units": count, "total_bytes": total_bytes,
                "encoding": "utf-8-surrogatepass" if isinstance(value, str) else "bytes",
                "sha256": hashlib.sha256(raw).hexdigest() if full else None,
                "data_base64": base64.b64encode(retained).decode("ascii"),
                "retained_bytes": len(retained), "complete": bool(complete and full),
                "truncated": not full}

    def paths(self, fixture, error):
        result = {}
        root = getattr(fixture, "root", None)
        if not isinstance(root, pathlib.Path) or not root.is_absolute():
            return {"unavailable": "fixture root unavailable"}
        for name in ("root", "ready", "release", "job"):
            path = getattr(fixture, name, None)
            if not isinstance(path, pathlib.Path) or not path.is_relative_to(root):
                result[name] = {"unavailable": "path outside original fixture"}
                continue
            text = str(path)
            if len(text) > 1024:
                result[name] = {"unavailable": "path exceeds diagnostic bound"}
                continue
            row = {"path": text}
            try:
                value = path.lstat()
                row["exists"] = True
                row["stat"] = {key: getattr(value, key) for key in
                               ("st_dev", "st_ino", "st_mode", "st_nlink",
                                "st_uid", "st_gid", "st_size", "st_mtime_ns", "st_ctime_ns")}
            except OSError as exc:
                row.update(exists=None, errno=exc.errno)
            result[name] = row
        trace = error[2]
        while trace is not None:
            frame = trace.tb_frame
            if frame.f_code.co_filename == self.source_path and frame.f_code.co_name == "wait_file":
                path = frame.f_locals.get("path")
                timeout = frame.f_locals.get("timeout")
                if isinstance(path, pathlib.Path) and path.is_relative_to(root) and len(str(path)) <= 1024:
                    result["failed_barrier"] = {"path": str(path),
                         "original_timeout": timeout if type(timeout) in (int, float) else None}
            trace = trace.tb_next
        return result

    def retain_child(self, child, test_name, cleanup_code):
        identity = id(child)
        if identity in self.children:
            return
        if len(self.children) >= MAX_CHILDREN:
            self.error("child", RuntimeError("diagnostic child bound reached"))
            return
        if not isinstance(child, subprocess.Popen):
            self.error("child", TypeError("not an original Popen child"))
            return
        record = {"test": test_name, "pid": child.pid,
                  "returncode_at_failure_cached": child.returncode,
                  "liveness_at_failure": "not independently observed",
                  "sampled_monotonic_ns": time.monotonic_ns(),
                  "communicate_calls": 0, "cleanup_observed": False}
        self.children[identity] = child
        self.records.append(record)
        original = child.communicate
        previous = vars(child).get("communicate", MISSING)
        self.restores.append((child, previous))
        def retained_communicate(*args, **kwargs):
            if sys._getframe(1).f_code is not cleanup_code or record["communicate_calls"]:
                return original(*args, **kwargs)
            record["communicate_calls"] += 1
            record["returncode_before_original_communicate"] = child.returncode
            # This is solely the original caller's invocation, with its original
            # arguments and deadline. The observer never waits or sends a signal.
            try:
                value = original(*args, **kwargs)
            except BaseException as exc:
                try:
                    record.update(cleanup_observed=True, returncode=child.returncode,
                                  communicate_exception=type(exc).__name__,
                                  exception=str(exc)[:2048], complete=False)
                    if isinstance(exc, subprocess.TimeoutExpired):
                        record["stdout"] = self.stream(exc.output, False)
                        record["stderr"] = self.stream(exc.stderr, False)
                except Exception as observe_error:
                    self.error("communicate exception observation", observe_error)
                raise
            try:
                record.update(cleanup_observed=True, returncode=child.returncode)
                record["stdout"] = self.stream(value[0], True)
                record["stderr"] = self.stream(value[1], True)
                record["complete"] = (type(child.returncode) is int
                                      and record["stdout"]["complete"]
                                      and record["stderr"]["complete"])
            except Exception as exc:
                self.error("communicate result observation", exc)
            return value
        child.communicate = retained_communicate

    def capture(self, test, error, kind):
        fixture = getattr(test, "f", None)
        if len(self.failures) >= 32:
            self.error("failure", RuntimeError("diagnostic failure bound reached"))
            return
        name = test.id()[:1024]
        row = {"test": name, "kind": kind, "exception": str(error[1])[:2048],
               "paths": self.paths(fixture, error)}
        self.failures.append(row)
        if fixture is None:
            row["children_unavailable"] = True
            return
        cleanup = getattr(fixture, "cleanup", None)
        cleanup_code = getattr(getattr(cleanup, "__func__", None), "__code__", None)
        if cleanup_code is None or cleanup_code.co_filename != self.source_path:
            row["cleanup_unavailable"] = True
            return
        for child in getattr(fixture, "children", ()):
            self.retain_child(child, name, cleanup_code)

    def install(self):
        for name in ("addFailure", "addError"):
            original = getattr(unittest.TextTestResult, name)
            self.hooks.append((name, original))
            def observed(result, test, *args, _original=original, _name=name):
                value = _original(result, test, *args)
                error = args[-1]
                if error is not None:
                    try:
                        self.capture(test, error, _name)
                    except Exception as exc:
                        self.error("failure observation", exc)
                return value
            setattr(unittest.TextTestResult, name, observed)

    def restore(self):
        for name, original in reversed(self.hooks):
            setattr(unittest.TextTestResult, name, original)
        self.hooks.clear()
        for child, previous in reversed(self.restores):
            if previous is MISSING:
                delattr(child, "communicate")
            else:
                child.communicate = previous
        self.restores.clear()

    def emit(self):
        if not self.failures and not self.errors:
            return
        try:
            value = {"schema": "hepta.retirement-baseline-failure-diagnostics.v1",
                     "scope": "original failure only; no extra wait, signal or retry",
                     "source_sha256": EXPECTED_TEST_SHA, "source_path": self.source_path,
                     "failures": self.failures, "children": self.records, "errors": self.errors,
                     "all_streams_complete": bool(self.records) and all(
                         row.get("complete") is True for row in self.records)}
            raw = json.dumps(value, sort_keys=True, ensure_ascii=True).encode()
            if len(raw) > 1 << 20:
                raw = json.dumps({"schema": value["schema"], "complete": False,
                                  "unavailable": "diagnostic serialization bound exceeded"}).encode()
            data = PREFIX + raw + b"\n"
            offset = 0
            while offset < len(data):
                count = os.write(2, data[offset:])
                if count <= 0:
                    raise OSError("diagnostic write made no progress")
                offset += count
            self.emitted = True
        except Exception as exc:
            # Diagnostic output failure never replaces the original test result.
            self.error("diagnostic output", exc)


def main():
    path = pathlib.Path(sys.argv[1])
    assert path.is_absolute() and path.resolve(strict=True) == path
    before = path.lstat()
    assert stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and 0 < before.st_size < 1 << 20
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
              "st_size", "st_mtime_ns", "st_ctime_ns")
    def identity(value): return tuple(getattr(value, key) for key in fields)
    try:
        assert identity(os.fstat(fd)) == identity(before)
        parts = []
        remaining = before.st_size + 1
        while remaining:
            block = os.read(fd, min(65536, remaining))
            if not block:
                break
            parts.append(block)
            remaining -= len(block)
        raw = b"".join(parts)
        assert len(raw) == before.st_size
        assert identity(os.fstat(fd)) == identity(path.lstat()) == identity(before)
    finally:
        os.close(fd)
    assert hashlib.sha256(raw).hexdigest() == EXPECTED_TEST_SHA
    observer = FailureObserver(path)
    module = types.ModuleType("__main__")
    module.__file__ = str(path)
    module.__package__ = None
    module.__spec__ = None
    module.__cached__ = None
    old_main = sys.modules["__main__"]
    old_argv = sys.argv
    old_path = sys.path[:]
    sys.argv = [str(path)]
    sys.path[0] = str(path.parent)
    sys.modules["__main__"] = module
    observer.install()
    try:
        # Execute the verified frozen bytes, including their original __main__.
        exec(compile(raw, str(path), "exec"), module.__dict__)
    finally:
        try:
            observer.restore()
        except Exception as exc:
            observer.error("restore", exc)
        sys.modules["__main__"] = old_main
        sys.argv = old_argv
        sys.path[:] = old_path
        observer.emit()


if __name__ == "__main__":
    main()
"""


def main():
    payload = json.load(sys.stdin)
    assert payload["schema"] == "hepta.retirement-controls-input.v2"
    archive_raw = base64.b64decode(payload["archive_base64"], validate=True)
    assert sha(archive_raw) == ARCHIVE_SHA
    sources = payload["compiled_sources"]
    assert set(sources) == {"capture", "custody", "directory", "native", "protocol",
                            "start", "terminal", "worker_entry", "worker_terminal"}
    digest = hashlib.sha256(b"hepta.launch-retirement-compiled-closure.v2\0")
    for name, source in sorted(sources.items()):
        for raw in (name.encode(), source.encode()):
            digest.update(len(raw).to_bytes(8, "big"))
            digest.update(raw)
    assert digest.hexdigest() == CLOSURE_SHA
    assert sha(sources["start"].encode()) == CURRENT_START_SHA
    previous_helper = payload["previous_qualified_v2_helper"]
    assert sha(previous_helper.encode()) == PREVIOUS_HELPER_SHA
    retained_helper = payload["retained_qualified_v2_helper"]
    assert sha(retained_helper.encode()) == RETAINED_HELPER_SHA
    pre_diagnostic_helper = payload["pre_diagnostic_qualified_v2_helper"]
    assert sha(pre_diagnostic_helper.encode()) == PRE_DIAGNOSTIC_HELPER_SHA
    single_compiler_helper = payload["single_compiler_qualified_v2_helper"]
    assert sha(single_compiler_helper.encode()) == SINGLE_COMPILER_HELPER_SHA
    pre_installed_helper = payload["pre_installed_qualified_v2_helper"]
    assert sha(pre_installed_helper.encode()) == PRE_INSTALLED_HELPER_SHA
    pre_compatibility_helper = payload["pre_compatibility_qualified_v2_helper"]
    assert sha(pre_compatibility_helper.encode()) == PRE_COMPATIBILITY_HELPER_SHA
    reports = []
    with tempfile.TemporaryDirectory(prefix="hepta-retirement-qualification-") as temporary:
        # macOS's default /var TMPDIR is a symlink. The original build also
        # supplied a canonical private TMPDIR; no directory check is relaxed.
        root = Path(temporary).resolve(strict=True)
        fixture_tmp = root / "fixture_tmp"
        fixture_tmp.mkdir(mode=0o700)
        tempfile.tempdir = str(fixture_tmp)
        os.environ["TMPDIR"] = str(fixture_tmp)
        with tarfile.open(fileobj=io.BytesIO(archive_raw), mode="r:xz") as archive:
            for name, expected in INPUTS.items():
                member = archive.getmember(name)
                assert member.isfile() and 0 < member.size < 1 << 20
                raw = archive.extractfile(member).read()
                assert len(raw) == member.size and sha(raw) == expected
                path = root / name
                path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                path.write_bytes(raw)

        baseline = recovered_module(root, "recovered_original_retirement_controls")
        assert sha(baseline.OLD_START.encode()) == LEGACY_START_SHA
        assert baseline.PRIVATE_RAW == sources["directory"]
        # Preserve the original CLI entry as well as all test definitions.
        # Its report/log are the new run's original files, never a synthetic
        # replacement assembled from the candidate helper's results.
        original_run = subprocess.run(
            [sys.executable, "-c", BASELINE_FAILURE_OBSERVER,
             str(root / "inputs/test_retirement_v2.py")],
            cwd=root, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=90)
        original_report = json.loads((root / "inputs/OFFLINE_RETIREMENT_V2.json").read_bytes())
        original_log = (root / "inputs/OFFLINE_RETIREMENT_V2.log").read_bytes()
        assert sha(original_log) == original_report["log_sha256"]
        assert json.loads(original_run.stdout) == original_report
        assert original_report["methods_run"] == 27
        sys.stderr.write("recovered-original-v1-baseline\n" + original_log.decode())
        sys.stderr.write(original_run.stderr.decode())
        reports.append({"suite": "recovered-original-v1-baseline", "methods": 27,
                        "subtests": original_report["successful_subtests"],
                        "failures": original_report["failures"],
                        "errors": original_report["errors"], "skips": original_report["skips"],
                        "passed": original_run.returncode == 0 and original_report["all_passed"],
                        "wall_seconds": original_report["wall_seconds"],
                        "log_sha256": original_report["log_sha256"]})

        # All 27 original methods also execute against the candidate retirement
        # helper and its actual compiled status/read scripts. The OLD_START
        # fixture remains the exact historical b4 bytes, never a rewritten model.
        for version in (1, 2):
            module = recovered_module(root, "candidate_retirement_v" + str(version))
            original_fixture = module.Fixture
            # Two original race controls call HELPER directly, bypassing the
            # Fixture.retire convenience method. Bind those to the same subject.
            module.HELPER = payload["helper"]

            class CandidateFixture(original_fixture):
                def __init__(self):
                    super().__init__()
                    if version == 2:
                        self.query = current_query(self.query)

                def retire(self, query=None, hook=""):
                    code = module.PRIVATE + "\n" + payload["helper"] + "\n" + hook + module.ENTRY
                    return self.run(code, query or self.query)

                def observe(self, kind="status", extra=None, hook=""):
                    query = {key: self.query[key]
                             for key in ("job_id", "job_dir", "unit", "request_digest")}
                    query.update(extra or {})
                    if hook:
                        # Original fault controls insert a hook before the
                        # bound observation. The normal path uses the exact
                        # script emitted by the current Rust wrapper.
                        code = module.PRIVATE + "\n" + payload["helper"] + "\n"
                        code += "_RETIREMENT_OBSERVATION_KIND=" + repr(kind) + "\n" + hook + "\n"
                        code += payload["bound"] + "\n" + payload[kind]
                    else:
                        code = payload[kind + "_script"]
                    return self.run(code, query)

            module.Fixture = CandidateFixture
            # BOUND/CANCEL controls must be the actual current production
            # constants. They are unchanged from the recovered counterpart.
            assert module.constant(module.NEW, "BOUND_OBSERVATION_CODE") == payload["bound"]
            assert module.constant(module.NEW, "CANCEL_CODE") == payload["cancel"]
            run_suite("candidate-v" + str(version) + "-with-exact-legacy-start",
                      module.RetirementControls, module.Result, reports)
            assert reports[-1]["methods"] == 27

        original_fixture = baseline.Fixture

        class CurrentControls(unittest.TestCase):
            good = baseline.RetirementControls.good
            refused = baseline.RetirementControls.refused
            assert_no_backend = baseline.RetirementControls.assert_no_backend

            def setUp(self):
                self.f = original_fixture()
                self.addCleanup(self.f.cleanup)
                self.legacy_query = dict(self.f.query)
                self.query = current_query(self.f.query)

            def retire(self, query=None, hook=""):
                if hook:
                    code = baseline.PRIVATE + "\n" + payload["helper"] + "\n" + hook + baseline.ENTRY
                else:
                    code = payload["management_script"]
                return self.f.run(code, query or self.query)

            def observe(self, kind):
                query = {key: self.query[key]
                         for key in ("job_id", "job_dir", "unit", "request_digest")}
                return self.f.run(payload[kind + "_script"], query)

            def assert_fence_refusal(self, result, before):
                self.refused(result)
                self.assertIn("prior or uncertain job artifacts exist without request binding", result.stderr)
                self.assertEqual((self.f.job / "launch.json").read_bytes(), before)
                self.assertEqual({p.name for p in self.f.job.iterdir()}, {"launch.lock", "launch.json"})
                self.assert_no_backend()

            def test_existing_v1_current_read_and_same_identity_resync_keep_bytes_and_inode(self):
                first = self.good(self.f.retire())
                path = self.f.job / "launch.json"
                before, identity = path.read_bytes(), (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    self.assertEqual(value["schema"], "hepta.process-retire-unobserved-result.v1")
                    self.assertEqual(value["old_start_helper_sha256"], LEGACY_START_SHA)
                    self.assertEqual(value["authority_scope"], "current_fence_only")
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_new_v2_has_only_qualified_consumer_identities_and_blocks_both_exact_starts(self):
                value = self.good(self.retire())
                before = (self.f.job / "launch.json").read_bytes()
                fence = json.loads(before)
                self.assertEqual(fence["schema"], "hepta.remote-launch-retirement.v2")
                self.assertEqual(value["schema"], "hepta.process-retire-unobserved-result.v2")
                for key, expected in PROFILE.items():
                    self.assertEqual(fence[key], expected)
                    self.assertEqual(value[key], expected)
                self.assertNotIn("old_start_helper_sha256", fence)
                self.assertNotIn("historical_start_helper_sha256", fence)
                self.assertEqual(value["historical_execution_outcome"], "unknown")
                self.assert_fence_refusal(self.f.late_start(), before)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_existing_previous_v2_keeps_original_bytes_identity_and_consumer_tuple(self):
                previous_query = dict(self.query, **PREVIOUS_PROFILE)
                code = baseline.PRIVATE + "\n" + previous_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, previous_query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                identity = (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in PREVIOUS_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in PREVIOUS_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_current_management_refuses_new_previous_v2_and_mixed_consumer_tuples(self):
                variants = [dict(self.query, **PREVIOUS_PROFILE),
                            dict(self.query, **RETAINED_PROFILE),
                            dict(self.query, **PRE_DIAGNOSTIC_PROFILE),
                            dict(self.query, **dict(RETAINED_PROFILE,
                                qualified_current_start_helper_sha256=PREVIOUS_START_SHA))]
                for key in ("qualified_current_start_helper_sha256",
                            "qualified_current_start_closure_sha256"):
                    variants.append(dict(self.query, **{key: PREVIOUS_PROFILE[key]}))
                    variants.append(dict(self.query, **{key: PRE_DIAGNOSTIC_PROFILE[key]}))
                for query in variants:
                    with self.subTest(query=query):
                        self.refused(self.retire(query))
                        self.assertFalse(self.f.job.exists())

            def test_retained_transport_v2_keeps_original_bytes_identity_and_consumer_tuple(self):
                retained_query = dict(self.query, **RETAINED_PROFILE)
                code = baseline.PRIVATE + "\n" + retained_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, retained_query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                identity = (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in RETAINED_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in RETAINED_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.late_start(), before)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_pre_diagnostic_v2_keeps_original_bytes_identity_and_consumer_tuple(self):
                original_query = dict(self.query, **PRE_DIAGNOSTIC_PROFILE)
                code = baseline.PRIVATE + "\n" + pre_diagnostic_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, original_query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                identity = (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in PRE_DIAGNOSTIC_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in PRE_DIAGNOSTIC_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.late_start(), before)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_single_compiler_v2_requires_existing_fence_and_keeps_exact_identity(self):
                original_query = dict(self.query, **SINGLE_COMPILER_PROFILE)
                self.refused(self.retire(original_query))
                self.assertFalse(self.f.job.exists())
                code = baseline.PRIVATE + "\n" + single_compiler_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, original_query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                identity = (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in SINGLE_COMPILER_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in SINGLE_COMPILER_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.late_start(), before)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_pre_installed_v2_requires_existing_fence_and_keeps_exact_identity(self):
                original_query = dict(self.query, **PRE_INSTALLED_PROFILE)
                self.refused(self.retire(original_query))
                self.assertFalse(self.f.job.exists())
                code = baseline.PRIVATE + "\n" + pre_installed_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, original_query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                identity = (path.stat().st_dev, path.stat().st_ino)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in PRE_INSTALLED_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in PRE_INSTALLED_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual((path.stat().st_dev, path.stat().st_ino), identity)
                self.assert_fence_refusal(self.f.late_start(), before)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_current_compiled_terminal_setup_has_no_workload_effect_before_fence(self):
                self.good(self.retire())
                before = (self.f.job / "launch.json").read_bytes()
                query = dict(self.f.old_query)
                query["hia_worker_terminal"] = {}
                query["hia_worker_terminal_sources"] = {
                    key: sources[key] for key in ("protocol", "native", "capture", "terminal", "directory", "custody")}
                # Running the actual frozen closure under the audit hook proves
                # the refusal was reached without a fork, keeper, socket, or
                # workload-file write. Imports and definition-time allocations
                # are allowed; no alternate implementation is substituted.
                guard = '''import sys,os
sys.dont_write_bytecode=True
def retirement_no_workload_effect(event,args):
    if event in ("subprocess.Popen","os.fork","os.exec","os.posix_spawn","socket.__new__"):
        raise AssertionError("workload effect before fence: "+event)
    if event=="open":
        name,mode,flags=args
        if flags & (os.O_CREAT|os.O_TRUNC|os.O_WRONLY|os.O_RDWR):
            original_lock = str(name)=="launch.lock"
            if isinstance(name,int) and name==globals().get("lock_fd"):
                held=os.fstat(name)
                live=os.stat("launch.lock",follow_symlinks=False)
                original_lock=(held.st_dev,held.st_ino)==(live.st_dev,live.st_ino)
            if not original_lock:
                raise AssertionError("workload file write before fence: "+str(name))
sys.addaudithook(retirement_no_workload_effect)
'''
                result = self.f.run(guard + payload["start_script"], query)
                self.assert_fence_refusal(result, before)

            def test_wrong_qualification_refuses_before_creating_original_namespace(self):
                for key in PROFILE:
                    with self.subTest(key=key):
                        query = dict(self.query)
                        query[key] = "unknown"
                        self.refused(self.retire(query))
                        self.assertFalse(self.f.job.exists())
                for field in ("old_start_helper_sha256", "historical_start_helper_sha256", "extra"):
                    with self.subTest(field=field):
                        query = dict(self.query)
                        query[field] = LEGACY_START_SHA
                        self.refused(self.retire(query))
                        self.assertFalse(self.f.job.exists())

            def test_pre_compatibility_fence_keeps_exact_original_bytes_and_identity(self):
                query = dict(self.query, **PRE_COMPATIBILITY_PROFILE)
                code = baseline.PRIVATE + "\n" + pre_compatibility_helper + "\n" + baseline.ENTRY
                first = self.good(self.f.run(code, query))
                path = self.f.job / "launch.json"
                before = path.read_bytes()
                fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                          "st_size", "st_mtime_ns", "st_ctime_ns")
                identity = tuple(getattr(path.stat(), key) for key in fields)
                for kind in ("status", "read"):
                    value = self.good(self.observe(kind))
                    for key, expected in PRE_COMPATIBILITY_PROFILE.items():
                        self.assertEqual(value[key], expected)
                    self.assertFalse(value["retirement_publication_confirmed"])
                    self.assertFalse(value["historical_output_available"])
                reused = self.good(self.retire())
                self.assertEqual(reused["schema"], first["schema"])
                self.assertTrue(reused["reused_retirement"])
                self.assertTrue(reused["retirement_publication_confirmed"])
                self.assertEqual(reused["fence_sha256"], first["fence_sha256"])
                for key, expected in PRE_COMPATIBILITY_PROFILE.items():
                    self.assertEqual(reused[key], expected)
                self.assertEqual(path.read_bytes(), before)
                self.assertEqual(tuple(getattr(path.stat(), key) for key in fields), identity)
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

            def test_pre_compatibility_tuple_cannot_create_a_new_or_mixed_fence(self):
                variants = [dict(self.query, **PRE_COMPATIBILITY_PROFILE)]
                for key, replacement in (
                        ("qualified_current_start_helper_sha256", PREVIOUS_START_SHA),
                        ("qualified_current_start_closure_sha256", "f" * 64),
                        ("qualified_legacy_start_helper_sha256", CURRENT_START_SHA)):
                    variants.append(dict(self.query, **dict(PRE_COMPATIBILITY_PROFILE,
                                                             **{key: replacement})))
                for query in variants:
                    with self.subTest(query=query):
                        self.refused(self.retire(query))
                        self.assertFalse(self.f.job.exists())

            def test_current_start_wins_original_lock_management_cannot_erase_prior_artifacts(self):
                environment = dict(self.f.environment, RETIRE_TEST_SHIM_GATE=str(self.f.release))
                child = self.f.start(payload["start_script"], self.f.old_query, environment)
                baseline.wait_file(self.f.ready)
                before = (self.f.job / "request.json").read_bytes()
                self.refused(self.retire())
                self.assertEqual((self.f.job / "request.json").read_bytes(), before)
                self.assertFalse((self.f.job / "launch.json").exists())
                self.f.release.write_text("release fixture-only refusing shim")
                stdout, _ = child.communicate(timeout=6)
                self.assertNotEqual(child.returncode, 0)
                self.assertEqual(stdout, "")

            def test_retirement_wins_original_lock_current_start_waits_then_refuses(self):
                ready = self.f.root / "retirement-ready"
                release = self.f.root / "retirement-release"
                hook = '''
_original_open_lock=_retirement_open_lock
def hold_original_lock(create,exclusive):
    fd=_original_open_lock(create,exclusive)
    pathlib.Path(%r).write_text("original launch lock held")
    until=time.monotonic()+3
    while not pathlib.Path(%r).exists():
        if time.monotonic()>until:raise RuntimeError("fixture barrier expired")
        time.sleep(0.005)
    return fd
_retirement_open_lock=hold_original_lock
''' % (str(ready), str(release))
                code = baseline.PRIVATE + "\n" + payload["helper"] + "\n" + hook + baseline.ENTRY
                retire = self.f.start(code, self.query)
                baseline.wait_file(ready)
                start = self.f.start(payload["start_script"], self.f.old_query)
                time.sleep(0.08)
                self.assertIsNone(start.poll())
                self.assertFalse((self.f.job / "request.json").exists())
                self.assert_no_backend()
                release.write_text("release original retirement lock")
                output, error = retire.communicate(timeout=6)
                self.assertEqual(retire.returncode, 0, error)
                self.assertTrue(json.loads(output)["retirement_publication_confirmed"])
                before = (self.f.job / "launch.json").read_bytes()
                output, error = start.communicate(timeout=6)
                self.assert_fence_refusal(subprocess.CompletedProcess([], start.returncode, output, error), before)

            def test_current_no_fence_control_reaches_refusing_backend_and_is_not_silently_rejected(self):
                result = self.f.run(payload["start_script"], self.f.old_query)
                self.refused(result)
                self.assertTrue(self.f.ready.exists())
                self.assertTrue((self.f.job / "request.json").is_file())
                self.assertEqual(json.loads((self.f.job / "launch.json").read_bytes())["backend"], "launch_failed")

            def test_current_partial_fence_refuses_without_turning_crash_into_durable_ack(self):
                result = self.retire(hook='''
_original_write=os.write
def crash_after_create(fd,data):
    os._exit(91)
os.write=crash_after_create
''')
                self.refused(result)
                before = (self.f.job / "launch.json").read_bytes()
                self.assertEqual(before, b"")
                self.refused(self.observe("status"))
                self.refused(self.retire())
                self.assert_fence_refusal(self.f.run(payload["start_script"], self.f.old_query), before)

        run_suite("current-compiled-launcher-compatibility", CurrentControls,
                  baseline.Result, reports)
        result = {"schema": "hepta.retirement-real-controls-result.v2", "suites": reports,
                  "all_passed": all(row["passed"] and row["skips"] == 0 for row in reports),
                  "fixture_archive_sha256": ARCHIVE_SHA,
                  "legacy_start_sha256": LEGACY_START_SHA,
                  "current_start_sha256": CURRENT_START_SHA,
                  "current_closure_sha256": CLOSURE_SHA,
                  "helper_sha256": sha(payload["helper"].encode()),
                  "source_inputs": INPUTS,
                  "actual_provider_or_workload_dispatches": 0}
        print(json.dumps(result, sort_keys=True))
        return 0 if result["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
