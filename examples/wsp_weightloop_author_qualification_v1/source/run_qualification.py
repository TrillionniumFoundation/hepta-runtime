# Copyright 2026 Muvon Un Limited
# SPDX-License-Identifier: Apache-2.0
"""One reviewed author test suite and demo; profile calls without altering upstream."""
from __future__ import annotations
import argparse
import collections
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import resource
import runpy
import sys
import time
import traceback
import unittest

SOURCE = Path(__file__).resolve().parent
AUTHOR = SOURCE / "author"
BASE = SOURCE.parent
ATTEMPT = BASE / "attempt_v1"
COUNTERS = {"tests": collections.Counter(), "demo": collections.Counter()}
FIT_REPORTS = {"tests": [], "demo": []}
PHASE = "preflight"
TEST_RECORDS = []
START = time.monotonic()

def digest(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()

def write_json(name, value):
    raw = (json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    if len(raw) > 1024 * 1024:
        raise ValueError("receipt exceeds fixed cap")
    path = ATTEMPT / name
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(ATTEMPT, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def event(value):
    raw = (json.dumps(value, sort_keys=True, allow_nan=False) + "\n").encode()
    with (ATTEMPT / "EVENTS.jsonl").open("ab", buffering=0) as f:
        f.write(raw)
        os.fsync(f.fileno())

def difference(after, before):
    return {key: after.get(key, 0) - before.get(key, 0)
            for key in sorted(set(after) | set(before))}

def progress():
    return {"phase": PHASE, "wall_seconds": time.monotonic()-START,
            "counters": {k: dict(v) for k, v in COUNTERS.items()},
            "tests_finished": len(TEST_RECORDS)}

class AuditResult(unittest.TextTestResult):
    def startTest(self, test):
        super().startTest(test)
        self._began = time.monotonic()
        self._before = dict(COUNTERS["tests"])
        self._outcomes = []
        event({"event":"test_start","test":test.id()})
    def addSuccess(self, test):
        self._outcomes.append("PASS")
        super().addSuccess(test)
    def addError(self, test, err):
        self._outcomes.append("ERROR")
        super().addError(test, err)
    def addFailure(self, test, err):
        self._outcomes.append("FAIL")
        super().addFailure(test, err)
    def addSkip(self, test, reason):
        self._outcomes.append("SKIP")
        super().addSkip(test, reason)
    def addExpectedFailure(self, test, err):
        self._outcomes.append("EXPECTED_FAILURE")
        super().addExpectedFailure(test, err)
    def addUnexpectedSuccess(self, test):
        self._outcomes.append("UNEXPECTED_SUCCESS")
        super().addUnexpectedSuccess(test)
    def addSubTest(self, test, subtest, err):
        if err is not None:
            self._outcomes.append("SUBTEST_FAILURE")
        super().addSubTest(test, subtest, err)
    def stopTest(self, test):
        row = {"test":test.id(), "outcomes":list(self._outcomes),
               "wall_seconds":time.monotonic()-self._began,
               "calls":difference(dict(COUNTERS["tests"]), self._before)}
        TEST_RECORDS.append(row)
        event({"event":"test_end", **row})
        super().stopTest(test)

def main():
    global PHASE
    ap = argparse.ArgumentParser()
    ap.add_argument("--protocol-sha", required=True)
    args = ap.parse_args()
    protocol_raw = (SOURCE/"PROTOCOL.json").read_bytes()
    if hashlib.sha256(protocol_raw).hexdigest() != args.protocol_sha:
        raise ValueError("protocol identity mismatch")
    protocol = json.loads(protocol_raw)
    if not (ATTEMPT/"CLAIM.json").is_file():
        raise ValueError("missing exclusive outer claim")
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    resource.setrlimit(resource.RLIMIT_AS, (512*1024*1024, 512*1024*1024))
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    if sys.version_info[:3] != (3,12,16):
        raise ValueError("Python version mismatch")
    # Environment is sealed by the supervisor before this interpreter starts.
    for name in protocol["thread_environment"]:
        if os.environ.get(name) != "1":
            raise ValueError("thread environment mismatch: "+name)
    sys.path.insert(0, str(AUTHOR))
    import numpy as np
    import scipy
    import scipy.optimize as optimize
    if np.__version__ != "2.3.5" or scipy.__version__ != "1.17.0":
        raise ValueError("numerical dependency version mismatch")
    import weightloop
    profile = {
        "python":sys.version, "executable":sys.executable,
        "python_image_sha256":digest(sys.executable),
        "numpy":np.__version__, "scipy":scipy.__version__,
        "weightloop_module_version":weightloop.__version__,
        "weightloop_pyproject_version":"0.1.1",
        "platform":platform.platform(), "machine":platform.machine(),
        "libc":list(platform.libc_ver()), "affinity":sorted(os.sched_getaffinity(0)),
        "rlimit_as":list(resource.getrlimit(resource.RLIMIT_AS)),
        "rlimit_cpu":list(resource.getrlimit(resource.RLIMIT_CPU)),
        "thread_environment":{k:os.environ[k] for k in protocol["thread_environment"]},
        "module_sources":[{"name":m.__name__,"path":m.__file__,"sha256":digest(m.__file__)}
                          for m in (np, scipy, optimize, weightloop)]
    }
    images = set()
    for line in Path("/proc/self/maps").read_text().splitlines():
        parts = line.split(None, 5)
        if len(parts)==6 and parts[5].startswith("/") and ".so" in parts[5]:
            p = Path(parts[5])
            if p.is_file():
                images.add(str(p))
    profile["loaded_shared_images"] = [
        {"path":p,"bytes":Path(p).stat().st_size,"sha256":digest(p)}
        for p in sorted(images)]
    write_json("DEPENDENCY_PROFILE.json", profile)
    numpy_codes = {}
    for name in ("solve", "lstsq", "qr"):
        function = getattr(np.linalg, name)
        original = getattr(function, "__wrapped__", function)
        code = getattr(original, "__code__", None)
        if code is None:
            raise ValueError("cannot observe numpy "+name+" without modifying it")
        numpy_codes[code] = "numpy_linalg_"+name
    minimize_code = optimize.minimize.__code__
    author_names = {str((AUTHOR/p).resolve()):p for p in protocol["executed_author_python"]}
    static_path = str((AUTHOR/"programs/static_reference.py").resolve())
    def profiler(frame, kind, arg):
        if PHASE not in COUNTERS:
            return
        counter = COUNTERS[PHASE]
        code = frame.f_code
        if kind == "call":
            if code in numpy_codes:
                counter[numpy_codes[code]] += 1
            if code is minimize_code:
                counter["scipy_minimize_calls"] += 1
            path = author_names.get(code.co_filename)
            if path is not None:
                name = code.co_name
                if name in ("propose", "predict", "_ridge_step", "choose_update", "fit"):
                    counter[path+"::"+name] += 1
                if name == "_ridge_step":
                    counter["ridge_step_calls"] += 1
                    if frame.f_locals.get("trust") == "l2":
                        counter["central_difference_activation_evaluations"] += 64
                if code.co_filename == static_path and name == "fun":
                    counter["static_objective_evaluations"] += 1
        elif kind == "return" and code.co_filename == static_path and code.co_name == "fit":
            if isinstance(arg, tuple) and len(arg)==2 and isinstance(arg[1], dict):
                report = json.loads(json.dumps(arg[1], allow_nan=False))
                FIT_REPORTS[PHASE].append(report)
                cost = report["cost"]
                if report["status"] == "analytic":
                    counter["reported_analytic_linear_solves"] += cost["linear_solves"]
                elif report["optimizer"] == "adam":
                    counter["reported_adam_steps"] += cost["optimizer_steps"]
                else:
                    counter["reported_lbfgs_steps"] += cost["optimizer_steps"]
                counter["reported_objective_evaluations"] += cost["objective_evaluations"]
    PHASE = "tests"
    sys.setprofile(profiler)
    try:
        loader = unittest.TestLoader()
        suite = unittest.TestSuite()
        for name, relative in (("author_test_core","tests/test_core.py"),
                               ("author_test_static","tests/test_static_reference.py")):
            spec = importlib.util.spec_from_file_location(name, AUTHOR/relative)
            module = importlib.util.module_from_spec(spec)
            sys.modules[name] = module
            spec.loader.exec_module(module)
            suite.addTests(loader.loadTestsFromModule(module))
        if suite.countTestCases() != 18:
            raise ValueError("test matrix changed")
        result = unittest.TextTestRunner(verbosity=2, resultclass=AuditResult,
                                        stream=sys.stderr).run(suite)
        tests_ok = (result.wasSuccessful() and result.testsRun==18
                    and not result.skipped and not result.expectedFailures
                    and not result.unexpectedSuccesses)
        write_json("TEST_RESULTS.json", {
            "status":"PASS" if tests_ok else "FAIL", "testsRun":result.testsRun,
            "failures":len(result.failures), "errors":len(result.errors),
            "skipped":len(result.skipped), "expectedFailures":len(result.expectedFailures),
            "unexpectedSuccesses":len(result.unexpectedSuccesses),
            "records":TEST_RECORDS, "calls":dict(COUNTERS["tests"]),
            "fit_reports":FIT_REPORTS["tests"],
            "counter_semantics":protocol["counter_semantics"]})
        if not tests_ok:
            raise RuntimeError("author test matrix did not pass without skips; demo not run")
        if COUNTERS["tests"]["numpy_linalg_solve"] > 146:
            raise RuntimeError("test solve budget exceeded")
        if COUNTERS["tests"]["reported_adam_steps"] != 80:
            raise RuntimeError("static Adam work does not match fixed test")
        PHASE = "demo"
        event({"event":"demo_start","seed":17})
        old_argv = sys.argv[:]
        try:
            sys.argv = [str(AUTHOR/"examples/feedback_demo.py"),
                        "--output", str(ATTEMPT/"demo")]
            runpy.run_path(str(AUTHOR/"examples/feedback_demo.py"), run_name="__main__")
        finally:
            sys.argv = old_argv
        report = json.loads((ATTEMPT/"demo/report.json").read_text())
        calls = dict(COUNTERS["demo"])
        if not 36 <= calls.get("weightloop/functional.py::propose",0) <= 37:
            raise RuntimeError("demo proposal budget mismatch")
        if not 54 <= calls.get("ridge_step_calls",0) <= 56:
            raise RuntimeError("demo ridge budget mismatch")
        if calls.get("numpy_linalg_solve",0) != calls["ridge_step_calls"]:
            raise RuntimeError("demo observed solve/ridge discrepancy")
        if calls.get("scipy_minimize_calls",0) or calls.get("reported_adam_steps",0):
            raise RuntimeError("unexpected optimizer in fixed demo")
        if report["feedback_count"]!=75 or report["query_count"]!=150:
            raise RuntimeError("demo split changed")
        if report["llm_calls"]!=0 or report["backpropagation_steps"]!=0:
            raise RuntimeError("demo algorithm changed")
        if report["native_reload_max_error"]!=0.0:
            raise RuntimeError("author demo reload equality failed")
        write_json("DEMO_RESULTS.json", {"status":"PASS_MECHANICS_ONLY",
                   "calls":calls, "report":report,
                   "counter_semantics":protocol["counter_semantics"]})
        event({"event":"demo_end","calls":calls,"status":"PASS_MECHANICS_ONLY"})
    finally:
        sys.setprofile(None)
    PHASE = "complete"
    write_json("RESULTS.json", {
        "status":"PASS_AUTHOR_TESTS_AND_SYNTHETIC_DEMO",
        "scope":"Author software qualification only; no scientific predictor replication or Hepta candidate",
        "tests":18, "skipped":0, "demo_seed":17,
        "counters":{k:dict(v) for k,v in COUNTERS.items()},
        "wall_seconds":time.monotonic()-START,
        "cpu_seconds":time.process_time(),
        "maxrss_platform_units":resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        "host_calls":0,"model_downloads":0,"llm_calls":0,"hepta_model_calls":0,
        "ref_updates":0})

if __name__ == "__main__":
    try:
        main()
    except BaseException as exc:
        sys.setprofile(None)
        failure = {"status":"FAILED_PRESERVED_NO_RETRY","error":repr(exc),
                   "traceback":traceback.format_exc(), **progress()}
        try:
            write_json("FAILURE.json", failure)
        except BaseException as write_error:
            print("FAILURE_RECEIPT_WRITE_ERROR "+repr(write_error), file=sys.stderr, flush=True)
        traceback.print_exc()
        raise SystemExit(1)
