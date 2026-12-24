#!/usr/bin/env python3
"""Root-owned generic original-worker close/replay regression.

Uses only the existing public deterministic CPU fixture and the actual worker
entry. No private model/configuration inputs, provider additions, model forwards,
parameter edits, network calls, service configuration, or Git writes. r1 observes
the original limitation; r2 requires the terminal-close repair. This source is
not an execution result. Keep generated host paths and raw logs in the test owner.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import time
import traceback

ORIGINAL_PACKAGE = {
    "worker.py": "10c09efcb24d65ce850ccbee61f3034262fa026ee5d19adab90bc9eda67049c0",
    "weight_runtime/__init__.py": "862d339000dbd89612c26972f2bad73fc2b3159a1db22e0146a5e4771a537ba1",
    "weight_runtime/analysis.py": "450f6ec1e3dab8c50a0cce38679c73690ecf3c37cdb1ae12f48c4e9b56638ff3",
    "weight_runtime/artifacts.py": "692469a22b9fe5ee72ad7f6cc1898aa0a9be3dfa27ae917472a73a991c449978",
    "weight_runtime/current100k.py": "e30e0a52d548b3b81da8af2ea797fc729194a24102df43c8a499fda85630fe44",
    "weight_runtime/errors.py": "cde878a11012eab19c706749433057e44ceaddc4c9984befabd39fdb6fec4a77",
    "weight_runtime/hooks.py": "630d23ddeb172e1e19a0e50db3f4e3e134534eb6bed5a3959e69ad56d4dfde7c",
    "weight_runtime/mechanism.py": "00e15a66851884e84e5c9825093252a9181ab05807a940266a93a38ec2db56fb",
    "weight_runtime/patches.py": "e2a9b31d986b3ca25531e5cef413e803e46b51f0efc64eb55c873ea54a20a1e2",
    "weight_runtime/providers.py": "b537d7d54950584e1ec39ea4a3e74fdad76fe253fe827a6d62a08e01249e62a8",
    "weight_runtime/qwen.py": "8bb10b307c19ff80269cad9db0a5b941d29793ea703dbbe8e06acb2db06e8ad0",
    "weight_runtime/session.py": "f50d5d47dee1421a5c2c4dad29f5275be85e94279574b711ae8c870006fd63ee",
    "weight_runtime/transport.py": "0fa4501b5436751412aa31edbc35fc9adab1ed99faacf2a9deb17fefff571146"
}
PACKAGE_SHA256 = {
    "r1": "969bf13fc6e388f6d0a2b9117e83972748a53fd7c81f2f981cbadde80c9216e1",
    "r2": "44a043003a93e85da426f03bbb6955bd0e6a6e008a6e44c8ce95728c28f6c622"
}
PATCHED_TRANSPORT_SHA256 = "60f4f1ef683254a16d8f34b0a174874ca6eb938ed5d932f8055deb717452ae37"
FIXTURE_SHA256 = "c0f8577e3f1eacf777b060bd9a4260865863422cf9182787284d63dc94e4ee96"
REQUEST_MS = 15000
FINISH_SECONDS = 5
WALL_SECONDS = {"r1": 90, "r2": 180}
EXPECTED_COUNTS = {"r1": {"processes": 2, "requests": 9},
                   "r2": {"processes": 7, "requests": 28}}
MAX_STREAM = 1048576


def need(condition, message):
    if not condition:
        raise AssertionError(message)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("utf-8")


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return sha(canonical(value))


def pin(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}


def create(path, raw):
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def publish(path, value):
    create(path, canonical(value) + b"\n")


def request(identifier, operation, params=None):
    return {"id": identifier, "op": operation, "params": {} if params is None else params}


def package_pins(root, revision):
    expected = dict(ORIGINAL_PACKAGE)
    if revision == "r2":
        expected["weight_runtime/transport.py"] = PATCHED_TRANSPORT_SHA256
    module_root = root / "weight_runtime"
    need(module_root.is_dir() and not module_root.is_symlink(), "plain module directory")
    actual = set()
    for path in module_root.iterdir():
        need(path.is_file() and not path.is_symlink(), "clean source-only module directory")
        actual.add("weight_runtime/" + path.name)
    need(actual == set(expected) - {"worker.py"}, "exact original public module namespace")
    found = {}
    for name, expected_sha in expected.items():
        path = root / name
        need(path.is_file() and not path.is_symlink() and path.stat().st_size <= 1048576,
             "bounded plain source: " + name)
        raw = path.read_bytes()
        need(sha(raw) == expected_sha, "frozen public source identity: " + name)
        found[name] = pin(raw)
    need(digest({name: value["sha256"] for name, value in found.items()}) == PACKAGE_SHA256[revision],
         "exact public package identity")
    return found


def ledger_snapshot(root):
    directory = root / "artifacts" / "requests"
    return {path.name: path.read_bytes() for path in sorted(directory.iterdir())}


def counts(ledger, pending, done):
    need(sum(name.endswith(".pending.json") for name in ledger) == pending
         and sum(name.endswith(".done.json") for name in ledger) == done,
         "complete retained ledger counts")


class Worker:
    def __init__(self, run, phase, session):
        self.run, self.phase = run, phase
        self.finished = False
        self.process = None
        self.buffer = bytearray()
        self.stdout_bytes = 0
        self.requests = 0
        self.folder = run.output / "workers" / phase
        self.folder.mkdir(parents=True, mode=0o700)
        self.stdout_log = (self.folder / "stdout.bin").open("xb")
        self.stderr_log = (self.folder / "stderr.bin").open("xb")
        self.argv = [sys.executable, "-E", "-B", "-u", str(run.worker_root / "worker.py"),
                     "--stdio", "--session-id", session, "--max-request-ms", str(REQUEST_MS),
                     "--expected-worker-sha256", ORIGINAL_PACKAGE["worker.py"],
                     "--expected-package-sha256", PACKAGE_SHA256[run.revision]]
        environment = dict(os.environ)
        environment.update({name: "1" for name in
                            ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS", "GOTO_NUM_THREADS")})
        environment.update(CUDA_VISIBLE_DEVICES="", HIP_VISIBLE_DEVICES="",
                           HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1")
        publish(self.folder / "LAUNCH.json",
                {"phase": phase, "argv": self.argv, "worker_entry_unmodified": True,
                 "transport_revision": run.revision,
                 "no_service_or_owner_replacement": True})
        try:
            need(len(run.workers) < EXPECTED_COUNTS[run.revision]["processes"], "fixed process bound")
            self.process = subprocess.Popen(self.argv, cwd=run.output, env=environment,
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                            stderr=self.stderr_log, bufsize=0, start_new_session=False)
            os.set_blocking(self.process.stdin.fileno(), False)
            os.set_blocking(self.process.stdout.fileno(), False)
            run.workers.append(self)
        except BaseException:
            self.abort()
            raise

    def _receive(self, deadline):
        remaining = deadline - time.monotonic()
        need(remaining > 0, "response deadline")
        ready, _, _ = select.select([self.process.stdout], [], [], remaining)
        need(bool(ready), "response deadline")
        data = os.read(self.process.stdout.fileno(), 65536)
        if data:
            self.stdout_bytes += len(data)
            need(self.stdout_bytes <= MAX_STREAM, "stdout bound")
            self.stdout_log.write(data)
            self.stdout_log.flush()
            self.buffer.extend(data)
        return data

    def call(self, message, *, expected_error=None, replay=None):
        need(not self.finished and self.process is not None, "live test worker")
        need(len(self.run.calls) < EXPECTED_COUNTS[self.run.revision]["requests"], "fixed request bound")
        index = len(self.run.calls) + 1
        frame = canonical(message) + b"\n"
        need(len(frame) < 65536, "small frozen generic request")
        create(self.run.output / "calls" / ("%02d.request.jsonl" % index), frame)
        deadline = min(self.run.deadline, time.monotonic() + REQUEST_MS / 1000 + 2)
        sent = 0
        while sent < len(frame):
            left = deadline - time.monotonic()
            need(left > 0, "request write deadline")
            _, writable, _ = select.select([], [self.process.stdin], [], left)
            need(bool(writable), "request write deadline")
            try:
                sent += os.write(self.process.stdin.fileno(), frame[sent:])
            except BlockingIOError:
                continue
        while b"\n" not in self.buffer:
            need(bool(self._receive(deadline)), "worker EOF before complete response")
        end = self.buffer.index(b"\n") + 1
        raw = bytes(self.buffer[:end])
        del self.buffer[:end]
        create(self.run.output / "calls" / ("%02d.response.jsonl" % index), raw)
        response = json.loads(raw)
        need(canonical(response) + b"\n" == raw and response.get("id") == message["id"],
             "actual canonical response identity")
        if replay is not None:
            need(raw == replay, "historical response exact byte replay")
        if expected_error is None:
            need(response.get("ok") is True, "expected success: " + repr(response))
            cost = response["result"]["cost"]
            need(cost["forward_examples_total"] == 0 and cost["patch_candidates_total"] == 0,
                 "no forward or parameter edit")
        else:
            need(response.get("ok") is False and response["error"]["code"] == expected_error,
                 "expected " + expected_error + ": " + repr(response))
        self.requests += 1
        self.run.calls.append({"phase": self.phase, "id": message["id"], "op": message["op"],
                               "expected_error": expected_error, "exact_replay": replay is not None,
                               "request": pin(frame), "response": pin(raw)})
        return raw, response

    def finish(self, *, eof=False):
        need(not self.finished and self.process is not None, "one actual worker termination")
        if eof:
            self.process.stdin.close()
        # In close phases stdin stays open here. EOF cannot mask a cached-close
        # bug: the worker must actually terminate after that JSON close response.
        code = self.process.wait(timeout=min(FINISH_SECONDS, max(0.01, self.run.deadline - time.monotonic())))
        need(code == 0, "normal worker exit")
        deadline = min(self.run.deadline, time.monotonic() + FINISH_SECONDS)
        while self._receive(deadline):
            pass
        need(not self.buffer, "no unsolicited or trailing protocol bytes")
        if not self.process.stdin.closed:
            self.process.stdin.close()
        self.process.stdout.close()
        self.stdout_log.close()
        self.stderr_log.close()
        stderr = (self.folder / "stderr.bin").read_bytes()
        need(len(stderr) <= MAX_STREAM, "stderr bound")
        publish(self.folder / "TERMINAL.json",
                {"exit_code": code, "requests": self.requests, "stdin_EOF_requested": eof,
                 "termination_observed_with_stdin_open": not eof,
                 "stdout": pin((self.folder / "stdout.bin").read_bytes()), "stderr": pin(stderr)})
        self.finished = True

    def abort(self):
        if self.finished:
            return
        try:
            if self.process is not None:
                if self.process.poll() is None:
                    try:
                        self.process.kill()
                    except ProcessLookupError:
                        pass
                self.process.wait(timeout=FINISH_SECONDS)
                try:
                    while self._receive(time.monotonic() + FINISH_SECONDS):
                        pass
                except BaseException:
                    pass
                for stream in (self.process.stdin, self.process.stdout):
                    if stream is not None and not stream.closed:
                        stream.close()
        finally:
            self.stdout_log.close()
            self.stderr_log.close()
            self.finished = True

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if not self.finished:
            self.abort()


class Run:
    def __init__(self, worker_root, output, revision, factory):
        self.worker_root, self.output, self.revision, self.factory = worker_root, output, revision, factory
        self.deadline = time.monotonic() + WALL_SECONDS[revision]
        self.workers, self.calls, self.checks = [], [], []

    def case(self, name, *, alias=False):
        root = self.output / "cases" / name
        root.mkdir(parents=True, mode=0o700)
        params = self.factory(root)
        params.update(cpu_threads=1, limits={"max_forward_examples": 1, "max_patch_candidates": 1})
        if alias:
            params["provider"] = "torch_fixture"
        need(params["provider"] in ("torch_sequential", "torch_fixture"), "existing public fixture only")
        return root, params

    def check(self, name, condition=True):
        need(condition, name)
        self.checks.append(name)

    def baseline(self):
        root, params = self.case("baseline")
        opened, inspected, closed = request("open", "open", params), request("inspect", "inspect"), request("close", "close")
        with Worker(self, "A", "generic-baseline") as worker:
            open_raw, _ = worker.call(opened)
            inspect_raw, _ = worker.call(inspected)
            close_raw, _ = worker.call(closed)
            worker.finish()
        with Worker(self, "B", "generic-baseline") as worker:
            worker.call(opened, replay=open_raw)
            worker.call(inspected, replay=inspect_raw)
            worker.call(request("fresh-inspect-after-close", "inspect"))
            worker.call(closed, replay=close_raw)
            worker.call(request("fresh-inspect-after-cached-close", "inspect"))
            worker.call(request("final-close", "close"))
            worker.finish()
        counts(ledger_snapshot(root), 6, 6)
        self.check("original_close_replay_reopens_and_cached_close_does_not_end_live_session")

    def completed_close(self):
        root, params = self.case("closed")
        opened, inspected, closed = request("open", "open", params), request("inspect", "inspect"), request("close", "close")
        with Worker(self, "A", "generic-closed") as worker:
            open_raw, _ = worker.call(opened)
            inspect_raw, _ = worker.call(inspected)
            close_raw, _ = worker.call(closed)
            worker.finish()
        before = ledger_snapshot(root)
        # This file was created by the public test fixture. Withholding it after
        # close makes a reload fail; original production inputs are never used.
        weights = Path(params["model"]["weights_path"])
        original = weights.read_bytes()
        withheld = weights.with_name("fixture.withheld")
        weights.rename(withheld)
        publish(root / "WITHHELD_PUBLIC_FIXTURE.json",
                {"original": str(weights), "retained": str(withheld), **pin(original),
                 "engineering_test_fixture_only": True})
        with Worker(self, "B", "generic-closed") as worker:
            worker.call(opened, replay=open_raw)
            worker.call(inspected, replay=inspect_raw)
            worker.call(request("fresh-inspect", "inspect"), expected_error="SESSION_CLOSED")
            worker.call(request("fresh-query", "query"), expected_error="SESSION_CLOSED")
            worker.call(request("fresh-patch", "patch"), expected_error="SESSION_CLOSED")
            worker.call(request("fresh-open", "open", params), expected_error="SESSION_CLOSED")
            worker.call(request("inspect", "inspect", {"limit": 1}), expected_error="IDEMPOTENCY_CONFLICT")
            worker.call(closed, replay=close_raw)
            worker.finish()
        counts(before, 3, 3)
        self.check("closed_replay_needs_no_model_file_and_cached_close_exits_before_stdin_EOF",
                   ledger_snapshot(root) == before and withheld.read_bytes() == original)

    def pending_control(self):
        root, params = self.case("pending", alias=True)
        opened, inspected = request("open", "open", params), request("inspect", "inspect")
        with Worker(self, "C", "generic-pending") as worker:
            open_raw, _ = worker.call(opened)
            worker.call(inspected)
            worker.finish(eof=True)
        ledger = root / "artifacts" / "requests"
        template_path = ledger / (digest("inspect") + ".pending.json")
        template_raw = template_path.read_bytes()
        template = json.loads(template_raw)
        unresolved = request("unresolved", "inspect")
        fixture = {**template, "request": unresolved, "request_sha256": digest(unresolved)}
        pending_path = ledger / (digest("unresolved") + ".pending.json")
        pending_raw = canonical(fixture) + b"\n"
        publish(root / "PENDING_CONTROL.json",
                {"engineering_fixture_not_physical_crash": True, "no_fake_completion": True,
                 "request_not_previously_executed": True,
                 "timestamp_copied_from_template_not_execution_time": True,
                 "template": pin(template_raw), "pending": pin(pending_raw)})
        create(pending_path, pending_raw)
        conflict = request("unresolved", "inspect", {"limit": 1})
        closed = request("close-pending", "close")
        with Worker(self, "D", "generic-pending") as worker:
            worker.call(opened, replay=open_raw)
            worker.call(unresolved, expected_error="UNKNOWN_OPERATION_STATE")
            worker.call(conflict, expected_error="IDEMPOTENCY_CONFLICT")
            worker.call(request("blocked-patch", "patch"), expected_error="UNKNOWN_OPERATION_STATE")
            worker.call(request("read-pending", "inspect"))
            close_raw, _ = worker.call(closed)
            worker.finish()
        before = ledger_snapshot(root)
        weights = Path(params["model"]["weights_path"])
        weights.rename(weights.with_name("fixture.withheld"))
        with Worker(self, "E", "generic-pending") as worker:
            worker.call(opened, replay=open_raw)
            worker.call(unresolved, expected_error="UNKNOWN_OPERATION_STATE")
            worker.call(conflict, expected_error="IDEMPOTENCY_CONFLICT")
            worker.call(request("blocked-query", "query"), expected_error="SESSION_CLOSED")
            worker.call(request("blocked-open", "open", params), expected_error="SESSION_CLOSED")
            worker.call(closed, replay=close_raw)
            worker.finish()
        counts(before, 5, 4)
        self.check("pending_unknown_precedes_close_without_fake_completion",
                   ledger_snapshot(root) == before and pending_path.read_bytes() == pending_raw
                   and not pending_path.with_name(pending_path.name.replace(".pending.json", ".done.json")).exists())

    def invalid_close_control(self):
        root, params = self.case("invalid-close")
        opened, closed = request("open", "open", params), request("close", "close")
        with Worker(self, "F", "generic-invalid-close") as worker:
            worker.call(opened)
            worker.call(closed)
            worker.finish()
        path = root / "artifacts" / "requests" / (digest("close") + ".done.json")
        original = path.read_bytes()
        create(root / "ORIGINAL_CLOSE_DONE.json", original)
        malformed = json.loads(original)
        malformed["response"]["result"]["session_id"] = "different-test-session"
        malformed_raw = canonical(malformed) + b"\n"
        with path.open("wb") as stream:
            stream.write(malformed_raw)
            stream.flush()
            os.fsync(stream.fileno())
        publish(root / "MALFORMED_CLOSE_CONTROL.json",
                {"engineering_fixture_only": True, "changed_field": "response.result.session_id",
                 "original": pin(original), "malformed": pin(malformed_raw)})
        before = ledger_snapshot(root)
        with Worker(self, "G", "generic-invalid-close") as worker:
            worker.call(opened, expected_error="INVALID_LEDGER")
            worker.finish()
        counts(before, 2, 2)
        self.check("malformed_close_admission_fails_closed_without_new_request_records",
                   ledger_snapshot(root) == before)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker-root", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--revision", choices=("r1", "r2"), required=True)
    args = parser.parse_args()
    output = run = None
    started = time.monotonic()
    result = {"schema": "hepta.weight.generic-close-regression.v1", "status": "FAILED",
              "complete": False, "exit_code": 1, "model_forward_calls": 0, "parameter_edits": 0,
              "private_model_inputs": False, "production_adoption": False,
              "physical_mid_operation_crash_tested": False, "MCP_or_original_owner_qualified": False,
              "durable_close_qualified": False}
    try:
        need(sys.platform.startswith("linux"), "Linux stdio regression")
        need(sys.dont_write_bytecode, "launch the regression with -B; keep the source namespace clean")
        need(args.worker_root.is_absolute() and args.worker_root.resolve() == args.worker_root,
             "canonical original public worker root")
        need(args.output_root.is_absolute() and args.output_root.resolve() == args.output_root
             and not args.output_root.exists() and args.output_root.parent.is_dir(),
             "fresh canonical output below an existing directory")
        need(not args.output_root.is_relative_to(args.worker_root), "test output outside source tree")
        sources = package_pins(args.worker_root, args.revision)
        fixture_path = args.worker_root / "tests" / "fixtures.py"
        need(fixture_path.is_file() and not fixture_path.is_symlink(), "original public fixture source")
        fixture_raw = fixture_path.read_bytes()
        need(sha(fixture_raw) == FIXTURE_SHA256, "exact existing public fixture")
        output = args.output_root
        output.mkdir(mode=0o700)
        publish(output / "SOURCE_BINDINGS.json",
                {"worker_root": str(args.worker_root), "revision": args.revision,
                 "package_sha256": PACKAGE_SHA256[args.revision], "files": sources,
                 "fixture": pin(fixture_raw), "runner": pin(Path(__file__).read_bytes()),
                 "python": {"executable": sys.executable, "version": sys.version},
                 "fixed_counts": EXPECTED_COUNTS[args.revision], "wall_seconds": WALL_SECONDS[args.revision],
                 "outer_owner_hard_timeout_required": True})
        sys.path.insert(0, str(args.worker_root))
        sys.path.insert(0, str(fixture_path.parent))
        import fixtures
        need(Path(fixtures.__file__).resolve() == fixture_path, "actual fixture import origin")
        run = Run(args.worker_root, output, args.revision, fixtures.fixture)
        if args.revision == "r1":
            run.baseline()
        else:
            run.completed_close()
            run.pending_control()
            run.invalid_close_control()
        need(len(run.workers) == EXPECTED_COUNTS[args.revision]["processes"]
             and len(run.calls) == EXPECTED_COUNTS[args.revision]["requests"]
             and all(worker.finished for worker in run.workers), "exact complete calls and processes")
        need(package_pins(args.worker_root, args.revision) == sources
             and fixture_path.read_bytes() == fixture_raw, "public source postcheck")
        need(time.monotonic() - started < WALL_SECONDS[args.revision], "whole regression wall budget")
        result.update(status=("BASELINE_CLOSE_REPLAY_LIMITATION_OBSERVED" if args.revision == "r1"
                              else "COMPLETED_CLOSE_REGRESSION_PASSED"),
                      complete=True, exit_code=0, revision=args.revision,
                      durable_close_qualified=args.revision == "r2",
                      checks=run.checks, calls=run.calls, processes=len(run.workers),
                      retained_failure_or_control_evidence=str(output))
    except BaseException as exc:
        result["error"] = {"type": type(exc).__name__, "message": str(exc),
                           "traceback": traceback.format_exc()[-12000:]}
    finally:
        if run is not None:
            for worker in run.workers:
                if not worker.finished:
                    try:
                        worker.abort()
                    except BaseException as exc:
                        result.update(status="FAILED_CLEANUP", complete=False, exit_code=1,
                                      durable_close_qualified=False, cleanup_error=str(exc))
            result.setdefault("calls", run.calls)
            result.setdefault("checks", run.checks)
        result["wall_seconds"] = time.monotonic() - started
        if result["wall_seconds"] >= WALL_SECONDS[args.revision]:
            result.update(status="FAILED_WALL_BUDGET", complete=False, exit_code=1, durable_close_qualified=False)
        if not (result["exit_code"] == 0 and result["complete"] is True):
            result["durable_close_qualified"] = False
        try:
            if output is not None:
                publish(output / "RESULT.json", result)
            print(json.dumps({"status": result["status"], "complete": result["complete"],
                              "exit_code": result["exit_code"], "durable_close_qualified": result["durable_close_qualified"],
                              "result_path": str(output / "RESULT.json") if output is not None else None},
                             sort_keys=True), flush=True)
        except BaseException as exc:
            result.update(status="PUBLICATION_FAILED", complete=False, exit_code=1, durable_close_qualified=False)
            print(json.dumps({"status": result["status"], "complete": False, "exit_code": 1,
                              "durable_close_qualified": False, "error": str(exc),
                              "existing_RESULT_must_not_override_outer_failure": True}, sort_keys=True), flush=True)
    return result["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
