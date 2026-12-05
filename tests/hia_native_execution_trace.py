#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain and admit the original detached-strace native execution topology.

This is an external observer. It never constructs a HIA product, changes a
native deadline, or turns execution evidence into whole-stack qualification.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from hashlib import sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import sys
import time


SCHEMA = "hepta.runtime.native-execution-observation.v1"
ENVIRONMENT = {"PATH": "", "LANG": "C", "LC_ALL": "C", "TZ": "UTC"}
TRACE_OPTIONS = ["/usr/bin/strace", "-D", "-f", "--seccomp-bpf", "-e", "trace=execve,execveat"]


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_uid, value.st_nlink,
            value.st_size, value.st_mtime_ns, value.st_ctime_ns)


@contextmanager
def ordinary_stream(path):
    path = Path(path).absolute()
    require(not any(item.is_symlink() for item in (path, *path.parents)),
            "native execution evidence cannot contain symlinks")
    before = path.stat(follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "native execution evidence must be an ordinary single-link file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        # fdopen can raise from a Python audit hook before taking ownership.
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            require(identity(os.fstat(descriptor)) == identity(before),
                    "native execution evidence changed while opening")
            yield stream
            require(identity(os.fstat(descriptor)) == identity(before)
                    == identity(path.stat(follow_symlinks=False)),
                    "native execution evidence changed while reading")
    finally:
        os.close(descriptor)


def pin(path):
    value, extent = sha256(), 0
    with ordinary_stream(path) as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
            extent += len(block)
    return {"bytes": extent, "sha256": value.hexdigest()}


def read_json(path):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate native execution receipt key")
            result[key] = value
        return result

    def invalid(value):
        raise RuntimeError("non-JSON native execution receipt number: " + value)

    with ordinary_stream(path) as stream:
        return json.load(stream, object_pairs_hook=unique, parse_constant=invalid)


def privilege_helper():
    path = Path(__file__).with_name("fixtures") / "hia_native_trace_privileges.py"
    spec = importlib.util.spec_from_file_location("native_trace_privileges", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def private_tracer(directory):
    # A fixed sibling of the independently selected execution directory.
    # Neither a receipt nor native argv chooses a privileged executable path.
    path = Path(directory).absolute().parent / "native-trace-observer"
    if not path.exists() and not path.is_symlink():
        return None
    return privilege_helper().selected(directory, pin(__file__))


def command(argv, directory):
    options = list(TRACE_OPTIONS)
    profile = private_tracer(directory)
    if profile is not None:
        options[0] = profile["definition"]["private_strace"]["path"]
    return [*options, "-o", str(directory / "execution.trace"), "--", *argv]


def trace_summary(path, entry, *, expected_pid=None, required_pids=()):
    """Parse the complete original stream, including paired split syscall lines."""
    pending, terminated, executed = {}, {}, set()
    roots, calls = [], 0
    value, extent = sha256(), 0
    entry_literal = json.dumps(str(entry), ensure_ascii=True)
    with ordinary_stream(path) as stream:
        for raw in stream:
            value.update(raw)
            extent += len(raw)
            require(raw.endswith(b"\n"), "truncated native execution trace line")
            line = raw.decode("ascii").rstrip("\n")
            match = re.fullmatch(r"(?:\[pid\s+)?([0-9]+)(?:\])?\s+(.+)", line)
            require(match is not None, "unrecognized native execution trace line")
            pid, body = int(match[1]), match[2]
            resumed = re.fullmatch(r"<\.\.\. (execve|execveat) resumed>(.*)", body)
            if resumed:
                require(pid in pending and pending[pid][0] == resumed[1],
                        "native execution trace has an unmatched resumed call")
                _, prefix = pending.pop(pid)
                body = prefix + resumed[2]
            if body.startswith(("execve(", "execveat(")):
                require(pid not in pending and pid not in terminated,
                        "native execution trace reuses an incomplete or terminal process")
                kind = body.split("(", 1)[0]
                if body.endswith("<unfinished ...>"):
                    pending[pid] = (kind, body[:-len("<unfinished ...>")])
                    continue
                require(re.search(r"\)\s+=\s+(?:0|-1 [A-Z0-9_]+ \([^\n]*\))$", body),
                        "native execution trace has an incomplete syscall result")
                executed.add(pid)
                if kind == "execve":
                    require(body.startswith("execve(" + entry_literal + ", ")
                            and re.search(r"\)\s+=\s+0$", body),
                            "native execution trace contains a foreign path executable")
                    roots.append(pid)
                else:
                    require(re.match(r'^execveat\([0-9]+, "", ', body)
                            and re.search(r", AT_EMPTY_PATH\s*\)\s+=", body),
                            "native descendants must execute through empty-path descriptors")
                    calls += 1
            elif body.startswith("+++"):
                terminal = re.fullmatch(r"\+\+\+ (exited with ([0-9]+)|killed by [A-Z0-9]+(?: \(core dumped\))?) \+\+\+", body)
                require(terminal is not None and pid not in pending and pid not in terminated,
                        "native execution trace has an invalid or incomplete terminal process")
                terminated[pid] = int(terminal[2]) if terminal[2] is not None else None
            else:
                require(body.startswith("--- SIG") and body.endswith(" ---"),
                        "unexpected event in native execution-only trace")
    require(not pending and len(roots) == 1 and terminated.get(roots[0]) == 0
            and executed <= terminated.keys(),
            "native execution trace lacks one complete successful entry and terminal descendants")
    require(expected_pid is None or roots[0] == expected_pid,
            "native execution trace entry PID differs from the waited child")
    require(set(required_pids) <= executed,
            "native execution trace does not contain the retained native owner")
    return {"bytes": extent, "sha256": value.hexdigest(), "entry_pid": roots[0],
            "execve": 1, "execveat": calls, "executed_processes": len(executed),
            "terminal_processes": len(terminated)}


def admit_execution(directory, *, source, stage, expected_argv, expected_entry,
                    expected_result=None, owner_receipt=None):
    directory = Path(directory).absolute()
    receipt = read_json(directory / "observation.json")
    require("rejected_privilege_capture" not in receipt,
            "rejected privilege capture cannot become execution admission")
    require("rejected_candidate_terminal" not in receipt,
            "rejected candidate terminal evidence cannot become execution admission")
    argv = receipt.get("argv")
    require(type(expected_argv) is list and bool(expected_argv)
            and all(type(item) is str for item in expected_argv) and Path(expected_argv[0]).is_absolute()
            and type(expected_entry) is dict and set(expected_entry) == {"bytes", "sha256"},
            "native execution admission requires independently selected argv and entry identity")
    require(argv == expected_argv, "native execution receipt argv differs from its trusted invocation")
    require(receipt.get("schema") == SCHEMA and receipt.get("status") == "OBSERVED_NATIVE_EXECUTION_PASS"
            and receipt.get("source_commit") == source and receipt.get("stage") == stage
            and receipt.get("trace_argv") == command(argv, directory)
            and receipt.get("environment") == ENVIRONMENT
            and type(receipt.get("returncode")) is int and receipt["returncode"] == 0
            and type(receipt.get("pid")) is int and receipt["pid"] > 0
            and receipt.get("observed_entry_process_terminal") is True
            and receipt.get("observer_timeout") is False
            and receipt.get("observer_interrupt_signal") is None
            and receipt.get("observer_termination_requests") == []
            and receipt.get("observer") == pin(__file__)
            and receipt.get("whole_stack_native") is False,
            "native execution receipt is incomplete or belongs to another source/topology")
    require(receipt.get("entry") == expected_entry == pin(expected_argv[0]),
            "native entry differs from its independently admitted tool identity")
    profile = private_tracer(directory)
    required = receipt.get("private_tracer_required", False)
    require(type(required) is bool and (not required or profile is not None),
            "required private tracer cannot fall back to an ordinary observer")
    require(receipt.get("private_tracer") == profile, "native tracer source or privilege lease changed")
    if profile is not None:
        require(receipt.get("privilege_observation") == pin(directory / "privileges.json")
                and receipt.get("tracer_terminal_observed") is True,
                "native execution lacks actual privilege or tracer terminal evidence")
        helper = privilege_helper()
        require(receipt.get("qualified_scope") == helper.QUALIFIED_SCOPE
                and receipt.get("tracer_image_identity_method") == helper.TRACER_IDENTITY_METHOD
                and receipt.get("absolute_proof") is False,
                "native privilege receipt overstates its tracer image evidence")
        helper.validate_capture(read_json(directory / "privileges.json"), profile,
                                helper.require_native_entry(expected_argv[0]), receipt["pid"])
    for name in ("stdout", "stderr"):
        require(receipt.get(name) == pin(directory / name), "native execution stream changed: " + name)
    require(receipt["stderr"]["bytes"] == 0, "native execution wrote stderr or tracer diagnostics")
    required_pids = []
    if owner_receipt is not None:
        with ordinary_stream(owner_receipt) as stream:
            owner = stream.read(1024 * 1024 + 1)
        require(256 <= len(owner) <= 1024 * 1024 and owner[:8] == b"HIACOR01",
                "native execution owner receipt is missing or oversized")
        words = struct.unpack_from("<32Q", owner)
        require(words[1] == 0 and words[3] == receipt["pid"] and words[2] > 0
                and len({words[2], words[3], words[8]}) == 3
                and len(owner) == 256 + words[16] * 40 + words[18] * 48
                and words[6:8] == (180, 3000000000) and words[8] >= 2
                and words[9] == 0 and words[11:14] == (1, 1, 1)
                and words[10] == words[14] == words[15] == words[17] == 0
                and words[21] == 0 and words[22] == 1 and words[24] == 0
                and words[16] <= 16384 and words[18] <= 4096
                and words[25:32] == (4096, 16384, 65536, 1, 0, 0, 0)
                and words[5] == words[4] + 180000000000
                and words[4] <= words[19] <= words[5]
                and words[20] == words[19] + 3000000000
                and words[19] <= words[23] <= words[20],
                "native owner does not bind the observed successful entry process")
        required_pids.extend((words[2], words[8]))
    parsed = trace_summary(directory / "execution.trace", expected_argv[0],
                           expected_pid=receipt["pid"], required_pids=required_pids)
    require(receipt.get("trace") == parsed
            and receipt.get("trace_raw") == {key: parsed[key] for key in ("bytes", "sha256")}
            and parsed["execveat"] > 0,
            "native execution trace changed or contains no native descendants")
    if expected_result is not None:
        expected_result = Path(expected_result).absolute()
        require(receipt.get("result_path") == str(expected_result)
                and receipt.get("result") == pin(expected_result) == receipt["stdout"],
                "native execution is not bound to the retained result bytes")
    return {"observation": pin(directory / "observation.json"), "trace": parsed,
            "entry": receipt["entry"], "stdout": receipt["stdout"], "source_commit": source,
            "stage": stage, "argv": expected_argv, "whole_stack_native": False}


def retain_rejected_capture(row, directory, captured, profile, entry):
    """Best-effort diagnostic publication, called only after original cleanup.

    This never grants admission, performs another process read, or replaces the
    original failure if diagnostic construction, serialization or writing fails.
    """
    try:
        row["status"] = "HOLD"
        evidence = {
            "schema": "hepta.runtime.rejected-tracer-capture.v1",
            "status": "REJECTED", "scope": "DIAGNOSTIC_DATA_ONLY",
            "capture_admitted": False, "execution_authority": False,
            "terminal_authority": False, "absolute_proof": False,
            "sample_atomic": False, "process_reads_added": 0,
            "source": {"observer": row["observer"],
                       "helper": profile["definition"]["helper"],
                       "lease": profile["lease"]},
            "expected_native_entry": entry,
            "original_error": row.get("error"),
            "sample": captured["record"],
        }
        raw = json.dumps(evidence, sort_keys=True, indent=2) + "\n"
        path = Path(directory) / "privileges-rejected.json"
        with path.open("x") as stream:
            stream.write(raw)
        row["rejected_privilege_capture"] = {
            "schema": evidence["schema"], "status": "REJECTED",
            "scope": "DIAGNOSTIC_DATA_ONLY", "capture_admitted": False,
            "execution_authority": False, "terminal_authority": False,
            "absolute_proof": False, "publication_complete": True,
            "path": str(path), "pin": pin(path),
        }
    except BaseException as error:
        # Even failure to record this diagnostic must leave the original
        # exception, pidfd closure and process-group cleanup authoritative.
        try:
            row["rejected_privilege_capture"] = {
                "schema": "hepta.runtime.rejected-tracer-capture.v1",
                "status": "REJECTED", "scope": "DIAGNOSTIC_DATA_ONLY",
                "capture_admitted": False, "execution_authority": False,
                "terminal_authority": False, "absolute_proof": False,
                "publication_complete": False,
                "diagnostic_error_type": type(error).__name__,
            }
        except BaseException:
            pass


def retain_candidate_terminal(row, candidate):
    """Publish rejected candidate data and any separate measured relation; never admit."""
    if candidate is None:
        return
    try:
        candidate.observe(time.monotonic())
        candidate.close()
        evidence = candidate.snapshot()
        if evidence is not None:
            row["status"] = "HOLD"
            row["rejected_candidate_terminal"] = evidence
    except BaseException as error:
        try:
            row["status"] = "HOLD"
            row["rejected_candidate_terminal"] = {
                "schema": "hepta.runtime.rejected-candidate-terminal.v1",
                "status": "REJECTED", "scope": "DIAGNOSTIC_DATA_ONLY",
                "candidate_terminal": None, "pidfd_actual_tracer_identity_proved": False,
                "tracer_terminal_authority": False, "signal_authority": False,
                "admission_authority": False, "absolute_proof": False,
                "diagnostic_error_type": type(error).__name__,
            }
        except BaseException:
            pass
    finally:
        try:
            candidate.close()
        except BaseException:
            # Preserve the original refusal even if diagnostic cleanup failed.
            pass


def observe(argv, *, directory, source, stage, timeout, result=None, private_required=False,
            measure_rejected_binding=False):
    directory = Path(directory).absolute()
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    require(re.fullmatch(r"[0-9a-f]{40}", source), "execution requires an exact source commit")
    require(argv and Path(argv[0]).is_absolute(), "execution requires an absolute native entry")
    require(result is None or not Path(result).exists(), "native result must be produced by this execution")
    with ordinary_stream(argv[0]) as stream:
        header = stream.read(64)
    require(header[:5] == b"\x7fELF\x02" and 64 <= Path(argv[0]).stat().st_size <= 64 * 1024 * 1024,
            "native entry must be a bounded ELF64 executable")
    profile = private_tracer(directory)
    require(type(private_required) is bool and (not private_required or profile is not None),
            "required private tracer cannot fall back to an ordinary observer")
    require(type(measure_rejected_binding) is bool
            and (not measure_rejected_binding or profile is not None),
            "measured rejected binding requires the explicit private observer")
    helper = privilege_helper() if profile is not None else None
    native_entry = helper.require_native_entry(argv[0]) if helper is not None else None
    row = {"schema": SCHEMA, "status": "HOLD", "source_commit": source, "stage": stage,
           "argv": argv, "trace_argv": command(argv, directory), "environment": dict(ENVIRONMENT),
           "entry": pin(argv[0]), "whole_stack_native": False,
           "observer": pin(__file__), "private_tracer_required": private_required,
           "observer_timeout": False, "observer_termination_requests": [],
           "observer_timeout_seconds": timeout, "observed_entry_process_terminal": False}
    if profile is not None:
        row.update(private_tracer=profile, tracer_terminal_observed=False,
                   qualified_scope=helper.QUALIFIED_SCOPE,
                   tracer_image_identity_method=helper.TRACER_IDENTITY_METHOD, absolute_proof=False)
    if measure_rejected_binding:
        row["rejected_tracer_binding_requested"] = True
    if result is not None:
        row["result_path"] = str(Path(result).absolute())

    def save():
        (directory / "observation.json").write_text(json.dumps(row, indent=2, sort_keys=True) + "\n")

    child, started, tracer_fd = None, time.monotonic_ns(), None
    deadline = time.monotonic() + timeout
    original_handlers, cleanup_attempted = {}, False
    rejected_capture = helper.RejectedCaptureSlot() if helper is not None else {}
    candidate_terminal = rejected_capture.candidate if helper is not None else None
    original_failure = None

    def interrupted(number, frame):
        row["observer_interrupt_signal"] = number
        raise InterruptedError("external observer interrupted by signal " + str(number))

    def terminate_owned_group():
        nonlocal cleanup_attempted
        cleanup_attempted = True
        deferred = {}
        try:
            for number in original_handlers:
                deferred[number] = signal.signal(number, signal.SIG_IGN)
            for sig in (signal.SIGTERM, signal.SIGKILL):
                row["observer_termination_requests"].append(sig.name)
                until = time.monotonic() + 3
                try:
                    os.killpg(child.pid, sig)
                except ProcessLookupError:
                    pass
                try:
                    child.wait(timeout=max(0, until - time.monotonic()))
                    if candidate_terminal is not None:
                        try:
                            candidate_terminal.observe(until)
                        except BaseException as error:
                            try:
                                candidate_terminal.note_error("cleanup_candidate_observation", error)
                            except BaseException:
                                pass
                    if tracer_fd is None or helper.terminal(tracer_fd, until):
                        break
                except subprocess.TimeoutExpired:
                    pass
        finally:
            for number, handler in deferred.items():
                signal.signal(number, handler)

    def terminate_after_error():
        # A secondary cleanup failure cannot replace the original exception.
        try:
            terminate_owned_group()
        except BaseException as error:
            try:
                row.setdefault("cleanup_error_types", []).append(type(error).__name__)
                row["status"] = "HOLD"
            except BaseException:
                pass

    save()
    try:
        if profile is not None:
            for number in (signal.SIGTERM, signal.SIGINT):
                original_handlers[number] = signal.signal(number, interrupted)
        with (directory / "stdout").open("xb") as stdout, (directory / "stderr").open("xb") as stderr:
            child = subprocess.Popen(row["trace_argv"], stdin=subprocess.DEVNULL, stdout=stdout,
                                     stderr=stderr, env=ENVIRONMENT, start_new_session=True)
            row["pid"] = child.pid
            save()
            try:
                if profile is not None:
                    if measure_rejected_binding:
                        captured, tracer_fd = helper.capture(
                            child, native_entry, profile, deadline, rejected=rejected_capture,
                            measure_rejected_binding=True)
                    else:
                        captured, tracer_fd = helper.capture(
                            child, native_entry, profile, deadline, rejected=rejected_capture)
                    with (directory / "privileges.json").open("x") as stream:
                        json.dump(captured, stream, sort_keys=True, indent=2)
                        stream.write("\n")
                    row["privilege_observation"] = pin(directory / "privileges.json")
                    save()
                child.wait(timeout=max(0, deadline - time.monotonic()) if profile is not None else timeout)
                if tracer_fd is not None:
                    row["tracer_terminal_observed"] = helper.terminal(tracer_fd, deadline)
                    if not row["tracer_terminal_observed"]:
                        raise subprocess.TimeoutExpired(row["trace_argv"], timeout)
            except subprocess.TimeoutExpired:
                row["observer_timeout"] = True
                terminate_after_error()
                raise
            except BaseException:
                if profile is not None:
                    terminate_after_error()
                raise
        row.update(returncode=child.returncode, observed_entry_process_terminal=child.returncode is not None)
        require(child.returncode == 0, "native entry returned failure")
        require(pin(directory / "stderr")["bytes"] == 0, "native entry or tracer wrote stderr")
        require(pin(argv[0]) == row["entry"], "native entry changed during execution")
        require(private_tracer(directory) == profile, "private tracer changed during native execution")
        row["trace"] = trace_summary(directory / "execution.trace", argv[0], expected_pid=child.pid)
        if result is not None:
            row["result"] = pin(result)
            require(row["result"] == pin(directory / "stdout"), "native stdout differs from its retained result")
        row["status"] = "OBSERVED_NATIVE_EXECUTION_PASS"
    except BaseException as exc:
        original_failure = exc
        row["status"] = "HOLD"
        row["error"] = {"type": type(exc).__name__, "message": str(exc)}
        if profile is not None and child is not None and not cleanup_attempted:
            try:
                if child.poll() is None or (tracer_fd is not None and not helper.terminal(tracer_fd, time.monotonic())):
                    terminate_after_error()
            except BaseException as error:
                try:
                    row.setdefault("cleanup_error_types", []).append(type(error).__name__)
                except BaseException:
                    pass
        raise
    finally:
        try:
            if tracer_fd is not None:
                try:
                    row["tracer_terminal_observed"] = helper.terminal(tracer_fd, time.monotonic())
                    if not row["tracer_terminal_observed"]:
                        row["status"] = "HOLD"
                finally:
                    os.close(tracer_fd)
            for number, handler in original_handlers.items():
                signal.signal(number, handler)
            row.update(elapsed_ns=time.monotonic_ns() - started,
                       returncode=None if child is None else child.poll(),
                       observed_entry_process_terminal=child is not None and child.returncode is not None)
            for name in ("stdout", "stderr", "execution.trace"):
                if (directory / name).exists():
                    try:
                        row["trace_raw" if name == "execution.trace" else name] = pin(directory / name)
                    except Exception as exc:
                        row.setdefault("evidence_errors", {})[name] = str(exc)
                        row["status"] = "HOLD"
            retain_candidate_terminal(row, candidate_terminal)
            if rejected_capture:
                retain_rejected_capture(row, directory, rejected_capture, profile, native_entry)
            save()
        except BaseException:
            if original_failure is None:
                raise
            # The original capture or execution error remains authoritative.
        finally:
            if candidate_terminal is not None:
                try:
                    candidate_terminal.close()
                except BaseException:
                    pass
    require(row["status"] == "OBSERVED_NATIVE_EXECUTION_PASS", "native execution evidence remains incomplete")
    return row


def main():
    if len(sys.argv) > 1 and sys.argv[1] in ("prepare-tracer", "revoke-tracer"):
        setup = argparse.ArgumentParser(description="Prepare or retire one private external tracer")
        setup.add_argument("operation", choices=("prepare-tracer", "revoke-tracer"))
        setup.add_argument("--directory", type=Path, required=True)
        args = setup.parse_args()
        helper = privilege_helper()
        operation = helper.prepare if args.operation == "prepare-tracer" else helper.revoke
        print(json.dumps(operation(args.directory, pin(__file__)), sort_keys=True))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--stage", choices=("prebuild", "cold", "post", "release"), required=True)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--require-private-tracer", action="store_true")
    parser.add_argument("--measure-rejected-tracer-binding", action="store_true",
                        help="Read-only diagnostic relation; never admit a rejected capture")
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(args.argv and args.argv[0] == "--", "native invocation must follow --")
    row = observe(args.argv[1:], directory=args.output, source=args.source_commit,
                  stage=args.stage, timeout=1830 if args.stage == "release" else 360,
                  result=args.result, private_required=args.require_private_tracer,
                  measure_rejected_binding=args.measure_rejected_tracer_binding)
    print(json.dumps({"status": row["status"], "returncode": row["returncode"],
                      "observation": str(args.output / "observation.json")}))


if __name__ == "__main__":
    main()
