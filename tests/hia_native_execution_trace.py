#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Retain and admit the original detached-strace native execution topology.

This is an external observer. It never constructs a HIA product, changes a
native deadline, or turns execution evidence into whole-stack qualification.
"""
from __future__ import annotations

import argparse
import ctypes
from contextlib import contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import pwd
import re
import resource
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
def ordinary_stream(path, *, directory_fd=None):
    if directory_fd is None:
        path = Path(path).absolute()
        require(not any(item.is_symlink() for item in (path, *path.parents)),
                "native execution evidence cannot contain symlinks")
    else:
        require(type(path) is str and Path(path).name == path and path not in ("", ".", ".."),
                "held-directory evidence requires one ordinary filename")
    before = os.stat(path, dir_fd=directory_fd, follow_symlinks=False)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "native execution evidence must be an ordinary single-link file")
    descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory_fd)
    try:
        # fdopen can raise from a Python audit hook before taking ownership.
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            require(identity(os.fstat(descriptor)) == identity(before),
                    "native execution evidence changed while opening")
            yield stream
            require(identity(os.fstat(descriptor)) == identity(before)
                    == identity(os.stat(path, dir_fd=directory_fd, follow_symlinks=False)),
                    "native execution evidence changed while reading")
    finally:
        os.close(descriptor)


def pin(path, *, directory_fd=None):
    value, extent = sha256(), 0
    with ordinary_stream(path, directory_fd=directory_fd) as stream:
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


def trace_user_identity(user):
    """Resolve an explicitly selected non-root account, never a receipt field."""
    if user is None:
        return None
    require(type(user) is str and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_.-]*", user),
            "native trace user must be an explicit account name")
    account = pwd.getpwnam(user)
    require(account.pw_name == user and account.pw_uid > 0 and account.pw_gid > 0,
            "native trace user must remain a non-root account")
    return {"name": user, "uid": account.pw_uid, "gid": account.pw_gid,
            "groups": sorted(set(os.getgrouplist(user, account.pw_gid)))}


def process_credentials():
    fields = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines()
                  if ":" in line)
    return {"uid": [int(value) for value in fields["Uid"].split()],
            "gid": [int(value) for value in fields["Gid"].split()],
            "groups": sorted(int(value) for value in fields["Groups"].split()),
            "capabilities": {name: int(fields[name].strip(), 16)
                             for name in ("CapInh", "CapPrm", "CapEff", "CapAmb")}}


def native_limits():
    """Capture every resource limit exposed by this platform's resource module."""
    return {name: list(resource.getrlimit(getattr(resource, name)))
            for name in sorted(dir(resource)) if name.startswith("RLIMIT_")}


def validate_native_limits(value):
    expected = native_limits()
    require(type(value) is dict and set(value) == set(expected)
            and all(type(pair) is list and len(pair) == 2
                    and all(type(number) is int and number >= -1 for number in pair)
                    for pair in value.values()),
            "privileged tracing requires the caller's complete explicit resource limits")
    return value


def restore_native_limits(value):
    validate_native_limits(value)
    before = native_limits()
    for name, pair in value.items():
        resource.setrlimit(getattr(resource, name), tuple(pair))
    require(native_limits() == value, "ordinary native resource limits were not restored exactly")
    return before


def begin_privileged_observer(profile):
    """Only the dedicated observer/tracer retains ptrace; strace -u drops the target."""
    require(profile is not None and os.getresuid() == (0, 0, 0),
            "explicit trace user requires a root external observer")
    credentials = process_credentials()
    require(credentials["capabilities"]["CapEff"] & (1 << 19),
            "external observer lacks CAP_SYS_PTRACE for non-dumpable descendants")
    require(os.environ.get("SUDO_USER") == profile["name"]
            and os.environ.get("SUDO_UID") == str(profile["uid"])
            and os.environ.get("SUDO_GID") == str(profile["gid"]),
            "trace account must be the invoking ordinary sudo user")
    task = Path("/proc/self/task")
    require(len(list(task.iterdir())) == 1
            and not (task / str(os.getpid()) / "children").read_text().split(),
            "privileged tracing requires a dedicated observer without existing children")
    libc = ctypes.CDLL(None, use_errno=True)
    previous = ctypes.c_int()
    require(libc.prctl(37, ctypes.byref(previous), 0, 0, 0) == 0 and previous.value == 0
            and libc.prctl(36, 1, 0, 0, 0) == 0,
            "cannot retain detached tracer ownership in the dedicated observer")
    return credentials


def finish_privileged_observer(child, *, started_ns):
    """Share one absolute three-second native/tracer cleanup window."""
    deadline_ns = started_ns + 3000000000
    reaped, termination_requests = [], []
    def result(complete):
        finished_ns = time.monotonic_ns()
        remaining = [int(value) for value in
            Path(f"/proc/self/task/{os.getpid()}/children").read_text().split()]
        return {"reaped": reaped, "all_children_reaped": complete and not remaining,
                "remaining_children": remaining, "cleanup_seconds": 3,
                "started_ns": started_ns, "deadline_ns": deadline_ns, "finished_ns": finished_ns,
                "within_budget": finished_ns <= deadline_ns,
                "termination_requests": termination_requests}
    while True:
        # Popen must reap its own native entry; waitpid(-1) must not steal its status.
        if child is None or child.poll() is not None:
            try:
                pid, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return result(True)
            if pid:
                reaped.append({"pid": pid, "returncode": os.waitstatus_to_exitcode(status)})
                continue
        if time.monotonic_ns() >= deadline_ns - 1000000000 and not termination_requests:
            # -D keeps the tracer in the entry's process group; no -DD/-DDD.
            if child is not None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            termination_requests.append("SIGKILL")
        if time.monotonic_ns() >= deadline_ns:
            return result(False)
        time.sleep(min(0.01, max(0, (deadline_ns - time.monotonic_ns()) / 1000000000)))


def verify_held_directory(directory, descriptor):
    held = os.fstat(descriptor)
    named = os.stat(directory, follow_symlinks=False)
    require(not any(item.is_symlink() for item in (directory, *directory.parents))
            and stat.S_ISDIR(held.st_mode) and held.st_uid == 0
            and (held.st_dev, held.st_ino) == (named.st_dev, named.st_ino),
            "privileged observer evidence directory was replaced")


def publish_privileged_evidence(descriptor, profile):
    """Only chmod/chown files under the original held directory; never follow a replacement."""
    for name in ("stdout", "stderr", "execution.trace", "observation.json"):
        try:
            file = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=descriptor)
        except FileNotFoundError:
            continue
        try:
            value = os.fstat(file)
            require(stat.S_ISREG(value.st_mode) and value.st_nlink == 1 and value.st_uid == 0,
                    "privileged observer can only publish its own ordinary evidence files")
            os.fchown(file, 0, profile["gid"])
            os.fchmod(file, 0o640)
        finally:
            os.close(file)
    os.fchown(descriptor, 0, profile["gid"])
    os.fchmod(descriptor, 0o750)


def command(argv, directory, *, trace_user=None, observer_pid=None, evidence_directory_fd=None):
    options = [] if trace_user is None else ["-u", trace_user]
    output = str(directory / "execution.trace")
    if trace_user is not None:
        require(type(observer_pid) is int and observer_pid > 0
                and type(evidence_directory_fd) is int and evidence_directory_fd >= 3,
                "privileged trace requires its observer's held evidence directory")
        output = f"/proc/{observer_pid}/fd/{evidence_directory_fd}/execution.trace"
    return [*TRACE_OPTIONS, *options, "-o", output, "--", *argv]


def trace_summary(path, entry, *, expected_pid=None, required_pids=(), directory_fd=None):
    """Parse the complete original stream, including paired split syscall lines."""
    pending, terminated, attempted, executed = {}, {}, set(), set()
    roots, calls, successful_calls = [], 0, 0
    successful_descriptors = {}
    value, extent = sha256(), 0
    entry_literal = json.dumps(str(entry), ensure_ascii=True)
    with ordinary_stream(path, directory_fd=directory_fd) as stream:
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
                attempted.add(pid)
                succeeded = re.search(r"\)\s+=\s+0$", body) is not None
                if succeeded:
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
                    successful_calls += int(succeeded)
                    if succeeded:
                        successful_descriptors[pid] = successful_descriptors.get(pid, 0) + 1
            elif body.startswith("+++"):
                terminal = re.fullmatch(r"\+\+\+ (exited with ([0-9]+)|killed by [A-Z0-9]+(?: \(core dumped\))?) \+\+\+", body)
                require(terminal is not None and pid not in pending and pid not in terminated,
                        "native execution trace has an invalid or incomplete terminal process")
                terminated[pid] = int(terminal[2]) if terminal[2] is not None else None
            else:
                require(body.startswith("--- SIG") and body.endswith(" ---"),
                        "unexpected event in native execution-only trace")
    require(not pending and len(roots) == 1 and terminated.get(roots[0]) == 0
            and attempted <= terminated.keys(),
            "native execution trace lacks one complete successful entry and terminal descendants")
    require(expected_pid is None or roots[0] == expected_pid,
            "native execution trace entry PID differs from the waited child")
    require(set(required_pids) <= executed,
            "native execution trace does not contain the retained native owner")
    return {"bytes": extent, "sha256": value.hexdigest(), "entry_pid": roots[0],
            "execve": 1, "execveat": calls, "successful_execveat": successful_calls,
            "successful_descendant_execveat": sum(count for pid, count in successful_descriptors.items()
                                                  if pid != roots[0]),
            "executed_processes": len(executed),
            "terminal_processes": len(terminated)}


def admit_execution(directory, *, source, stage, expected_argv, expected_entry,
                    expected_result=None, owner_receipt=None, expected_trace_user=None,
                    expected_trace_limits=None):
    directory = Path(directory).absolute()
    receipt = read_json(directory / "observation.json")
    argv = receipt.get("argv")
    require((expected_trace_user is None) == (expected_trace_limits is None),
            "native trace admission requires an explicit paired account and caller limits")
    profile = trace_user_identity(expected_trace_user)
    require(receipt.get("trace_user") == profile,
            "native trace account differs from the independently selected observer mode")
    if profile is not None:
        validate_native_limits(expected_trace_limits)
        require(receipt.get("native_limits") == expected_trace_limits,
                "native resource limits differ from the independently selected caller limits")
        credentials = receipt.get("observer_credentials") or {}
        cleanup = receipt.get("tracer_cleanup") or {}
        require(credentials.get("uid") == [0, 0, 0, 0]
                and type((credentials.get("capabilities") or {}).get("CapEff")) is int
                and credentials["capabilities"]["CapEff"] & (1 << 19)
                and cleanup.get("all_children_reaped") is True
                and cleanup.get("remaining_children") == [] and cleanup.get("cleanup_seconds") == 3
                and cleanup.get("termination_requests") == [] and cleanup.get("within_budget") is True
                and all(type(cleanup.get(name)) is int for name in ("started_ns", "deadline_ns", "finished_ns"))
                and cleanup["deadline_ns"] == cleanup["started_ns"] + 3000000000
                and cleanup["started_ns"] <= cleanup["finished_ns"] <= cleanup["deadline_ns"]
                and type(cleanup.get("reaped")) is list and bool(cleanup["reaped"])
                and all(type(row) is dict and type(row.get("pid")) is int and row["pid"] > 0
                        and type(row.get("returncode")) is int and row["returncode"] == 0
                        for row in cleanup["reaped"]),
                "privileged trace lacks its observer identity or complete detached-tracer cleanup")
    require(type(expected_argv) is list and bool(expected_argv)
            and all(type(item) is str for item in expected_argv) and Path(expected_argv[0]).is_absolute()
            and type(expected_entry) is dict and set(expected_entry) == {"bytes", "sha256"},
            "native execution admission requires independently selected argv and entry identity")
    require(argv == expected_argv, "native execution receipt argv differs from its trusted invocation")
    require(receipt.get("schema") == SCHEMA and receipt.get("status") == "OBSERVED_NATIVE_EXECUTION_PASS"
            and receipt.get("source_commit") == source and receipt.get("stage") == stage
            and receipt.get("trace_argv") == command(argv, directory, trace_user=expected_trace_user,
                observer_pid=receipt.get("observer_pid"), evidence_directory_fd=receipt.get("evidence_directory_fd"))
            and receipt.get("environment") == ENVIRONMENT
            and type(receipt.get("returncode")) is int and receipt["returncode"] == 0
            and type(receipt.get("pid")) is int and receipt["pid"] > 0
            and receipt.get("observed_entry_process_terminal") is True
            and receipt.get("observer_timeout") is False
            and receipt.get("observer_termination_requests") == []
            and receipt.get("observer") == pin(__file__)
            and receipt.get("whole_stack_native") is False,
            "native execution receipt is incomplete or belongs to another source/topology")
    require(receipt.get("entry") == expected_entry == pin(expected_argv[0]),
            "native entry differs from its independently admitted tool identity")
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
            and parsed["successful_descendant_execveat"] > 0,
            "native execution trace changed or contains no native descendants")
    if expected_result is not None:
        expected_result = Path(expected_result).absolute()
        require(receipt.get("result_path") == str(expected_result)
                and receipt.get("result") == pin(expected_result) == receipt["stdout"],
                "native execution is not bound to the retained result bytes")
    return {"observation": pin(directory / "observation.json"), "trace": parsed,
            "entry": receipt["entry"], "stdout": receipt["stdout"], "source_commit": source,
            "stage": stage, "argv": expected_argv, "whole_stack_native": False}


def observe(argv, *, directory, source, stage, timeout, result=None, trace_user=None, trace_limits=None):
    directory = Path(directory).absolute()
    require(not any(item.is_symlink() for item in (directory, *directory.parents)),
            "native execution output cannot contain symlinks")
    require((trace_user is None) == (trace_limits is None),
            "privileged tracing requires an explicit paired account and caller limits")
    profile = trace_user_identity(trace_user)
    credentials = begin_privileged_observer(profile) if profile is not None else None
    initial_limits = restore_native_limits(trace_limits) if profile is not None else None
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    require(re.fullmatch(r"[0-9a-f]{40}", source), "execution requires an exact source commit")
    require(argv and Path(argv[0]).is_absolute(), "execution requires an absolute native entry")
    require(result is None or not Path(result).exists(), "native result must be produced by this execution")
    with ordinary_stream(argv[0]) as stream:
        header = stream.read(64)
    require(header[:5] == b"\x7fELF\x02" and 64 <= Path(argv[0]).stat().st_size <= 64 * 1024 * 1024,
            "native entry must be a bounded ELF64 executable")
    entry_identity, observer_identity = pin(argv[0]), pin(__file__)
    directory_fd = None
    if profile is not None:
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            verify_held_directory(directory, directory_fd)
        except BaseException:
            os.close(directory_fd)
            raise
    row = {"schema": SCHEMA, "status": "HOLD", "source_commit": source, "stage": stage,
           "argv": argv, "trace_argv": command(argv, directory, trace_user=trace_user,
               observer_pid=os.getpid(), evidence_directory_fd=directory_fd), "environment": dict(ENVIRONMENT),
           "entry": entry_identity, "whole_stack_native": False,
           "observer": observer_identity,
           "observer_timeout": False, "observer_termination_requests": [],
           "observer_timeout_seconds": timeout, "observed_entry_process_terminal": False}
    if profile is not None:
        row["trace_user"] = profile
        row["observer_credentials"] = credentials
        row["observer_pid"] = os.getpid()
        row["evidence_directory_fd"] = directory_fd
        row["observer_initial_limits"] = initial_limits
        row["native_limits"] = native_limits()
    if result is not None:
        row["result_path"] = str(Path(result).absolute())
    def evidence_name(name):
        return name if directory_fd is not None else directory / name
    def evidence_pin(name):
        return pin(evidence_name(name), directory_fd=directory_fd)
    @contextmanager
    def evidence_write(name, *, exclusive):
        if directory_fd is None:
            with (directory / name).open("xb" if exclusive else "wb") as stream:
                yield stream
        else:
            flags = os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW
            flags |= os.O_EXCL if exclusive else os.O_TRUNC
            descriptor = os.open(name, flags, 0o600, dir_fd=directory_fd)
            try:
                with os.fdopen(descriptor, "wb", closefd=False) as stream:
                    yield stream
            finally:
                os.close(descriptor)
    def save():
        raw = (json.dumps(row, indent=2, sort_keys=True) + "\n").encode()
        with evidence_write("observation.json", exclusive=False) as stream:
            stream.write(raw)
    child, started, cleanup_started_ns = None, time.monotonic_ns(), None
    try:
        save()
        with evidence_write("stdout", exclusive=True) as stdout, evidence_write("stderr", exclusive=True) as stderr:
            child = subprocess.Popen(row["trace_argv"], stdin=subprocess.DEVNULL, stdout=stdout,
                                     stderr=stderr, env=ENVIRONMENT, start_new_session=True)
            row["pid"] = child.pid
            save()
            try:
                child.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                row["observer_timeout"] = True
                if profile is not None:
                    cleanup_started_ns = time.monotonic_ns()
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    row["observer_termination_requests"].append(sig.name)
                    try:
                        os.killpg(child.pid, sig)
                    except ProcessLookupError:
                        pass
                    try:
                        remaining = 3 if cleanup_started_ns is None else max(0,
                            (cleanup_started_ns + 3000000000 - time.monotonic_ns()) / 1000000000)
                        child.wait(timeout=remaining if sig == signal.SIGKILL or profile is None
                                   else min(1.5, remaining))
                        break
                    except subprocess.TimeoutExpired:
                        pass
                raise
        row.update(returncode=child.returncode, observed_entry_process_terminal=child.returncode is not None)
        if profile is not None:
            cleanup_started_ns = time.monotonic_ns()
            row["tracer_cleanup"] = finish_privileged_observer(child, started_ns=cleanup_started_ns)
            require(row["tracer_cleanup"]["all_children_reaped"]
                    and row["tracer_cleanup"]["within_budget"]
                    and bool(row["tracer_cleanup"]["reaped"])
                    and row["tracer_cleanup"]["termination_requests"] == []
                    and all(item["returncode"] == 0 for item in row["tracer_cleanup"]["reaped"]),
                    "detached privileged tracer did not finish successfully")
        require(child.returncode == 0, "native entry returned failure")
        require(evidence_pin("stderr")["bytes"] == 0, "native entry or tracer wrote stderr")
        require(pin(argv[0]) == row["entry"], "native entry changed during execution")
        row["trace"] = trace_summary(evidence_name("execution.trace"), argv[0], expected_pid=child.pid,
                                     directory_fd=directory_fd)
        if directory_fd is not None:
            verify_held_directory(directory, directory_fd)
        require(row["trace"]["successful_descendant_execveat"] > 0,
                "native execution contains no successful descriptor descendants")
        if result is not None:
            row["result"] = pin(result)
            require(row["result"] == evidence_pin("stdout"), "native stdout differs from its retained result")
        row["status"] = "OBSERVED_NATIVE_EXECUTION_PASS"
    except BaseException as exc:
        row["error"] = {"type": type(exc).__name__, "message": str(exc)}
        raise
    finally:
        if profile is not None and "tracer_cleanup" not in row:
            if cleanup_started_ns is None:
                cleanup_started_ns = time.monotonic_ns()
            row["tracer_cleanup"] = finish_privileged_observer(child, started_ns=cleanup_started_ns)
            if not row["tracer_cleanup"]["all_children_reaped"] or not row["tracer_cleanup"]["within_budget"]:
                row["status"] = "HOLD"
        row.update(elapsed_ns=time.monotonic_ns() - started,
                   returncode=None if child is None else child.poll(),
                   observed_entry_process_terminal=child is not None and child.returncode is not None)
        for name in ("stdout", "stderr", "execution.trace"):
            try:
                row["trace_raw" if name == "execution.trace" else name] = evidence_pin(name)
            except FileNotFoundError:
                pass
            except Exception as exc:
                row.setdefault("evidence_errors", {})[name] = str(exc)
                row["status"] = "HOLD"
        if directory_fd is not None:
            try:
                verify_held_directory(directory, directory_fd)
            except Exception as exc:
                row["status"] = "HOLD"
                row.setdefault("evidence_errors", {})["directory"] = str(exc)
        try:
            save()
            if profile is not None:
                publish_privileged_evidence(directory_fd, profile)
                verify_held_directory(directory, directory_fd)
        finally:
            if directory_fd is not None:
                os.close(directory_fd)
    require(row["status"] == "OBSERVED_NATIVE_EXECUTION_PASS", "native execution evidence remains incomplete")
    return row


def main():
    if sys.argv[1:] == ["--print-native-limits"]:
        print(json.dumps(native_limits(), sort_keys=True))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--stage", choices=("prebuild", "cold", "post", "release"), required=True)
    parser.add_argument("--result", type=Path)
    parser.add_argument("--trace-user", help="explicit ordinary target account for a root external tracer")
    parser.add_argument("--trace-limits", type=json.loads, help="complete original caller resource limits JSON")
    parser.add_argument("argv", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    require(args.argv and args.argv[0] == "--", "native invocation must follow --")
    row = observe(args.argv[1:], directory=args.output, source=args.source_commit,
                  stage=args.stage, timeout=1830 if args.stage == "release" else 360,
                  result=args.result, trace_user=args.trace_user, trace_limits=args.trace_limits)
    print(json.dumps({"status": row["status"], "returncode": row["returncode"],
                      "observation": str(args.output / "observation.json")}))


if __name__ == "__main__":
    main()
