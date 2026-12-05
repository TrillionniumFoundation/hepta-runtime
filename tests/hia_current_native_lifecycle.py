#!/usr/bin/env python3
"""Exercise published native jobs, cancellation and recovery through real roles.

This is a successor consumer of one complete current-native installation. The
original component producers run unchanged, including every large launch case.
The public RPC cancellation case deliberately verifies that cancelling a poll
does not terminate the already published durable job. Durable cancellation is
separately exercised through the installed native cancellation role. No public
durable-job cancellation route is claimed by this fourteen-route profile.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import stat
import subprocess
import sys
import time
import traceback


FROZEN_PRODUCERS = {
    "tools/qualify_hia_job_launch.py": "5734addfe83a2727abcce40b79c7a54c95ea2d7f1d47560b8c38b76cfa677a36",
    "tools/qualify_hia_job_cancel.py": "6cdec20d6fe943ef37a893e9f08fca0e9c33b054bf51cb86a3a5adbeaa257abf",
    "tools/qualify_hia_job_observation.py": "2cd909281d259ffd22730dbec04702e264094b51ed0d431ee14284c38f67f3c9",
    "tools/qualify_hia_job_observation_status.py": "b4a273340032370f8bdaa38cab5dfb753d0b86897b5ff3218ad7c779dc8dcf1f",
    "tools/qualify_hia_mcp_service_owner.py": "a1477238f0c8c89da354ab9eea351d8ab8a221d1f9afb60099d013423d446888",
}
LAUNCH_PRODUCER = "tools/qualify_hia_job_launch.py"
CURRENT_LAUNCH_PRODUCER_SHA256 = "a9fc44760b814c77cf786f7092e91ca245ecd82f1462a46332aac8ccf0508951"
CURRENT_LAUNCH_ADDITIONAL_CASES = (
    "operator-initial-cwd-allowed", "operator-initial-cwd-required",
    "operator-initial-cwd-outside", "operator-initial-cwd-component-boundary",
    "operator-initial-cwd-symlink-escape",
)
LAUNCH_CORPUS = "docs/qualification/hia-job-launch-executable-capture-20261127-2ac5/full-report.json"
LAUNCH_CORPUS_SHA256 = "a6a2914848ef16c77cf8c2a2a922e3b2e3ed4fc0f6355019bfd77c57725b4724"
LAUNCH_ORACLE_SHA256 = "6f0836c7877dca4b0b9466375c52674b15524b226ee2fef8cfed1ce9241f2626"
PARENT_CHECKS = (
    "both_public_builds_installs_and_full_source_rebuilds",
    "ordinary_native_worker_install_and_nineteen_roles",
    "current_mode8_and_complete_installed_profile_retained",
    "all_eleven_hia_tools_and_three_metadata_routes",
    "native_restart_exact_response_without_new_job",
    "native_owner_original_custody_pending_cancel_and_descriptor_recovery",
    "final_source_and_installed_bytes_retained",
)
HOST = "public_native"
MAX_WIRE = 4 << 20


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def pin(raw):
    return {"bytes": len(raw), "sha256": digest(raw)}


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def strict_json(raw):
    def fields(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate JSON member: " + key)
            result[key] = value
        return result
    def constant(value):
        raise ValueError("nonfinite JSON member: " + value)
    return json.loads(raw, object_pairs_hook=fields, parse_constant=constant)


def release_package(path, expected_sha256):
    """Capture a pinned read-only archive with the publisher's hard-link contract.

    Native release finalization intentionally retains work and authority aliases
    of this archive. It is input data, not an independently owned executable or
    configuration file. Keep all descriptor/metadata/content checks; ordinary
    installed members still use the separate single-link reader.
    """
    require(type(expected_sha256) is str
            and re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is not None,
            "release package needs a complete expected SHA256")
    path = Path(path)
    require(path.is_absolute() and path.parent.resolve(strict=True) == path.parent,
            "noncanonical release package parent: " + str(path))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink >= 1
                and before.st_uid == os.geteuid()
                and stat.S_IMODE(before.st_mode) == 0o400
                and 64 <= before.st_size <= 512 << 20,
                "unsafe read-only release package: " + str(path))
        chunks = []
        remaining = before.st_size
        while remaining:
            data = os.read(fd, min(remaining, 65536))
            require(bool(data), "short release package read")
            chunks.append(data)
            remaining -= len(data)
        require(os.read(fd, 1) == b"", "release package grew during capture")
        after = os.fstat(fd)
        current = path.stat(follow_symlinks=False)
        def stamp(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        require(stamp(before) == stamp(after) == stamp(current),
                "release package changed during capture")
        raw = b"".join(chunks)
        require(digest(raw) == expected_sha256,
                "the actual installed package changed")
        return raw
    finally:
        os.close(fd)


def validate_parent(value, runtime_head, hepta_head):
    require(type(value) is dict
            and value.get("schema") == "hepta.runtime.current-native-installed-consumer.v2"
            and value.get("status") == "PASS"
            and value.get("sources", {}).get("runtime", {}).get("commit") == runtime_head
            and value.get("sources", {}).get("hepta", {}).get("commit") == hepta_head
            and all(value.get("checks", {}).get(name) is True for name in PARENT_CHECKS)
            and value.get("cleanup_errors") == [],
            "a complete successful consumer of these exact sources is required")
    require(value.get("claims", {}).get("production_activated") is False
            and value.get("claims", {}).get("general_runtime_136_handlers_replaced") is False,
            "the parent receipt has another installation or catalog scope")
    jobs = value.get("original_native_jobs")
    require(type(jobs) is dict and bool(jobs)
            and all(type(row) is dict and "error" not in row
                    and row.get("observed", {}).get("terminal_publication_confirmed") is True
                    for row in jobs.values()), "the parent's original durable jobs remain unreconciled")
    return value


def expected_cancel_cases():
    names = ["detached-cancel", "systemd-cancel", "grace-owner-exits", "grace-owner-remains",
             "already-exited", "empty-exit", "already-exited-ignores-image-pin", "started-readable-mode"]
    names += ["metadata-" + encoding + suffix
              for encoding, suffix in (("utf-8", ""), ("utf-8", "-bom"),
                  ("utf-16-le", ""), ("utf-16-be", ""), ("utf-16-le", "-bom"),
                  ("utf-16-be", "-bom"), ("utf-32-le", ""), ("utf-32-be", ""),
                  ("utf-32-le", "-bom"), ("utf-32-be", "-bom"))]
    names += ["metadata-deep", "metadata-nonfinite-unknown", "metadata-request-over-16k",
              "metadata-started-over-16k", "metadata-request-exact-4m", "metadata-started-exact-4m",
              "metadata-over-4m", "metadata-integer-4300", "metadata-integer-4301",
              "identity-duplicate-keys"]
    names += ["invalid-owner-" + label for label in ("job", "nonce", "uid", "uid-bool",
              "pid-one", "pid-string", "start-ticks", "kind", "identity-extra", "identity-surrogate")]
    names += ["systemd-invalid-invocation", "detached-ignores-invocation", "invalid-request-nonce"]
    names += ["binding-" + name for name in ("job_id", "unit", "request_digest")]
    names += [prefix + name for name in ("request.json", "launch.json", "exit.json", "started.json")
              for prefix in ("unsafe-", "malformed-")]
    names += ["missing-started"]
    names += [prefix + image for image in ("hia_cancel_authority", "hia_cancel_writer")
              for prefix in ("wrong-pin-", "bad-elf-", "short-image-")]
    names += ["maximum-images", "image-over-limit"]
    names += ["authority-" + name for name in ("declined", "wrong-decision", "wrong-tag",
              "short-answer", "long-answer", "flood-answer", "stderr-answer", "failed-exit")]
    names += ["writer-" + name for name in ("wrong-tag", "short-answer", "long-answer", "failed-exit")]
    names += ["writer-existing-temporary", "timeout-hia_cancel_authority", "timeout-hia_cancel_writer",
              "fault-pidfd", "fault-stat-open", "fault-uid-stat"]
    require(len(names) == len(set(names)), "cancellation corpus has duplicate names")
    return names


def launch_case_names(original_names, producer_sha256):
    """Bind the original corpus and the exact current producer's five additions."""
    require(type(original_names) is list and len(original_names) == 114
            and all(type(name) is str for name in original_names)
            and len(set(original_names)) == 114
            and not set(original_names).intersection(CURRENT_LAUNCH_ADDITIONAL_CASES),
            "the complete original launch corpus differs")
    if producer_sha256 == FROZEN_PRODUCERS[LAUNCH_PRODUCER]:
        return list(original_names)
    require(producer_sha256 == CURRENT_LAUNCH_PRODUCER_SHA256,
            "launch producer is outside both exact source domains")
    return [*original_names, *CURRENT_LAUNCH_ADDITIONAL_CASES]


def validate_launch_report(value, original_names, roles, runtime_source_pin, *,
                           producer_sha256=FROZEN_PRODUCERS[LAUNCH_PRODUCER]):
    names = launch_case_names(original_names, producer_sha256)
    count = len(names)
    require(value.get("schema") == "hepta.hia.job-launch-qualification.v1"
            and value.get("success") is True and value.get("status") == "COMPONENT_QUALIFIED"
            and value.get("scope") == "FULL_LAUNCH_COMPONENT" and value.get("requested_cases") == []
            and value.get("behavior_pairs_passed") is True and value.get("exec_trace_qualified") is True
            and type(value.get("cases")) is int and value["cases"] == count
            and value.get("runtime_source_sha256") == runtime_source_pin
            and value.get("oracle_sha256") == LAUNCH_ORACLE_SHA256
            and value.get("executable_sha256") == roles["hia-job-launch"]["sha256"]
            and value.get("images") == {key: roles[name]["sha256"] for key, name in (
                ("encoder", "hia-worker-prepare"), ("writer", "hia-job-receipt"),
                ("supervisor", "hia-job-supervisor"))},
            "the full original launch comparison or its actual role binding failed")
    rows = value.get("rows")
    require(type(rows) is list and len(rows) == count * 2
            and Counter((row.get("name"), type(row.get("native")), row.get("native")) for row in rows)
                == Counter((name, bool, side) for name in names for side in (False, True)),
            "original launch pairs were omitted, duplicated or replaced")
    return {"pairs": count, "rows": len(rows), "oracle_sha256": LAUNCH_ORACLE_SHA256}


def validate_cancel_report(value, roles, runtime_source_pin):
    cases = value.get("cases")
    require(value.get("schema") == "hepta.hia.job.cancel.qualification.v1"
            and value.get("passed") is True and value.get("selector") is None
            and value.get("runtime_source_sha256") == runtime_source_pin
            and value.get("executable_sha256") == roles["hia-job-cancel"]["sha256"]
            and value.get("authority_sha256") == roles["hia-worker-prepare"]["sha256"]
            and value.get("writer_sha256") == roles["hia-job-receipt"]["sha256"]
            and type(value.get("invalid_native_frame_cases")) is int and value["invalid_native_frame_cases"] == 8
            and type(cases) is list and type(value.get("case_count")) is int and value["case_count"] == len(cases)
            and Counter(row.get("case") for row in cases) == Counter(expected_cancel_cases())
            and all(row.get("semantic_match") is True for row in cases),
            "the full original cancellation comparison or actual role binding failed")
    return {"cases": len(cases), "invalid_native_frames": 8}


def validate_cancel_ack(value, query, owner):
    require(type(value) is dict and value.get("atomic_identity") is True
            and value.get("termination_confirmed") is False
            and type(value.get("supervisor_pid")) is int
            and value == {"job_id": query["job_id"], "result": "term_sent", "atomic_identity": True,
                      "supervisor_pid": owner["supervisor_pid"], "termination_confirmed": False,
                      "reconcile_via": "process_status"},
            "native cancellation did not acknowledge the original identity-bound signal")


def validate_replay(accepted, replay, before, after):
    require(replay.get("status") == "accepted" and replay.get("operation") == accepted.get("operation")
            and type(replay.get("request_id")) is type(accepted.get("request_id"))
            and replay.get("request_id") == accepted.get("request_id") and before == after,
            "replay changed the original operation, request, or complete durable job inventory")


def validate_published_poll(accepted, reply, published, observed):
    require(observed == published, "same-key completion changed the complete published job inventory")
    if reply.get("status") == "accepted":
        validate_replay(accepted, reply, published, observed)
    else:
        require(reply.get("status") == "completed" and "operation" not in reply
                and reply.get("contract_version") == accepted.get("contract_version"),
                "original public poll did not return its admitted completed contract")


def validate_new_auxiliary_job(before, after):
    added = set(after) - set(before)
    require(len(added) == 1 and all(after.get(key) == value for key, value in before.items()),
            "one explicit discovery/read request must publish exactly one immutable auxiliary job")
    return next(iter(added))


def validate_worker_request(value, tool, arguments, catalog_sha256, operation=None):
    require(type(value) is dict and set(value) == {"schema", "tool", "arguments", "catalog_sha256",
                "profile_sha256", "request_sha256"}
            and value.get("schema") == "hia-agent-worker-request-v1" and value.get("tool") == tool
            and value.get("arguments") == arguments and value.get("catalog_sha256") == catalog_sha256
            and type(value.get("profile_sha256")) is str
            and re.fullmatch(r"[0-9a-f]{64}", value["profile_sha256"]) is not None
            and value.get("request_sha256") == digest(encoded(
                {key: part for key, part in value.items() if key != "request_sha256"})),
            "the original native stdin does not bind this exact public request")
    if operation is not None:
        require(operation.get("request_sha256") == value["request_sha256"],
                "the accepted operation belongs to another original native stdin")
    return value


def validate_worker_completion(value, request, response, profile):
    require(type(value) is dict and value.get("schema") == "hia-agent-worker-report-v1"
            and value.get("complete") is True and value.get("response") == response
            and response.get("status") == "completed" and "operation" not in response
            and all(value.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and all(value.get(key) == profile[key] for key in
                    ("worker_sha256", "backend_sha256", "native_helpers_sha256")),
            "completed public bytes do not belong to the original installed Worker's bound report")


def validate_final_inventory(cases, auxiliary, observed):
    require(len(cases) == 3 and {row.get("name") for row in cases} == {
                "public-rpc-cancel-after-publication", "installed-native-durable-cancel",
                "public-crash-restart-same-key"}, "the complete original lifecycle case inventory changed")
    original = {row["job"]["query"]["job_id"]: row["job"] for row in cases}
    require(len(original) == 3 and not set(original).intersection(auxiliary)
            and observed == {**auxiliary, **original},
            "final jobs contain a replacement or an unaccounted publication")


def wait_native_terminal(query, observe):
    deadline = time.monotonic() + 30
    while True:
        require(time.monotonic() < deadline, "original durable job terminal remains unknown")
        value = observe(query)
        # A late successful return cannot retroactively satisfy this bound.
        require(time.monotonic() < deadline, "original durable job terminal exceeded its observation deadline")
        if value.get("terminal_publication_confirmed") is True:
            return value
        time.sleep(0.05)


def validate_rpc_cancel(reply, identifier):
    require(type(reply) is dict and reply.get("jsonrpc") == "2.0"
            and type(reply.get("id")) is type(identifier) and reply["id"] == identifier
            and "result" not in reply and type(reply.get("error", {}).get("code")) is int
            and reply["error"]["code"] == -32800,
            "public cancellation did not cancel the exact pending RPC identity")


def isolated_component_command(source, module, cache, arguments):
    require(module in ("tools.qualify_hia_job_launch", "tools.qualify_hia_job_cancel"),
            "unexpected component producer")
    # The unchanged cancel producer has two historical sibling imports. Their
    # source bytes and the whole tools import closure are admitted beforehand.
    code = """import importlib.machinery, importlib.util, os, runpy, sys
from pathlib import Path
root, module, cache = sys.argv[1:4]
os.umask(0o022)
sys.pycache_prefix = cache
sys.path.insert(0, root)
spec = importlib.machinery.PathFinder.find_spec('tools', [root])
assert spec is not None and list(spec.submodule_search_locations or []) == [str(Path(root) / 'tools')]
sys.modules['tools'] = importlib.util.module_from_spec(spec)
if spec.loader is not None:
    spec.loader.exec_module(sys.modules['tools'])
if module == 'tools.qualify_hia_job_cancel':
    for name in ('qualify_hia_job_observation', 'qualify_hia_job_observation_status'):
        path = Path(root) / 'tools' / (name + '.py')
        spec = importlib.util.spec_from_file_location(name, path)
        loaded = importlib.util.module_from_spec(spec)
        sys.modules[name] = loaded
        spec.loader.exec_module(loaded)
sys.argv = [module, *sys.argv[4:]]
runpy.run_module(module, run_name='__main__', alter_sys=True)
"""
    return [sys.executable, "-I", "-B", "-c", code, str(source), module,
            str(cache), *map(str, arguments)]


class InputLease:
    """Hold a real owned input open until a native reader reaches the kernel."""

    def __init__(self, path):
        self.path = Path(path)
        self.fd = os.open(path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        self.info = os.fstat(self.fd)
        self.triggered_ns = None
        self.acquired_ns = time.monotonic_ns()
        self.active = False
        self.previous = signal.signal(signal.SIGIO, self._break)
        try:
            require(stat.S_ISREG(self.info.st_mode) and self.info.st_nlink == 1
                    and self.info.st_uid == os.geteuid() and stat.S_IMODE(self.info.st_mode) == 0o600,
                    "lease fixture is not an independently owned private input")
            fcntl.fcntl(self.fd, fcntl.F_SETOWN, os.getpid())
            fcntl.fcntl(self.fd, fcntl.F_SETLEASE, fcntl.F_WRLCK)
            self.active = True
        except BaseException:
            os.close(self.fd)
            self.fd = None
            signal.signal(signal.SIGIO, self.previous)
            raise

    def _break(self, _number, _frame):
        if self.triggered_ns is None:
            self.triggered_ns = time.monotonic_ns()

    def wait(self):
        # This is the original launch race fixture's kernel-barrier bound.
        deadline = time.monotonic() + 5
        while self.triggered_ns is None and time.monotonic() < deadline:
            time.sleep(0.005)
        require(self.triggered_ns is not None, "real Worker did not reach the owned input lease")
        return self.evidence()

    def evidence(self):
        require(self.active and self.fd is not None, "input lease was already released")
        current = fcntl.fcntl(self.fd, fcntl.F_GETLEASE)
        # A read open changes F_GETLEASE to the pending read-lease type while
        # the writer still holds the break. Requiring F_WRLCK here is wrong.
        require(current in (fcntl.F_WRLCK, fcntl.F_RDLCK), "kernel input lease expired")
        identifier = f"{os.major(self.info.st_dev):02x}:{os.minor(self.info.st_dev):02x}:{self.info.st_ino}"
        rows = [line for line in Path("/proc/locks").read_text().splitlines()
                if len(line.split()) == 8 and line.split()[1] == "LEASE"
                and line.split()[4] == str(os.getpid()) and line.split()[5] == identifier]
        require(len(rows) == 1,
                "the original owned kernel lease is no longer published")
        return {"path": str(self.path), "device": self.info.st_dev, "inode": self.info.st_ino,
                "owner_pid": os.getpid(), "acquired_monotonic_ns": self.acquired_ns,
                "break_monotonic_ns": self.triggered_ns, "kernel_lease_type": current,
                "kernel_lock_row": rows[0], "read_open_released": False}

    def close(self):
        if self.fd is None:
            return
        try:
            if self.active:
                if fcntl.fcntl(self.fd, fcntl.F_GETLEASE) != fcntl.F_UNLCK:
                    fcntl.fcntl(self.fd, fcntl.F_SETLEASE, fcntl.F_UNLCK)
                self.active = False
        finally:
            os.close(self.fd)
            self.fd = None
            signal.signal(signal.SIGIO, self.previous)

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class Wire:
    """Capture each actual wire byte and own only this private MCP process."""

    def __init__(self, command, output, number, environment, cwd):
        self.folder = output / ("session-" + str(number))
        self.folder.mkdir(mode=0o700)
        self.input = (self.folder / "stdin").open("xb")
        self.output = (self.folder / "stdout").open("xb")
        self.errors = (self.folder / "stderr").open("xb")
        self.events = (self.folder / "events.jsonl").open("xb")
        self.process = subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.errors, env=environment, cwd=cwd,
            bufsize=0, start_new_session=True)
        try:
            self.pidfd = os.pidfd_open(self.process.pid, 0)
        except BaseException:
            self.process.kill()
            self.process.wait(timeout=10)
            for stream in (self.process.stdin, self.process.stdout, self.input, self.output, self.errors, self.events):
                stream.close()
            raise
        self.command = list(map(str, command))
        self.pending = bytearray()
        self.sequence = 0
        self.closed = False
        self.crashed = False
        try:
            self.request("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                "clientInfo": {"name": "hia-current-native-lifecycle", "version": "1"}})
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
        except BaseException as exc:
            (self.folder / "startup-error.json").write_bytes(encoded(
                {"type": type(exc).__name__, "message": str(exc)}) + b"\n")
            try:
                self.close()
            except BaseException:
                # close retains the observed outcome and any cleanup failure.
                pass
            raise

    def event(self, direction, value):
        self.events.write(encoded({"monotonic_ns": time.monotonic_ns(), "direction": direction,
                                   "value": value}) + b"\n")
        self.events.flush()

    def send(self, value):
        raw = encoded(value) + b"\n"
        self.input.write(raw)
        self.input.flush()
        self.event("send", value)
        self.process.stdin.write(raw)
        self.process.stdin.flush()

    def begin(self, method, params):
        self.sequence += 1
        identifier = "lifecycle-" + str(self.sequence)
        self.send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params})
        return identifier

    def receive(self, deadline):
        while b"\n" not in self.pending:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "public MCP response deadline; original outcome remains unknown")
            ready, _, _ = select.select([self.process.stdout], [], [], remaining)
            require(bool(ready), "public MCP response deadline; original outcome remains unknown")
            raw = os.read(self.process.stdout.fileno(), 65536)
            require(bool(raw), "actual MCP stream closed before its response")
            self.output.write(raw)
            self.output.flush()
            self.pending.extend(raw)
            require(len(self.pending) <= MAX_WIRE, "actual MCP response exceeds its original client bound")
        line, _, rest = self.pending.partition(b"\n")
        self.pending = bytearray(rest)
        value = strict_json(line)
        require(type(value) is dict and value.get("jsonrpc") == "2.0", "invalid actual MCP frame")
        self.event("receive", value)
        return value

    def response(self, identifier, timeout=15):
        deadline = time.monotonic() + timeout
        while True:
            value = self.receive(deadline)
            if "id" not in value:
                require(type(value.get("method")) is str, "malformed actual MCP notification")
                continue
            require(type(value["id"]) is type(identifier) and value["id"] == identifier,
                    "unexpected or duplicate actual MCP response identity")
            require(("result" in value) != ("error" in value), "ambiguous actual MCP outcome")
            return value

    def request(self, method, params, timeout=15):
        value = self.response(self.begin(method, params), timeout)
        require("error" not in value, "actual MCP RPC failed: " + str(value.get("error")))
        return value["result"]

    def crash(self):
        require(self.process.poll() is None, "the owned MCP was already terminal before crash injection")
        self.event("owned_crash", {"pid": self.process.pid, "signal": "SIGKILL", "target": "pidfd"})
        signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
        self.process.wait(timeout=10)
        require(self.process.returncode == -signal.SIGKILL, "owned MCP did not confirm the injected crash")
        self.crashed = True

    def close(self):
        if self.closed:
            return self.receipt
        problems = []
        try:
            if self.pending:
                problems.append("unconsumed bytes after the final matching MCP response")
            if not self.process.stdin.closed:
                self.process.stdin.close()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                problems.append("owned MCP did not close within the original owner bound")
                self.event("owned_close_timeout", {"pid": self.process.pid, "signal": "SIGKILL", "target": "pidfd"})
                try:
                    signal.pidfd_send_signal(self.pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.process.wait(timeout=10)
            # Drain all final bytes, including unexpected extra responses.
            deadline = time.monotonic() + 15
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                    problems.append("owned MCP output never reached a complete EOF")
                    break
                raw = os.read(self.process.stdout.fileno(), 65536)
                if not raw:
                    break
                if "unexpected wire bytes after session closure" not in problems:
                    problems.append("unexpected wire bytes after session closure")
                self.output.write(raw)
            self.process.stdout.close()
        finally:
            os.close(self.pidfd)
            for stream in (self.input, self.output, self.errors, self.events):
                stream.close()
            self.closed = True
            self.receipt = {"argv": self.command, "pid": self.process.pid,
                "exit_code": self.process.returncode, "injected_crash": self.crashed,
                "folder": str(self.folder), "cleanup_errors": problems,
                "files": {name: pin((self.folder / name).read_bytes())
                          for name in ("stdin", "stdout", "stderr", "events.jsonl")}}
            (self.folder / "receipt.json").write_bytes(encoded(self.receipt) + b"\n")
        require(not problems and self.receipt["files"]["stderr"]["bytes"] == 0
                and self.process.returncode == (-signal.SIGKILL if self.crashed else 0),
                "owned MCP did not retain its expected complete terminal outcome")
        return self.receipt


def load_runtime(root, name):
    path = root / "tests" / name
    expected = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                       "show", "HEAD:tests/" + name])
    require(path.read_bytes() == expected, "Runtime helper differs from the frozen source: " + name)
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), path)
    module = importlib.util.module_from_spec(spec)
    # -B still reads a timestamp-valid cache. Execute the bytes just admitted
    # against Git, without reopening a pathname that may now name other bytes.
    exec(compile(expected, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def process_ticks(pid):
    require(type(pid) is int and pid > 1, "invalid owned process identity")
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    end = raw.rfind(b")")
    require(end > 0, "owned process stat is malformed")
    fields = raw[end + 2:].split()
    require(len(fields) >= 20 and fields[19].isdigit(), "owned process start identity is absent")
    return fields[19].decode()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args(argv)
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "lifecycle acceptance requires Python -I -B with assertions enabled")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "the installed native lifecycle profile requires a non-root Linux x86-64 operator")
    require(re.fullmatch(r"[0-9a-f]{64}", args.parent_report_sha256) is not None,
            "the complete parent acceptance report needs an explicit SHA256")
    os.umask(0o077)
    runtime, source, parent_path, output = (path.absolute() for path in
        (args.runtime_source, args.hepta, args.parent_report, args.output))
    for path in (runtime, source, parent_path):
        require(path.resolve(strict=True) == path, "source and receipt paths must be canonical")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source) and not output.is_relative_to(parent_path.parent),
            "lifecycle output must be a new independent canonical directory")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    report = {"schema": "hepta.runtime.current-native-published-job-lifecycle.v2", "status": "HOLD",
        "checks": {}, "commands": [], "cases": [], "auxiliary_calls": [], "transport_sessions": [], "cleanup_errors": [],
        "claims": {"actual_public_rpc_cancellation_after_publication": False,
            "actual_installed_native_durable_cancellation": False,
            "actual_public_same_key_crash_recovery": False,
            "public_durable_job_cancel_route_qualified": False,
            "fourteen_route_catalog_expanded": False, "general_136_routes_replaced": False,
            "whole_worker_qualified": False, "production_activated": False}}
    begun = time.monotonic_ns()
    common = public = consumer = connection = config = binding = installation = None
    watched = {}
    auxiliary_jobs = {}
    auxiliary_requests = {}
    child_handles = []
    active_lease = None
    session_number = control_number = 0
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - begun
        (output / "report.json").write_bytes(encoded(report) + b"\n")

    def capture(path, limit=64 << 20, mode=None, *, package_sha256=None):
        if package_sha256 is None:
            raw = public.ordinary(path, limit, mode=mode)
        else:
            require(limit == 512 << 20 and mode == 0o400,
                    "release package capture has another byte or mode profile")
            raw = release_package(path, package_sha256)
        name = str(path)
        actual = pin(raw)
        require(name not in watched or watched[name]["pin"] == actual, "bound input changed: " + name)
        watched[name] = {"pin": actual, "limit": limit, "mode": mode, "package_sha256": package_sha256}
        return raw

    def unchanged():
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "frozen source identity changed")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "frozen Python import bytes changed")
        for name, row in watched.items():
            raw = (public.ordinary(Path(name), row["limit"], mode=row["mode"])
                   if row["package_sha256"] is None
                   else release_package(Path(name), row["package_sha256"]))
            require(pin(raw) == row["pin"], "complete installed input changed: " + name)

    def record_call(value):
        common.record(journal, value)

    def close_connection():
        nonlocal connection
        if connection is not None:
            selected, connection = connection, None
            try:
                return selected.close()
            finally:
                if hasattr(selected, "receipt"):
                    report["transport_sessions"].append(selected.receipt)
                save()

    def open_connection():
        nonlocal connection, session_number
        require(connection is None, "one owned MCP must close before its successor starts")
        session_number += 1
        try:
            connection = Wire(command, output, session_number, environment, source)
        except BaseException:
            receipt = output / ("session-" + str(session_number)) / "receipt.json"
            if receipt.exists():
                report["transport_sessions"].append(strict_json(receipt.read_bytes()))
            save()
            raise
        return connection

    def domain_call(tool, arguments, timeout=15):
        result = connection.request("tools/call", {"name": tool, "arguments": arguments}, timeout)
        return MCPStdio._domain_result(result)

    def expected_jobs():
        original = {row["job"]["query"]["job_id"]: row["job"] for row in report["cases"] if "job" in row}
        require(not set(original).intersection(auxiliary_jobs), "auxiliary and original job identities overlap")
        return {**auxiliary_jobs, **original}

    def original_worker_input(entry, tool, arguments, accepted=None):
        raw = public.ordinary(Path(entry["query"]["job_dir"]) / "stdin.bin", 1 << 20, mode=0o600)
        value = validate_worker_request(strict_json(raw), tool, arguments,
            config["hia_worker"]["catalog_sha256"], None if accepted is None else accepted.get("operation", {}))
        if accepted is not None:
            require(accepted.get("operation", {}).get("job_id") == entry["query"]["job_id"]
                    and accepted.get("operation", {}).get("host") == HOST
                    and accepted.get("request_id") == "hia_" + value["request_sha256"],
                    "accepted request identity differs from its original native stdin")
        return value, pin(raw)

    def completed_worker_readback(entry, tool, arguments, response, accepted=None):
        observed = terminal(entry["query"])
        require(observed["terminal"]["exit_code"] == 0 and observed["terminal"].get("cancelled") is False
                and observed["observation"].get("state") == "succeeded",
                "the original native Worker did not finish successfully")
        request, request_pin = original_worker_input(entry, tool, arguments, accepted)
        remote = Path(entry["query"]["job_dir"])
        streams = {name: public.ordinary(remote / (name + ".log"), 1 << 20, mode=0o600)
                   for name in ("stdout", "stderr")}
        public.validate_output_counts(observed["terminal"], streams)
        require(streams["stderr"] == b"", "original completed Worker emitted stderr")
        value = strict_json(streams["stdout"])
        validate_worker_completion(value, request, response, config["hia_worker"])
        return {"terminal": observed, "worker_stdin": request_pin,
                "worker_stdout": pin(streams["stdout"]), "worker_stderr": pin(streams["stderr"]),
                "request": request, "report": value}

    def completed_call(tool, arguments):
        # Discovery and artifact-page reads have their own real native jobs.
        # Admit each new request once, then hold its complete inventory fixed.
        require(tool in ("hia_describe", "hia_read"), "unexpected auxiliary public request")
        before = jobs()
        require(before == expected_jobs(), "unaccounted job appeared before an auxiliary request")
        key = digest(encoded({"tool": tool, "arguments": arguments}))
        known = auxiliary_requests.get(key)
        identifier = None if known is None else known["job_id"]
        published = None if known is None else before
        accepted = None if known is None else known.get("accepted")
        row = {"tool": tool, "arguments": arguments, "before_jobs": before, "polls": []}
        report["auxiliary_calls"].append(row)
        save()
        deadline = time.monotonic() + 180
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "same-key public observation did not complete in the original client budget")
            value = domain_call(tool, arguments, min(15, remaining))
            require(time.monotonic() < deadline, "public completion returned after its original client deadline")
            after = jobs()
            if published is None:
                identifier = validate_new_auxiliary_job(before, after)
                published = after
                original_worker_input(after[identifier], tool, arguments,
                                      value if value.get("status") == "accepted" else None)
                auxiliary_jobs[identifier] = after[identifier]
                auxiliary_requests[key] = {"job_id": identifier}
            require(after == published, "auxiliary same-key poll published or changed another job")
            if value.get("status") == "accepted":
                if accepted is None:
                    original_worker_input(after[identifier], tool, arguments, value)
                    accepted = value
                    auxiliary_requests[key]["accepted"] = value
                validate_replay(accepted, value, published, after)
            row["polls"].append({"response": value, "jobs": after})
            save()
            if value.get("status") == "completed":
                readback = completed_worker_readback(after[identifier], tool, arguments, value, accepted)
                require(jobs() == published, "completed auxiliary readback changed the original jobs")
                row.update(job_id=identifier, worker_readback=readback, status="PASS")
                save()
                return value
            require(value.get("status") == "accepted", "auxiliary request did not complete its original job")
            time.sleep(0.05)

    def complete_published(row, published):
        require(jobs() == published, "unaccounted job appeared before same-key completion")
        def poll(tool, arguments):
            deadline = time.monotonic() + 180
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "same-key public observation did not complete in the original client budget")
                value = domain_call(tool, arguments, min(15, remaining))
                require(time.monotonic() < deadline, "public completion returned after its original client deadline")
                validate_published_poll(row["accepted"], value, published, jobs())
                if value.get("status") == "completed":
                    return value
                time.sleep(0.05)
        checked = ToolClient(poll, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", journal=record_call)
        result = checked.call("hia_artifact", row["arguments"])
        readback = completed_worker_readback(row["job"], "hia_artifact", row["arguments"], result, row["accepted"])
        require(jobs() == published, "same-key completion readback changed the complete published jobs")
        return result, readback

    def jobs():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.resolve(strict=True) == folder and folder.is_dir(), "owned job directory changed")
        result = {}
        paths = sorted(folder.iterdir())
        require(len(paths) <= 4096, "private lifecycle inventory exceeds its complete bound")
        for path in paths:
            require(path.name.endswith(".json"), "unexpected member in the private immutable job inventory")
            raw = public.ordinary(path, 4 << 20, mode=0o600)
            row = strict_json(raw)
            query = consumer.job_query(row, config, installation, target)
            require(path.name == query["job_id"] + ".json", "job record name differs from its durable identity")
            result[query["job_id"]] = {"record": row, "pin": pin(raw), "query": query}
        return result

    def native_control(query, cancelling=False):
        nonlocal control_number
        role = "hia-job-cancel" if cancelling else "hia-job-observation"
        binary = controller / role
        require(pin(public.ordinary(binary, 2 << 20)) == binding["roles"][role], "actual native role changed")
        packet = consumer.observation_frame(query)
        if cancelling:
            images = [public.ordinary(controller / name, 1 << 20)
                      for name in ("hia-worker-prepare", "hia-job-receipt")]
            require(all(pin(raw) == binding["roles"][name] for name, raw in
                        zip(("hia-worker-prepare", "hia-job-receipt"), images)), "actual cancel authority changed")
            packet = consumer.cancellation_frame(query, *images)
        control_number += 1
        label = "native-control-" + str(control_number)
        try:
            row = consumer.capture_owned([binary], output, label, cwd=private,
                env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=packet)
        finally:
            retained = output / (label + ".command.json")
            if retained.exists():
                report["commands"].append(strict_json(retained.read_bytes()))
            save()
        require(row["stderr"]["bytes"] == 0, "actual native control emitted stderr")
        value = strict_json(public.ordinary(output / (label + ".stdout"), 8 << 20))
        require(value.get("job_id") == query["job_id"], "native control selected another job")
        return value

    def terminal(query):
        value = wait_native_terminal(query, native_control)
        public.validate_observation(value, query["job_id"])
        remote = Path(query["job_dir"])
        request_raw = public.ordinary(remote / "request.json", 4 << 20, mode=0o600)
        request = strict_json(request_raw)
        require(all(request.get(name) == part for name, part in query.items()),
                "original remote request differs from the admitted durable record")
        terminal_raw = public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
        witness_raw = public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600)
        witnessed = public.validate_witness(request, terminal_raw, strict_json(witness_raw), query["job_id"])
        require(witnessed["exit_code"] == value["exit_code"], "native status differs from witnessed terminal bytes")
        return {"observation": value, "terminal": witnessed, "request": pin(request_raw),
                "terminal_bytes": pin(terminal_raw), "witness_bytes": pin(witness_raw)}

    def publish_blocked(name, session):
        nonlocal active_lease
        path = input_directory / (name + ".txt")
        raw = ("owned-current-native-lifecycle/" + name + "/" + nonce + "\n").encode()
        with path.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        path.chmod(0o600)
        arguments = session.arguments(context=False, artifact_profile=session.profiles["artifact"],
            source={"kind": "path", "path": str(path), "expected_sha256": digest(raw), "max_bytes": len(raw)})
        before = jobs()
        require(before == expected_jobs(), "unaccounted job appeared before an original lifecycle request")
        active_lease = InputLease(path)
        row = {"name": name, "input": {"path": str(path), **pin(raw)}, "arguments": arguments,
               "before_jobs": before, "status": "HOLD"}
        report["cases"].append(row)
        save()
        admitted = ToolClient(domain_call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                              journal=record_call)
        accepted = admitted.call("hia_artifact", arguments, expected_status="accepted")
        lease = active_lease.wait()
        after = jobs()
        added = set(after) - set(before)
        operation = accepted.get("operation", {})
        identifier = operation.get("job_id")
        require(added == {identifier} and operation.get("host") == HOST
                and all(after[key] == value for key, value in before.items()),
                "public call did not publish exactly one original durable job")
        query = after[identifier]["query"]
        remote = Path(query["job_dir"])
        request_raw = public.ordinary(remote / "request.json", 4 << 20, mode=0o600)
        owner_raw = public.ordinary(remote / "started.json", 4 << 20, mode=0o600)
        child_raw = public.ordinary(remote / "child.json", 4 << 20, mode=0o600)
        request, owner, child = map(strict_json, (request_raw, owner_raw, child_raw))
        require(all(request.get(key) == value for key, value in query.items())
                and owner.get("job_id") == identifier and owner.get("launch_nonce") == request.get("launch_nonce")
                and owner.get("supervisor_uid") == os.geteuid()
                and owner.get("supervisor_identity") == {"kind": "proc_start_ticks",
                    "value": process_ticks(owner.get("supervisor_pid"))}
                and child.get("identity") == {"kind": "proc_start_ticks", "value": process_ticks(child.get("pid"))},
                "the blocked Worker is not the original published owner and child")
        handle = os.pidfd_open(child["pid"], 0)
        child_handles.append(handle)
        require(not select.select([handle], [], [], 0)[0]
                and not (remote / "exit.json").exists() and not (remote / "exit.witness.json").exists()
                and not (remote / "cancel-request.json").exists(),
                "blocked published Worker is already terminal or cancelled")
        row.update(accepted=accepted, job=after[identifier], published_jobs=after,
            lease=lease, original_request=pin(request_raw), original_owner=owner,
            original_owner_bytes=pin(owner_raw), original_child=child, original_child_bytes=pin(child_raw))
        save()
        return row, raw, handle

    def release_input(row):
        nonlocal active_lease
        row["lease_before_release"] = active_lease.evidence()
        active_lease.close()
        active_lease = None
        row["released_monotonic_ns"] = time.monotonic_ns()
        save()

    def complete_artifact(row, raw, handle):
        result, readback = complete_published(row, row["published_jobs"])
        expected = result.get("result", {})
        require(expected.get("artifact", {}).get("sha256") == digest(raw)
                and expected.get("byte_length") == str(len(raw))
                and expected.get("content_admitted_as_program") is False
                and expected.get("execution_authority_granted") is False,
                "public resumed Worker returned another artifact or authority")
        require(session.read(expected["artifact"]) == raw, "public artifact pages differ from the owned input")
        require(jobs() == expected_jobs() and bool(select.select([handle], [], [], 0)[0]),
                "artifact page reads changed unaccounted jobs or the original child remains alive")
        row.update(completed=result, confirmed_terminal=readback["terminal"], worker_readback=readback, status="PASS")
        save()
        return result

    try:
        save()
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py")
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py")
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py")
        mode8 = load_runtime(runtime, "hia_current_native_installation.py")
        require(Path(__file__).absolute() == runtime / "tests/hia_current_native_lifecycle.py"
                and Path(__file__).read_bytes() == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(runtime), "show", args.expected_runtime_source + ":tests/hia_current_native_lifecycle.py"]),
                "lifecycle observer differs from the exact Runtime source")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import Session, ToolClient
        from tools.qualify_hia_mcp_service_owner import bridge_child
        parent_raw = capture(parent_path, 64 << 20)
        require(digest(parent_raw) == args.parent_report_sha256, "parent report differs from the explicit complete pin")
        parent = validate_parent(strict_json(parent_raw), args.expected_runtime_source, args.expected_hepta_source)
        require(parent["sources"] == report["sources"], "parent source trees differ")
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        default_raw = capture(parent_path.parent / "default-distribution/result.json", 64 << 20)
        require(pin(default_raw) == parent["public_default_report"], "original public-build receipt changed")
        defaults = consumer.validate_default_report(strict_json(default_raw), args.expected_hepta_source)
        selected = parent["distribution_inputs"][0]
        package_raw = capture(Path(selected["package"]), 512 << 20, 0o400,
                              package_sha256=selected["package_sha256"])
        require(digest(package_raw) == selected["package_sha256"], "the actual installed package changed")
        members, _ = collection_members(package_raw, digest(package_raw))
        require({name: consumer.content(value) for name, value in members.items()} == selected["members"],
                "parent distribution members differ from the complete package")
        depot = Path(selected["depot"])
        require({path.name for path in depot.iterdir()} == set(members), "ordinary installed package inventory changed")
        for name, value in members.items():
            require(pin(capture(depot / name, 512 << 20, value["mode"])) == consumer.content(value),
                    "ordinary installed native member changed: " + name)
        require(pin(capture(Path(selected["compiler"]), 64 << 20)) == consumer.content(defaults[0]["actual_compiler"])
                and pin(capture(Path(selected["cold_report"]), 64 << 20)) == consumer.content(defaults[0]["actual_cold"]),
                "the parent compiler or completed cold report changed")
        base = strict_json(capture(parent_path.parent / "private/input-runtime-config.json", 64 << 20, 0o600))
        installation = parent_path.parent / "private/native-installation"
        catalog = capture(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        original_config_path, original_config, manifest_path, binding = public.installed_binding(installation, base, catalog)
        require(binding == parent["installed_binding"], "the real nineteen-role installation changed")
        controller = Path(binding["controller_directory"])
        for name in binding["roles"]:
            capture(controller / name, public.ROLE_LIMITS.get(name, 1 << 20))
        for name in ("runtime-config.json", "worker.json", "hia-agent-worker"):
            capture(installation / name, 64 << 20)
        capture(manifest_path, 16384)
        admission = mode8.admit_installation(acceptance=parent, acceptance_output=parent_path.parent,
            runtime=runtime, source=source, public=public, common=common, consumer=consumer,
            expected=parent["worker_installation_admission"])
        require(admission["native_record"] == parent["worker_install_receipt"]
                and admission["native_trace"]["execution"] == parent["worker_install_trace"],
                "the actual native installer receipt or execution trace changed")
        report["worker_installation_admission"] = admission
        capture(parent_path.parent / "native-worker-install.exec.trace", 64 << 20)
        report["installed_binding"] = binding
        report["distribution"] = selected
        report["checks"]["same_source_parent_package_compiler_cold_and_installation_read_back"] = True
        target = original_config["hosts"][HOST]["ssh_target"]
        require(original_config["hia_worker"]["timeout_seconds"] == 120,
                "the existing Worker deadline must remain unchanged")
        config = copy.deepcopy(original_config)
        config["state_dir"] = str(private / "controller-state")
        config_path = private / "runtime-config.json"
        config_path.write_bytes(encoded(config) + b"\n")
        require({key: value for key, value in config.items() if key != "state_dir"}
                == {key: value for key, value in original_config.items() if key != "state_dir"},
                "lifecycle configuration changed installed authority")
        report["private_config"] = {"path": str(config_path), **pin(config_path.read_bytes()),
                                    "only_changed_field": "state_dir"}
        selected_profile = mode8.bind_runtime_config(admission=admission, runtime_config=config_path,
            source=source, public=public)
        report["current_installed_profile"] = selected_profile
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        service = depot / "hia-mcp-service"
        command = [service, config_path, digest(config_path.read_bytes()), manifest_path,
                   binding["controller_manifest_sha256"]]
        report["original_producer_sources"] = {}
        launch_producer_sha256 = None
        for name, expected in FROZEN_PRODUCERS.items():
            raw = capture(source / name, 1 << 20)
            actual = digest(raw)
            if name == LAUNCH_PRODUCER:
                require(actual in (expected, CURRENT_LAUNCH_PRODUCER_SHA256),
                        "launch producer is outside both exact source domains")
                launch_producer_sha256 = actual
            else:
                require(actual == expected, "original component producer changed: " + name)
            report["original_producer_sources"][name] = pin(raw)
        corpus_raw = capture(source / LAUNCH_CORPUS, 4 << 20)
        require(digest(corpus_raw) == LAUNCH_CORPUS_SHA256, "the original launch name corpus changed")
        corpus = strict_json(corpus_raw)
        names = sorted({row["name"] for row in corpus["rows"]})
        require(len(names) == 114 and len(corpus["rows"]) == 228, "original launch corpus is incomplete")
        selected_names = launch_case_names(names, launch_producer_sha256)
        report["launch_producer_profile"] = {
            "producer_sha256": launch_producer_sha256, "original_pairs": 114,
            "current_additional_cases": selected_names[114:],
            "required_pairs": len(selected_names), "required_rows": len(selected_names) * 2,
        }
        report["launch_corpus"] = {"path": LAUNCH_CORPUS, **pin(corpus_raw),
                                  "historical_success_inherited": False, "used_only_as_case_name_inventory": True}
        runtime_source = runtime / "src/mcp/runtime/jobs.rs"
        runtime_pin = digest(capture(runtime_source, 4 << 20))
        component_runs = (
            ("launch", "tools.qualify_hia_job_launch", ["--executable", controller / "hia-job-launch",
                "--runtime-source", runtime_source, "--encoder", controller / "hia-worker-prepare",
                "--writer", controller / "hia-job-receipt", "--supervisor", controller / "hia-job-supervisor",
                "--output", output / "original-launch", "--large"]),
            ("cancel", "tools.qualify_hia_job_cancel", ["--binary", controller / "hia-job-cancel",
                "--runtime-source", runtime_source, "--authority", controller / "hia-worker-prepare",
                "--writer", controller / "hia-job-receipt", "--output", output / "original-cancel"]),
        )
        for label, module, arguments in component_runs:
            cache = private / (label + "-import-cache")
            cache.mkdir(mode=0o700)
            try:
                consumer.capture_owned(isolated_component_command(source, module, cache, arguments),
                    output, "original-" + label, cwd=source, env=environment, timeout=3600)
            finally:
                captured = output / ("original-" + label + ".command.json")
                if captured.exists():
                    report["commands"].append(strict_json(captured.read_bytes()))
                save()
            actual = strict_json(public.ordinary(output / ("original-" + label) / "result.json", 64 << 20))
            checked = (validate_launch_report(actual, names, binding["roles"], runtime_pin,
                       producer_sha256=launch_producer_sha256) if label == "launch"
                       else validate_cancel_report(actual, binding["roles"], runtime_pin))
            report["checks"]["original_full_" + label + "_producer_with_installed_images"] = checked
            save()
        unchanged()
        nonce = os.urandom(16).hex()
        input_root = parent_path.parent / "private/inputs"
        require(str(input_root) in config["hia_worker"]["artifact_roots"], "installed artifact root changed")
        input_directory = input_root / ("lifecycle-" + nonce)
        input_directory.mkdir(mode=0o700)
        report["private_input_directory"] = str(input_directory)
        open_connection()
        listed = connection.request("tools/list", {})
        require({row["name"] for row in listed.get("tools", [])}
                == {row["name"] for row in strict_json(catalog)["tools"]}
                   | {"request_history", "request_archive", "usage_stats"}
                and not listed.get("nextCursor"), "this lifecycle profile requires the unchanged fourteen public routes")
        completed_client = ToolClient(completed_call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                                      journal=record_call)
        session = Session(completed_client, prefix="native-lifecycle-" + nonce)
        report["discovery_jobs"] = jobs()
        require(report["discovery_jobs"] == auxiliary_jobs, "initial discovery jobs are not fully accounted for")

        row, raw, handle = publish_blocked("public-rpc-cancel-after-publication", session)
        original_jobs = jobs()
        lock_path = Path(config["state_dir"]) / "controller.owner.lock"
        lock = os.open(lock_path, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            info = os.fstat(lock)
            require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                    and info.st_mode & 0o077 == 0, "unsafe private controller transaction lock")
            fcntl.lockf(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            identifier = connection.begin("tools/call", {"name": "hia_artifact", "arguments": row["arguments"]})
            deadline = time.monotonic() + 10
            child = None
            while child is None and time.monotonic() < deadline:
                child = bridge_child(connection.process.pid)
                if child is None:
                    time.sleep(0.01)
            require(child is not None, "the same-key public observation did not enter its real native bridge")
            connection.request("ping", {}, timeout=5)
            connection.send({"jsonrpc": "2.0", "method": "notifications/cancelled",
                             "params": {"requestId": identifier}})
            cancelled = connection.response(identifier, timeout=5)
            validate_rpc_cancel(cancelled, identifier)
            row["public_cancel"] = {"rpc_id": identifier, "response": cancelled, "bridge_pid": child,
                                    "scope": "pending_rpc_only_after_durable_publication"}
            require(jobs() == original_jobs and not select.select([handle], [], [], 0)[0]
                    and not (Path(row["job"]["query"]["job_dir"]) / "cancel-request.json").exists(),
                    "RPC cancellation terminated or republished the original durable job")
            row["lease_after_rpc_cancel"] = active_lease.evidence()
        finally:
            os.close(lock)
        release_input(row)
        complete_artifact(row, raw, handle)
        report["claims"]["actual_public_rpc_cancellation_after_publication"] = True
        report["checks"]["rpc_cancellation_preserves_published_job_then_exact_artifact_completion"] = True

        row, raw, handle = publish_blocked("installed-native-durable-cancel", session)
        cancel = native_control(row["job"]["query"], cancelling=True)
        validate_cancel_ack(cancel, row["job"]["query"], row["original_owner"])
        row["native_cancel"] = cancel
        row["scope"] = "installed_role_component_on_actual_public_job_not_public_cancel_route"
        # The signal acknowledgement is deliberately insufficient. Read the
        # original remote publication and witness after the owner has settled.
        observed = terminal(row["job"]["query"])
        require(observed["terminal"].get("cancelled") is True
                and observed["observation"].get("state") == "cancelled"
                and select.select([handle], [], [], 0)[0], "actual durable job termination is unconfirmed")
        cancel_receipt = strict_json(public.ordinary(Path(row["job"]["query"]["job_dir"]) / "cancel-request.json",
                                                    4 << 20, mode=0o600))
        require(cancel_receipt.get("job_id") == row["job"]["query"]["job_id"]
                and cancel_receipt.get("launch_nonce") == row["original_owner"]["launch_nonce"],
                "durable cancellation receipt is for another original job")
        row.update(confirmed_terminal=observed, cancellation_receipt=cancel_receipt, status="PASS")
        release_input(row)
        report["claims"]["actual_installed_native_durable_cancellation"] = True
        report["checks"]["installed_native_cancel_requires_original_terminal_and_witness"] = True

        row, raw, handle = publish_blocked("public-crash-restart-same-key", session)
        original_jobs = jobs()
        row["lease_before_crash"] = active_lease.evidence()
        connection.crash()
        close_connection()
        require(jobs() == original_jobs and not select.select([handle], [], [], 0)[0],
                "controller crash changed or stopped the original durable Worker")
        open_connection()
        replay = domain_call("hia_artifact", row["arguments"])
        validate_replay(row["accepted"], replay, original_jobs, jobs())
        row["public_restart_observation"] = replay
        row["lease_after_restart"] = active_lease.evidence()
        release_input(row)
        completed = complete_artifact(row, raw, handle)
        original_jobs = jobs()
        duplicate, duplicate_readback = complete_published(row, original_jobs)
        require(duplicate == completed and jobs() == original_jobs,
                "completed same-key replay changed response bytes or durable job inventory")
        row["completed_duplicate"] = duplicate
        row["completed_duplicate_worker_readback"] = duplicate_readback
        report["claims"]["actual_public_same_key_crash_recovery"] = True
        report["checks"]["crash_restart_reuses_original_live_job_and_completed_response"] = True
        close_connection()
        final_jobs = jobs()
        validate_final_inventory(report["cases"], auxiliary_jobs, final_jobs)
        report["auxiliary_jobs"] = auxiliary_jobs
        report["final_jobs"] = {identifier: {**entry, "terminal_readback": terminal(entry["query"])}
                                for identifier, entry in final_jobs.items()}
        require(jobs() == final_jobs, "final original terminal readback changed the complete job inventory")
        unchanged()
        require(public.installed_binding(installation, base, catalog)[3] == binding,
                "actual native installation changed during lifecycle acceptance")
        report["checks"]["final_original_jobs_sources_and_installed_bytes_read_back"] = True
        report["watched_complete_inputs"] = watched
        mode8.admit_installation(acceptance=parent, acceptance_output=parent_path.parent,
            runtime=runtime, source=source, public=public, common=common, consumer=consumer, expected=admission)
        require(mode8.bind_runtime_config(admission=admission, runtime_config=config_path,
            source=source, public=public) == selected_profile, "lifecycle installed selection changed")
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if active_lease is not None:
            try:
                active_lease.close()
            except BaseException as exc:
                report["cleanup_errors"].append("owned input lease: " + str(exc))
        try:
            close_connection()
        except BaseException as exc:
            report["cleanup_errors"].append("owned MCP: " + str(exc))
        if config is not None and binding is not None:
            try:
                remaining = jobs()
                report["cleanup_original_jobs"] = {}
                for identifier, entry in remaining.items():
                    row = {"query": entry["query"]}
                    try:
                        observed = native_control(entry["query"])
                        if observed.get("terminal_publication_confirmed") is not True:
                            row["cancel"] = native_control(entry["query"], cancelling=True)
                        row["terminal"] = terminal(entry["query"])
                    except BaseException as exc:
                        row["error"] = str(exc)
                        report["cleanup_errors"].append("original job " + identifier + ": " + str(exc))
                    report["cleanup_original_jobs"][identifier] = row
            except BaseException as exc:
                report["cleanup_errors"].append("original job inventory: " + str(exc))
        for handle in child_handles:
            os.close(handle)
        journal.close()
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        save()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
