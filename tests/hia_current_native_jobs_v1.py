#!/usr/bin/env python3
"""Qualify the real installed default16 service and original Worker lifecycle.

The parent installation must come from the complete same-source current-native
consumer under the explicitly selected native-mode8-v1 receipt profile. This
successor retains every original 114-pair launch and 79-case cancellation
producer and the three existing real-Worker cases. Two additional cases exercise
versioned public durable cancellation, including a private MCP restart.

The real installed Worker remains blocked on an owned input kernel lease. Its
entry, embedded evaluate-full launcher, capsule, actual sealed process image,
original request, owner nonce and terminal publications are read independently.
No pause ELF substitutes for the Worker. The original fourteen-route consumer
and the broad Rust-runtime catalog remain separately scoped.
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
import struct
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
    "tools/qualify_hia_mcp_job_control_v1_lifecycle.py": "9f6537f6970db7c0f4a9f1e4acc50727e686a3a5bb1056f01ef53276ab5b1834",
}
LAUNCH_CORPUS = "docs/qualification/hia-job-launch-executable-capture-20261127-2ac5/full-report.json"
LAUNCH_CORPUS_SHA256 = "a6a2914848ef16c77cf8c2a2a922e3b2e3ed4fc0f6355019bfd77c57725b4724"
LAUNCH_ORACLE_SHA256 = "6f0836c7877dca4b0b9466375c52674b15524b226ee2fef8cfed1ce9241f2626"
PARENT_CHECKS = (
    "both_public_builds_installs_and_full_source_rebuilds",
    "ordinary_native_worker_install_and_nineteen_roles",
    "all_eleven_hia_tools_and_three_metadata_routes",
    "native_restart_exact_response_without_new_job",
    "native_owner_original_custody_pending_cancel_and_descriptor_recovery",
    "final_source_and_installed_bytes_retained",
)
HOST = "public_native"
CONTRACT = "hepta.hia.job-control.v1"
CONTROL_NAMES = frozenset(("hia_job_status_v1", "hia_job_cancel_v1"))
CASE_NAMES = (
    "public-rpc-cancel-after-publication",
    "installed-native-durable-cancel",
    "public-crash-restart-same-key",
    "public-durable-cancel-after-publication",
    "public-durable-cancel-after-mcp-restart",
)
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


def validate_parent(value, runtime_head, hepta_head):
    require(type(value) is dict
            and value.get("schema") == "hepta.runtime.current-native-installed-consumer.v1"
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
    selection = value.get("current_installed_profile_selection")
    require(type(value.get("worker_install_result_profile")) is str
            and value["worker_install_result_profile"] == "native-mode8-v1"
            and type(selection) is dict
            and selection.get("schema") == "hepta.hia.job-control-installed-selection.v1"
            and selection.get("contract") == CONTRACT
            and selection.get("source_head") == hepta_head
            and selection.get("selected_worker_protocol") == "03"
            and selection.get("selected_installed_entry") == "hia-mcp-service"
            and selection.get("private_controller_state_selected") is False,
            "the parent must explicitly bind its actual mode-8 default16 installation profile")
    require(type(value.get("current_install_result_files")) is dict
            and len(value["current_install_result_files"]) == 10
            and type(value.get("worker_install_receipt")) is dict
            and len(value["worker_install_receipt"]) == 21,
            "the explicit mode-8 consumer requires its actual complete result and ten installation files")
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


def validate_launch_report(value, original_names, roles, runtime_source_pin):
    require(value.get("schema") == "hepta.hia.job-launch-qualification.v1"
            and value.get("success") is True and value.get("status") == "COMPONENT_QUALIFIED"
            and value.get("scope") == "FULL_LAUNCH_COMPONENT" and value.get("requested_cases") == []
            and value.get("behavior_pairs_passed") is True and value.get("exec_trace_qualified") is True
            and type(value.get("cases")) is int and value["cases"] == 114
            and value.get("runtime_source_sha256") == runtime_source_pin
            and value.get("oracle_sha256") == LAUNCH_ORACLE_SHA256
            and value.get("executable_sha256") == roles["hia-job-launch"]["sha256"]
            and value.get("images") == {key: roles[name]["sha256"] for key, name in (
                ("encoder", "hia-worker-prepare"), ("writer", "hia-job-receipt"),
                ("supervisor", "hia-job-supervisor"))},
            "the full original launch comparison or its actual role binding failed")
    rows = value.get("rows")
    require(type(rows) is list and len(rows) == 228
            and Counter((row.get("name"), type(row.get("native")), row.get("native")) for row in rows)
                == Counter((name, bool, side) for name in original_names for side in (False, True)),
            "original launch pairs were omitted, duplicated or replaced")
    return {"pairs": 114, "rows": len(rows), "oracle_sha256": LAUNCH_ORACLE_SHA256}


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
            and exact_json(value.get("arguments"), arguments) and value.get("catalog_sha256") == catalog_sha256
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
            and value.get("complete") is True and exact_json(value.get("response"), response)
            and response.get("status") in ("completed", "rejected") and "operation" not in response
            and all(value.get(key) == request[key] for key in
                    ("tool", "request_sha256", "profile_sha256", "catalog_sha256"))
            and all(value.get(key) == profile[key] for key in
                    ("worker_sha256", "backend_sha256", "native_helpers_sha256")),
            "completed public bytes do not belong to the original installed Worker's bound report")


def validate_final_inventory(cases, auxiliary, observed):
    require(len(cases) == len(CASE_NAMES) and {row.get("name") for row in cases} == set(CASE_NAMES),
            "the original three and additional two lifecycle cases must all remain present")
    original = {row["job"]["query"]["job_id"]: row["job"] for row in cases}
    require(len(original) == len(CASE_NAMES) and not set(original).intersection(auxiliary)
            and exact_json(observed, {**auxiliary, **original}),
            "final jobs contain a replacement or an unaccounted publication")


def wait_native_terminal(query, observe, *, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 30
    while True:
        require(time.monotonic() < deadline, "original durable job terminal remains unknown")
        value = observe(query)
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
        # Preserve the original five-second kernel-barrier budget. A late signal
        # or late evidence read cannot turn an expired observation into success.
        started = time.monotonic_ns()
        deadline = started + 5_000_000_000
        while self.triggered_ns is None and time.monotonic_ns() < deadline:
            time.sleep(0.005)
        require(type(self.triggered_ns) is int
                and self.acquired_ns <= self.triggered_ns < deadline,
                "real Worker did not reach the owned input lease within five seconds")
        evidence = self.evidence()
        evidence["wait_started_monotonic_ns"] = started
        evidence["wait_deadline_monotonic_ns"] = deadline
        require(time.monotonic_ns() < deadline, "complete kernel lease evidence exceeded five seconds")
        return evidence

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
            os.set_blocking(self.process.stdin.fileno(), False)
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

    def send(self, value, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + 15
        raw = encoded(value) + b"\n"
        require(len(raw) <= MAX_WIRE, "actual MCP request exceeds its original client bound")
        self.event("send_intent", {"bytes": len(raw), "sha256": digest(raw), "value": value})
        count = 0
        while count < len(raw):
            remaining = deadline - time.monotonic()
            require(remaining > 0, "public MCP send deadline; original outcome remains unknown")
            require(bool(select.select([], [self.process.stdin], [], remaining)[1]),
                    "public MCP send deadline; original outcome remains unknown")
            try:
                sent = os.write(self.process.stdin.fileno(), raw[count:count + 65536])
            except BlockingIOError:
                continue
            require(sent > 0, "actual MCP input closed before complete dispatch")
            self.input.write(raw[count:count + sent])
            self.input.flush()
            count += sent
        self.event("send", value)
        require(time.monotonic() < deadline, "complete MCP dispatch capture exceeded its original deadline")

    def begin(self, method, params, deadline=None):
        self.sequence += 1
        identifier = "lifecycle-" + str(self.sequence)
        self.send({"jsonrpc": "2.0", "id": identifier, "method": method, "params": params}, deadline)
        return identifier

    def receive(self, deadline):
        require(time.monotonic() < deadline, "public MCP receive deadline; original outcome remains unknown")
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
        require(time.monotonic() < deadline, "complete buffered MCP response exceeded its original deadline")
        return value

    def response(self, identifier, timeout=15, *, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + timeout
        while True:
            value = self.receive(deadline)
            if "id" not in value:
                require(type(value.get("method")) is str, "malformed actual MCP notification")
                continue
            require(type(value["id"]) is type(identifier) and value["id"] == identifier,
                    "unexpected or duplicate actual MCP response identity")
            require(("result" in value) != ("error" in value), "ambiguous actual MCP outcome")
            require(time.monotonic() < deadline, "complete MCP response identity check exceeded its original deadline")
            return value

    def request(self, method, params, timeout=15):
        deadline = time.monotonic() + timeout
        identifier = self.begin(method, params, deadline)
        value = self.response(identifier, deadline=deadline)
        require("error" not in value, "actual MCP RPC failed: " + str(value.get("error")))
        require(time.monotonic() < deadline, "complete actual MCP request exceeded its original deadline")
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
    spec.loader.exec_module(module)
    return module


def process_ticks(pid):
    require(type(pid) is int and pid > 1, "invalid owned process identity")
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    end = raw.rfind(b")")
    require(end > 0, "owned process stat is malformed")
    fields = raw[end + 2:].split()
    require(len(fields) >= 20 and fields[19].isdigit(), "owned process start identity is absent")
    return fields[19].decode()



def worker_entry_sections(entry):
    """Decode the actual entry's original HIAWEC01 footer without reopening it."""
    require(type(entry) is bytes and 184 <= len(entry) <= 1 << 20
            and entry[:7] == b"\x7fELF\x02\x01\x01"
            and int.from_bytes(entry[18:20], "little") == 62,
            "installed Worker entry is not its bounded x86-64 ELF")
    length = struct.unpack_from("<Q", entry, len(entry) - 8)[0]
    require(104 <= length <= 1 << 20 and length <= len(entry) - 184,
            "installed Worker configuration length exceeds its original entry bounds")
    raw = entry[-8 - length:-8]
    require(raw[:8] == b"HIAWEC01" and struct.unpack_from("<Q", raw, 8)[0] == len(raw),
            "installed Worker configuration header differs")
    offsets = struct.unpack_from("<11Q", raw, 16)
    sections, position = [], 104
    for offset in offsets:
        require(offset == position and offset + 8 <= len(raw),
                "installed Worker configuration is not contiguous")
        size = struct.unpack_from("<Q", raw, offset)[0]
        require(0 < size <= len(raw) - offset - 8,
                "installed Worker configuration section is empty or exceeds its declared length")
        position = offset + 8 + size
        sections.append(raw[offset + 8:position])
    require(position == len(raw), "installed Worker configuration has trailing bytes")
    return raw, sections


def installed_worker_execution(helper, installation, depot, package_sha256, members, expected_entry_sha256):
    """Bind the real entry's embedded launcher to the actual installed capsule."""
    require(re.fullmatch(r"[0-9a-f]{64}", package_sha256)
            and re.fullmatch(r"[0-9a-f]{64}", expected_entry_sha256),
            "actual Worker package and entry need complete lowercase SHA256 pins")
    files = {}
    def take(path, maximum, mode):
        raw, identity = helper.read_file(path, maximum)
        require(identity["mode"] == mode, "original installed Worker file mode changed: " + str(path))
        require(str(path) not in files, "installed Worker file was selected twice")
        files[str(path)] = identity
        return raw, identity
    entry, entry_pin = take(installation / "hia-agent-worker", 1 << 20, 0o500)
    require(entry_pin["sha256"] == expected_entry_sha256,
            "actual installed Worker entry differs from the complete mode-8 receipt")
    configuration, sections = worker_entry_sections(entry)
    profile, _ = take(installation / "worker.json", 1 << 20, 0o400)
    full_raw, full_pin = take(installation / "evaluate-full-worker.json", 1 << 20, 0o400)
    full = strict_json(full_raw)
    require(type(full) is dict and set(full) == {
                "schema", "launcher", "launcher_sha256", "release", "capsule", "capsule_sha256"}
            and all(type(value) is str for value in full.values())
            and full["schema"] == "hepta.hia.evaluate-full-worker.v1"
            and full["release"] == "store/" + package_sha256
            and full["launcher"] == full["release"] + "/hia-agent-evaluate-full-launcher"
            and full["capsule"] == "evaluate-full-worker-capsule.bin"
            and re.fullmatch(r"[0-9a-f]{64}", full["launcher_sha256"])
            and re.fullmatch(r"[0-9a-f]{64}", full["capsule_sha256"]),
            "actual full Worker profile differs from the original installation schema")
    launcher, launcher_pin = take(installation / full["launcher"], 1 << 20, 0o500)
    depot_launcher, depot_pin = take(depot / "hia-agent-evaluate-full-launcher", 1 << 20, 0o500)
    package_launcher = members["hia-agent-evaluate-full-launcher"]
    require(launcher == depot_launcher
            and launcher_pin["sha256"] == depot_pin["sha256"] == full["launcher_sha256"]
            and type(package_launcher.get("bytes")) is int
            and package_launcher["bytes"] == len(launcher)
            and package_launcher.get("sha256") == full["launcher_sha256"]
            and type(package_launcher.get("mode")) is int and package_launcher["mode"] == 0o500,
            "installed embedded launcher differs from the complete original package")
    capsule, capsule_pin = take(installation / full["capsule"], 2 << 20, 0o400)
    require(capsule_pin["sha256"] == full["capsule_sha256"],
            "actual installed Worker capsule differs from its immutable profile")
    expected = [b"worker.json\0", profile, ("store/" + package_sha256).encode() + b"\0",
                (full["capsule"] + "\0" + full["capsule_sha256"] + "\0").encode(), launcher]
    require(sections[:5] == expected,
            "actual entry configuration does not embed this installation's exact profile, paths and launcher")
    require(all(helper.pin(Path(path)) == identity for path, identity in files.items()),
            "actual Worker entry/profile/capsule/launcher changed during complete readback")
    return launcher, {"files": files, "configuration": pin(configuration),
                     "sections": [pin(raw) for raw in sections],
                     "actual_loaded_launcher": launcher_pin,
                     "entry": entry_pin, "profile": full_pin,
                     "scope": "actual entry execveat of its embedded full Worker launcher"}


def bind_real_worker(helper, state, operation, remote_jobs, installation, arguments, controller,
                     selected_manifest, expected_entry_sha256, execution_image, catalog_sha256):
    workload = installation / "hia-agent-worker"
    job_id = operation["job_id"]
    require(job_id and all(ch.isalnum() or ch in "_-" for ch in job_id), "published native job name differs")
    record = state / "jobs" / (job_id + ".json")
    value, record_pin, _ = helper.read_json(record, 4 << 20)
    remote = Path(value["remote_job_dir"])
    require(remote == remote_jobs / "jobs" / job_id and remote.resolve() == remote,
            "public job did not publish in its exact private QA namespace")
    require(value["id"] == job_id and value["host"] == operation["host"]
            and value["executable"] == str(workload), "published request authority differs")
    started_path = remote / "started.json"
    started, started_pin, _ = helper.read_json(started_path, 16384)
    request, request_pin, _ = helper.read_json(remote / "request.json", 1 << 20)
    require(request["job_id"] == job_id and request["job_dir"] == str(remote)
            and request["request_digest"] == value["request_digest"]
            and request["request_fingerprint"] == value["request_digest"]
            and request["executable"] == str(workload) and request["args"] == value["args"]
            and request["cwd"] == value["cwd"] and request["unit"] == value["unit"]
            and request["launch_nonce"] == started["launch_nonce"]
            and request["stdin_path"] == str(remote / "stdin.bin")
            and type(request["terminal_publication_protocol"]) is int
            and request["terminal_publication_protocol"] == 1,
            "remote launch request is not bound to the exact controller record and owner nonce")
    require(request["hia_terminal_publisher"] == {
                "encoder": selected_manifest["files"]["hia-worker-prepare"],
                "writer": selected_manifest["files"]["hia-job-receipt"],
                "supervisor": selected_manifest["files"]["hia-job-supervisor"]},
            "original terminal publisher does not name the exact selected native roles")
    stdin_raw, stdin_pin = helper.read_file(remote / "stdin.bin", 524288)
    worker_request = strict_json(stdin_raw)
    validate_worker_request(worker_request, "hia_artifact", arguments, catalog_sha256, operation)
    preimage = {key: item for key, item in worker_request.items() if key != "request_sha256"}
    canonical = json.dumps(preimage, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    require(worker_request.get("tool") == "hia_artifact" and exact_json(worker_request.get("arguments"), arguments)
            and worker_request.get("request_sha256") == operation["request_sha256"]
            and digest(canonical) == operation["request_sha256"],
            "original Worker stdin does not commit the accepted operation and exact original arguments")
    supervisor = started["supervisor_pid"]
    require(type(supervisor) is int and supervisor > 1 and started["job_id"] == job_id
            and started["supervisor_uid"] == os.geteuid(), "native started receipt does not name this private job owner")
    identity = helper.process_identity(supervisor)
    require(started["supervisor_identity"] == {"kind": "proc_start_ticks", "value": identity["boot"] + ":" + str(identity["starttime"])},
            "supervisor started identity no longer names the live process")
    children = [int(item) for item in (Path("/proc") / str(supervisor) / "task" / str(supervisor) / "children").read_text().split()]
    child, child_pin, _ = helper.read_json(remote / "child.json", 16384)
    worker = child.get("pid")
    require(type(worker) is int and worker > 1 and worker in children,
            "original child receipt does not name a live child of the bound native supervisor")
    worker_identity = helper.process_identity(worker)
    require(child == {"pid": worker, "identity": {"kind": "proc_start_ticks",
                    "value": worker_identity["boot"] + ":" + str(worker_identity["starttime"])}},
            "native child receipt differs from the selected actual QA process")
    intent, intent_pin, _ = helper.read_json(remote / "owner-intent.json", 16384)
    require(intent == started, "native owner intent and published started receipt differ")
    worker_raw, worker_pin = helper.read_file(workload)
    supervisor_raw, supervisor_pin = helper.read_file(controller / "hia-job-supervisor")
    require(worker_pin["sha256"] == expected_entry_sha256 and worker_pin["mode"] == 0o500
            and supervisor_pin["mode"] == 0o500
            and all(item["mode"] == 0o600 for item in
                    (record_pin, started_pin, request_pin, child_pin, intent_pin, stdin_pin)),
            "original Worker entry or private launch evidence modes differ")
    require(supervisor_pin["sha256"] == selected_manifest["files"]["hia-job-supervisor"],
            "selected supervisor source image differs from its exact controller manifest")
    descriptors = []
    try:
        descriptors.append(os.pidfd_open(supervisor, 0))
        descriptors.append(os.pidfd_open(worker, 0))
        require(all(helper.live(fd) for fd in descriptors), "private job exited before controlled lifecycle observation")
        require(helper.process_identity(supervisor) == identity and helper.process_identity(worker) == worker_identity,
                "private process identity changed across pidfd acquisition")
        supervisor_image = helper.sealed_process_image(identity, descriptors[0], supervisor_raw)
        worker_image = helper.sealed_process_image(worker_identity, descriptors[1], execution_image)
        children_after = [int(item) for item in (Path("/proc") / str(supervisor) / "task" / str(supervisor) / "children").read_text().split()]
        require(worker in children_after and all(helper.live(fd) for fd in descriptors)
                and helper.process_identity(supervisor) == identity and helper.process_identity(worker) == worker_identity,
                "private native parent/child custody changed after sealed image readback")
        require(helper.pin(record) == record_pin and helper.pin(started_path) == started_pin
                and helper.pin(remote / "child.json") == child_pin and helper.pin(remote / "request.json") == request_pin
                and helper.pin(remote / "owner-intent.json") == intent_pin and helper.pin(workload) == worker_pin
                and helper.pin(remote / "stdin.bin") == stdin_pin,
                "native job binding changed during identity capture")
    except Exception:
        for descriptor in descriptors:
            os.close(descriptor)
        raise
    return {"record": str(record), "record_pin": record_pin, "started_pin": started_pin,
            "request": request, "request_pin": request_pin, "child_pin": child_pin,
            "worker_request": worker_request, "stdin_pin": stdin_pin,
            "owner_intent_pin": intent_pin, "started": started,
            "actual_supervisor_image": supervisor_image, "actual_worker_image": worker_image,
            "remote_job_dir": str(remote), "supervisor": identity, "worker": worker_identity,
            "launch_nonce": started["launch_nonce"],
            "actual_worker_entry_image": worker_pin,
            "expected_loaded_launcher": pin(execution_image),
            "workload_scope": "actual_installed_worker_input_lease"}, descriptors


def installed_terminal_evidence(helper, binding, operation, cancel_window):
    """Independently read original published evidence, never public booleans alone."""
    require(binding.get("workload_scope") == "actual_installed_worker_input_lease"
            and type(binding.get("actual_worker_entry_image")) is dict
            and binding["actual_worker_entry_image"].get("mode") == 0o500
            and all(binding["actual_worker_image"].get(key) == binding["expected_loaded_launcher"].get(key)
                    for key in ("bytes", "sha256")),
            "terminal proof requires the previously observed actual installed Worker image")
    root = Path(binding["remote_job_dir"])
    for name, expected in (("request.json", binding["request_pin"]),
                           ("stdin.bin", binding["stdin_pin"]),
                           ("started.json", binding["started_pin"]),
                           ("owner-intent.json", binding["owner_intent_pin"]),
                           ("child.json", binding["child_pin"])):
        require(helper.pin(root / name) == expected, "original launch/owner/child binding changed before terminal proof")
    require(helper.pin(Path(binding["record"])) == binding["record_pin"], "original controller job changed before terminal proof")
    terminal, terminal_pin, raw_terminal = helper.read_json(root / "exit.json")
    witness, witness_pin, _ = helper.read_json(root / "exit.witness.json", 4096)
    cancellation, cancellation_pin, _ = helper.read_json(root / "cancel-request.json", 16384)
    native, native_pin = helper.read_file(root / "native-exit.bin", 128)
    require(len(native) == 128, "native process receipt length differs")
    words = struct.unpack("<16Q", native)
    signed_code = struct.unpack_from("<q", native, 8)[0]
    require(words[0] == 3544423351558687048 and signed_code == -signal.SIGTERM
            and words[2] == 2 and words[3] == signal.SIGTERM
            and words[4] == binding["worker"]["pid"]
            and words[5:12] == (0, 0, 0, 0, 0, 0, 0)
            and words[12] == 1 and words[13] == 1 and words[15] == 1
            and 0 < words[14] < 120_000_000_000,
            "native receipt does not prove original child reaped by cancellation SIGTERM with durable empty output")
    for value in (terminal, witness, cancellation):
        require(value.get("job_id") == operation["job_id"] and value.get("launch_nonce") == binding["launch_nonce"],
                "terminal/cancel receipt lost the exact original job and launch nonce")
    require(type(terminal.get("terminal_publication_protocol")) is int
            and terminal["terminal_publication_protocol"] == 1
            and type(witness.get("terminal_publication_protocol")) is int
            and witness["terminal_publication_protocol"] == 1
            and witness.get("exit_sha256") == digest(raw_terminal),
            "independent original terminal witness does not commit the exact exit bytes")
    require(terminal.get("cancelled") is True and terminal.get("timed_out") is False
            and terminal.get("exit_code") == -signal.SIGTERM
            and terminal.get("output_complete") is True and terminal.get("output_durable") is True
            and terminal.get("effect_outcome") != "unknown",
            "original terminal receipt reports timeout, incomplete custody, or a different child outcome")
    cancelled_at = cancellation.get("at_unix_ms")
    require(type(cancelled_at) is int and cancel_window[0] <= cancelled_at <= cancel_window[1]
            and type(terminal.get("at_unix_ms")) is int and terminal["at_unix_ms"] >= cancelled_at
            and cancelled_at >= binding["started"]["at_unix_ms"],
            "cancellation receipt does not belong to this actual public cancel time window")
    for stream in ("stdout", "stderr"):
        require(terminal["log_bytes"][stream] == {"seen": 0, "stored": 0}
                and terminal["log_eof"][stream] is True and terminal["log_errors"][stream] is None
                and terminal["log_synced"][stream] is True and terminal["log_truncated"][stream] is False
                and helper.pin(root / (stream + ".log"))["bytes"] == 0,
                "independent private fixture log custody differs")
    for name, identity in (("exit.json", terminal_pin), ("exit.witness.json", witness_pin),
                           ("cancel-request.json", cancellation_pin), ("native-exit.bin", native_pin)):
        require(identity["mode"] == 0o600 and helper.pin(root / name) == identity,
                "terminal publication bytes or private modes changed during full proof")
    return {"request_binding": binding["request_pin"], "exit": {"pin": terminal_pin, "value": terminal},
            "witness": {"pin": witness_pin, "value": witness},
            "cancel_request": {"pin": cancellation_pin, "value": cancellation},
            "native_receipt": {"pin": native_pin, "words": list(words), "exit_code": signed_code},
            "independent_original_publication_checked": True, "installed_worker_input_lease_only": True}



def exact_json(left, right):
    if type(left) is not type(right):
        return False
    if type(left) is dict:
        return set(left) == set(right) and all(exact_json(left[key], right[key]) for key in left)
    if type(left) is list:
        return len(left) == len(right) and all(exact_json(a, b) for a, b in zip(left, right))
    return left == right


def decode_domain_result(result):
    require(type(result) is dict, "actual HIA result is not an object")
    items = result.get("content")
    require(type(items) is list and len(items) == 1 and type(items[0]) is dict
            and items[0].get("type") == "text" and type(items[0].get("text")) is str,
            "native HIA result has missing or additional content")
    value = strict_json(items[0]["text"])
    require(type(value) is dict and type(value.get("contract_version")) is str,
            "native HIA result lacks a typed contract")
    if "structuredContent" in result:
        require(exact_json(result["structuredContent"], value),
                "structured and text HIA results disagree")
    return value


def control_audit_state(payload):
    expected = "unknown"
    if payload.get("contract_version") == CONTRACT:
        if payload.get("status") == "completed":
            expected = "completed"
        elif payload.get("status") == "rejected" and type(payload.get("error")) is dict:
            error = payload["error"]
            if error.get("code") in {"HIA_JOB_BINDING_NOT_FOUND", "HIA_JOB_OPERATION_MISMATCH",
                                      "HIA_JOB_CONTROL_UNSUPPORTED_TRANSPORT"} \
                    and error.get("automatic_operation_retry") is False:
                expected = "failed"
    return expected


def validate_control_reply(value, operation, action):
    require(type(value) is dict and value.get("contract_version") == CONTRACT
            and value.get("status") == "completed" and exact_json(value.get("operation"), operation)
            and type(value.get("result")) is dict, "public control response lost its exact original operation")
    result = value["result"]
    require(result.get("action") == action
            and type(result.get("terminal_publication_confirmed")) is bool
            and result.get("complete_output_bytes_read") is False
            and result.get("business_result_qualified") is False
            and result.get("automatic_operation_retry") is False,
            "public control changed its observation, business-output or automatic-retry contract")
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--worker-install-result-profile", choices=("native-mode8-v1",), required=True)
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
    report = {"schema": "hepta.runtime.current-native-installed-job-control.v1", "status": "HOLD",
        "worker_install_result_profile": args.worker_install_result_profile,
        "checks": {}, "commands": [], "cases": [], "auxiliary_calls": [], "transport_sessions": [], "cleanup_errors": [],
        "audit_publications": [], "public_controls": [], "metadata_observations": [],
        "claims": {"actual_public_rpc_cancellation_after_publication": False,
            "actual_installed_native_durable_cancellation": False,
            "actual_public_same_key_crash_recovery": False,
            "public_durable_job_cancel_route_qualified": False,
            "actual_public_cancel_after_crash_recovery": False,
            "actual_installed_default_sixteen_routes": False,
            "fourteen_route_catalog_expanded": False, "general_136_routes_replaced": False,
            "whole_worker_qualified": False, "production_activated": False}}
    begun = time.monotonic_ns()
    common = public = consumer = strong = connection = config = binding = installation = None
    audit_owner = None
    execution_image = None
    worker_bindings = {}
    watched = {}
    auxiliary_jobs = {}
    auxiliary_requests = {}
    child_handles = []
    worker_handles = {}
    active_lease = None
    session_number = control_number = 0
    journal = (output / "calls.jsonl").open("xb")

    def save():
        report["elapsed_ns"] = time.monotonic_ns() - begun
        (output / "report.json").write_bytes(encoded(report) + b"\n")

    def capture(path, limit=64 << 20, mode=None):
        raw = public.ordinary(path, limit, mode=mode)
        name = str(path)
        actual = pin(raw)
        require(name not in watched or watched[name]["pin"] == actual, "bound input changed: " + name)
        watched[name] = {"pin": actual, "limit": limit, "mode": mode}
        return raw

    def unchanged():
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                "frozen source identity changed")
        require([common.source_import_inventory(root) for root in (source, runtime)] == report["source_imports"],
                "frozen Python import bytes changed")
        for name, row in watched.items():
            require(pin(public.ordinary(Path(name), row["limit"], mode=row["mode"])) == row["pin"],
                    "complete installed input changed: " + name)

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
        nonlocal connection, session_number, audit_owner
        require(connection is None, "one owned MCP must close before its successor starts")
        session_number += 1
        audit_owner = None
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
        deadline = time.monotonic() + timeout
        remaining = deadline - time.monotonic()
        require(remaining > 0, "original public domain deadline expired before dispatch")
        value = decode_domain_result(rpc_tool(tool, arguments, remaining))
        require(time.monotonic() < deadline, "complete public domain decode exceeded its original RPC bound")
        return value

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

    def completed_worker_readback(entry, tool, arguments, response, accepted=None, *, deadline):
        require(time.monotonic() < deadline, "original Worker readback began after its client deadline")
        observed = terminal(entry["query"], deadline=deadline)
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
        require(time.monotonic() < deadline, "complete Worker stdin/stdout/terminal evidence exceeded its client deadline")
        return {"terminal": observed, "worker_stdin": request_pin,
                "worker_stdout": pin(streams["stdout"]), "worker_stderr": pin(streams["stderr"]),
                "request": request, "report": value}

    def completed_call(tool, arguments):
        # Discovery and artifact-page reads have their own real native jobs.
        # Admit each new request once, then hold its complete inventory fixed.
        require(tool in expected_hia, "unexpected original public campaign request")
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
            if value.get("status") in ("completed", "rejected"):
                readback = completed_worker_readback(after[identifier], tool, arguments, value, accepted,
                                                    deadline=deadline)
                require(jobs() == published, "completed auxiliary readback changed the original jobs")
                row.update(job_id=identifier, worker_readback=readback, status="PASS")
                save()
                require(time.monotonic() < deadline, "complete original Worker result and evidence exceeded its client bound")
                return value
            require(value.get("status") == "accepted", "auxiliary request did not complete its original job")
            time.sleep(0.05)

    def complete_published(row, published):
        # One original 180-second client budget owns polling and the entire
        # completed Worker proof. Native subobservations can only shorten it.
        deadline = time.monotonic() + 180
        require(jobs() == published, "unaccounted job appeared before same-key completion")
        require(time.monotonic() < deadline, "initial same-key inventory exceeded its original client deadline")
        def poll(tool, arguments):
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0, "same-key public observation did not complete in the original client budget")
                value = domain_call(tool, arguments, min(15, remaining))
                require(time.monotonic() < deadline, "public completion returned after its original client deadline")
                validate_published_poll(row["accepted"], value, published, jobs())
                require(time.monotonic() < deadline, "same-key completion inventory exceeded its original client deadline")
                if value.get("status") == "completed":
                    return value
                time.sleep(0.05)
        checked = ToolClient(poll, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", journal=record_call)
        result = checked.call("hia_artifact", row["arguments"])
        require(time.monotonic() < deadline, "same-key tool validation exceeded its original client deadline")
        readback = completed_worker_readback(row["job"], "hia_artifact", row["arguments"], result, row["accepted"],
                                            deadline=deadline)
        require(jobs() == published, "same-key completion readback changed the complete published jobs")
        require(time.monotonic() < deadline, "complete same-key Worker evidence exceeded its original client deadline")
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

    def native_control(query, cancelling=False, *, deadline=None):
        nonlocal control_number
        own_deadline = time.monotonic() + 15
        deadline = own_deadline if deadline is None else min(deadline, own_deadline)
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
            remaining = deadline - time.monotonic()
            require(remaining > 0, "actual native control expired before dispatch")
            row = consumer.capture_owned([binary], output, label, cwd=private,
                env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=remaining, packet=packet)
        finally:
            retained = output / (label + ".command.json")
            if retained.exists():
                report["commands"].append(strict_json(retained.read_bytes()))
            save()
        require(row["stderr"]["bytes"] == 0, "actual native control emitted stderr")
        value = strict_json(public.ordinary(output / (label + ".stdout"), 8 << 20))
        require(value.get("job_id") == query["job_id"], "native control selected another job")
        require(time.monotonic() < deadline, "complete native role response exceeded its original fifteen-second gate")
        return value

    def terminal(query, *, deadline=None):
        own_deadline = time.monotonic() + 30
        deadline = own_deadline if deadline is None else min(deadline, own_deadline)
        value = wait_native_terminal(query, lambda selected: native_control(selected, deadline=deadline),
                                     deadline=deadline)
        public.validate_observation(value, query["job_id"])
        remote = Path(query["job_dir"])
        request_raw, request_pin = strong.read_file(remote / "request.json", 4 << 20)
        request = strict_json(request_raw)
        require(all(request.get(name) == part for name, part in query.items()),
                "original remote request differs from its admitted durable record")
        terminal_raw, terminal_pin = strong.read_file(remote / "exit.json", 4 << 20)
        witness_raw, witness_pin = strong.read_file(remote / "exit.witness.json", 4 << 20)
        require(all(row["mode"] == 0o600 for row in (request_pin, terminal_pin, witness_pin)),
                "original publication file modes changed")
        witnessed = public.validate_witness(request, terminal_raw, strict_json(witness_raw), query["job_id"])
        require(witnessed["exit_code"] == value["exit_code"], "native status differs from witnessed terminal bytes")
        require(strong.pin(remote / "request.json") == request_pin
                and strong.pin(remote / "exit.json") == terminal_pin
                and strong.pin(remote / "exit.witness.json") == witness_pin
                and time.monotonic() < deadline, "complete terminal publication exceeded the original thirty-second gate")
        return {"observation": value, "terminal": witnessed, "request": request_pin,
                "terminal_bytes": terminal_pin, "witness_bytes": witness_pin}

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
        actual, handles = bind_real_worker(
            strong, Path(config["state_dir"]), operation,
            Path(config["hosts"][HOST]["remote_state_dir"]), installation, arguments,
            controller, selected_manifest, binding["worker_entry_sha256"],
            execution_image, config["hia_worker"]["catalog_sha256"])
        worker_bindings[identifier], worker_handles[identifier] = actual, handles
        child_handles.extend(handles)
        handle = handles[1]
        require(all(strong.live(fd) for fd in handles)
                and not (remote / "exit.json").exists() and not (remote / "exit.witness.json").exists()
                and not (remote / "cancel-request.json").exists(),
                "blocked published real Worker is already terminal or cancelled")
        row.update(accepted=accepted, job=after[identifier], published_jobs=after,
            lease=lease, lease_after_image_binding=active_lease.evidence(),
            original_request=actual["request_pin"], original_owner=actual["started"],
            original_owner_bytes=actual["started_pin"], original_child=actual["worker"],
            original_child_bytes=actual["child_pin"], actual_worker_binding=actual)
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

    def rpc_tool(tool, arguments, timeout=15):
        nonlocal audit_owner
        deadline = time.monotonic() + timeout
        before = strong.audit_records(Path(config["state_dir"]))
        record_call({"phase": "versioned_owner_intent", "tool": tool, "arguments": arguments})
        remaining = deadline - time.monotonic()
        require(remaining > 0, "original RPC deadline expired before dispatch")
        result = connection.request("tools/call", {"name": tool, "arguments": arguments}, remaining)
        identifier = "lifecycle-" + str(connection.sequence)
        record_call({"phase": "versioned_owner_response", "rpc_id": identifier, "tool": tool, "result": result})
        after = strong.audit_records(Path(config["state_dir"]))
        if tool.startswith("hia_"):
            added = set(after) - set(before)
            require(len(added) == 1 and all(after.get(key) == value for key, value in before.items()),
                    "one public call did not publish exactly one immutable audit record")
            filename = next(iter(added))
            row = after[filename]
            require(row["value"]["tool_name"] == tool, "audit record names another public tool")
            payload = decode_domain_result(result)
            if tool in CONTROL_NAMES:
                expected_state = control_audit_state(payload)
                require(row["value"]["state"] == expected_state,
                        "versioned control audit state does not match its actual dispatch outcome")
            else:
                require(row["value"]["state"] in ("completed", "failed"),
                        "original HIA dispatch did not finish its audit publication")
            if audit_owner is None:
                audit_owner = row["value"]["owner"]
            require(row["value"]["owner"] == audit_owner and type(audit_owner) is str
                    and re.fullmatch(r"[0-9a-f]{64}", audit_owner),
                    "audit owner changed within the actual MCP session")
            archive = strong.archived_record(Path(config["state_dir"]), filename, row["pin"])
            report["audit_publications"].append({"rpc_id": identifier, "tool": tool, "record": row, "archive": archive})
        else:
            require(after == before, "metadata read changed complete retained audit records")
        save()
        require(time.monotonic() < deadline, "complete public response/audit/evidence exceeded its original RPC bound")
        return result

    def metadata_call(tool, arguments):
        deadline = time.monotonic() + 15
        require(tool in {"request_history", "request_archive", "usage_stats"}, "unexpected metadata route")
        remaining = deadline - time.monotonic()
        require(remaining > 0, "original metadata deadline expired before dispatch")
        result = rpc_tool(tool, arguments, remaining)
        require(result.get("isError") is False and type(result.get("content")) is list
                and len(result["content"]) == 1 and result["content"][0].get("type") == "text",
                "native metadata route did not return its complete original JSON body")
        value = strict_json(result["content"][0]["text"])
        require(type(value) is dict, "native metadata result is not an object")
        require(time.monotonic() < deadline, "complete metadata decode exceeded its original RPC deadline")
        return value

    def audit_views(required_tools):
        state = Path(config["state_dir"])
        retained = strong.audit_records(state)
        expected = [{key: row["value"][key] for key in
                     ("request_id", "tool_name", "state", "accepted_unix_ms", "elapsed_ms")}
                    for row in retained.values() if row["value"]["owner"] == audit_owner]
        expected.sort(key=lambda row: (row["accepted_unix_ms"], row["request_id"]))
        require(0 < len(expected) <= 512 and set(required_tools) <= {row["tool_name"] for row in expected},
                "current session does not retain the required actual public calls")
        pages = {}
        for tool in ("request_history", "request_archive"):
            cursor, seen, rows = None, set(), []
            for _ in range(16):
                args = {"limit": 32}
                if cursor is not None:
                    args["after_id"] = cursor
                page = metadata_call(tool, args)
                rows.append(page)
                cursor = page.get("next_after_id")
                if cursor is None:
                    break
                require(type(cursor) is str and cursor not in seen, "actual metadata cursor did not advance")
                seen.add(cursor)
            require(cursor is None, "complete original bounded metadata inventory was not read")
            pages[tool] = rows
        usage = metadata_call("usage_stats", {})
        checked = consumer.validate_audit(pages["request_history"], pages["request_archive"], usage)
        archived = [row for page in pages["request_archive"] for row in page["requests"]]
        require(archived == expected and strong.audit_records(state) == retained
                and jobs() == expected_jobs(),
                "public archive differs from complete actual current-owner records or changed original jobs")
        result = {"history": pages["request_history"], "archive": pages["request_archive"],
                  "usage": usage, "independent_actual_records": expected, "readback": checked}
        report["metadata_observations"].append(result)
        save()
        return result

    def selected_installed_profile(runtime_config_path):
        return profile_reader.bind_installed_profile(
            release=depot, source=source, installation=installation,
            expected_source_head=args.expected_hepta_source,
            expected_source_tree=report["sources"]["hepta"]["tree"],
            expected_profile_sha256=selected["members"][profile_reader.PROFILE]["sha256"],
            runtime_config=runtime_config_path, expected_config_sha256=digest(runtime_config_path.read_bytes()),
            expected_installed_config_sha256=binding["runtime_config_sha256"],
            controller_manifest=manifest_path, expected_manifest_sha256=binding["controller_manifest_sha256"],
            worker_install_receipt=parent_path.parent / "native-worker-install.stdout",
            expected_worker_install_receipt_sha256=report["actual_install_stdout"]["sha256"],
            expected_package_sha256=selected["package_sha256"],
            expected_worker_entry_sha256=binding["worker_entry_sha256"])

    def control_call(name, row, *, operation=None, timeout=15):
        deadline = time.monotonic() + timeout
        from jsonschema import Draft202012Validator
        arguments = {"tool": "hia_artifact", "arguments": row["arguments"],
                     "operation": row["accepted"]["operation"] if operation is None else operation}
        Draft202012Validator(extension_tools[name]["inputSchema"]).validate(arguments)
        before = jobs()
        require(before == expected_jobs(), "unaccounted original job before public control")
        remaining = deadline - time.monotonic()
        require(remaining > 0, "public control deadline expired before dispatch")
        response = domain_call(name, arguments, remaining)
        require(jobs() == before, "public control published or rewrote a durable job")
        record = {"name": name, "arguments": arguments, "response": response, "jobs": before}
        report["public_controls"].append(record)
        save()
        require(time.monotonic() < deadline, "complete public control/inventory/evidence exceeded its original RPC bound")
        return response

    def public_cancel_terminal(row, handles, cancel_window):
        deadline = time.monotonic() + 30
        responses = []
        operation = row["accepted"]["operation"]
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "original public terminal gate exceeded thirty seconds")
            value = control_call("hia_job_status_v1", row, timeout=min(15, remaining))
            result = validate_control_reply(value, operation, "status")
            require(time.monotonic() < deadline, "public status returned after its original terminal deadline")
            responses.append(value)
            if result["terminal_publication_confirmed"] is True:
                require(result.get("state") == "cancelled", "public terminal status is not cancelled")
                if all(not strong.live(fd) for fd in handles):
                    evidence = installed_terminal_evidence(strong, worker_bindings[operation["job_id"]], operation, cancel_window)
                    require(jobs() == row["published_jobs"] and all(not strong.live(fd) for fd in handles),
                            "original jobs or terminal process custody changed during independent proof")
                    require(time.monotonic() < deadline,
                            "complete original publication, inventory and process proof exceeded thirty seconds")
                    return {"public_observations": responses, "independent_original_terminal_evidence": evidence}
            time.sleep(0.02)

    try:
        save()
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py")
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py")
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py")
        require(Path(__file__).absolute() == runtime / "tests/hia_current_native_jobs_v1.py"
                and Path(__file__).read_bytes() == subprocess.check_output(["git", "--no-replace-objects",
                    "-C", str(runtime), "show", args.expected_runtime_source + ":tests/hia_current_native_jobs_v1.py"]),
                "lifecycle observer differs from the exact Runtime source")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import Session, ToolClient, scripted_loop, campaign_binding
        from tools import qualify_hia_mcp_job_control_v1_lifecycle as strong
        from tools import hia_mcp_job_control_v1_profile as profile_reader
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
        package_raw = capture(Path(selected["package"]), 512 << 20)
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
        install_stdout = capture(parent_path.parent / "native-worker-install.stdout", 262144)
        install_result, install_files = consumer.native_mode8_install_receipt(
            install_stdout, selected["package_sha256"], installation, binding, public.ordinary)
        require(exact_json(install_result, parent["worker_install_receipt"])
                and exact_json(install_files, parent["current_install_result_files"])
                and public.trace_native_install(parent_path.parent / "native-worker-install.exec.trace",
                    depot / "hia-worker-install") == parent["worker_install_trace"],
                "the exact mode-8 native result, full installation or execution trace changed")
        report["actual_install_stdout"] = pin(install_stdout)
        report["current_install_result_files"] = install_files
        capture(parent_path.parent / "native-worker-install.exec.trace", 64 << 20)
        report["installed_binding"] = binding
        report["distribution"] = selected
        parent_selection = selected_installed_profile(original_config_path)
        require(exact_json(parent_selection, parent["current_installed_profile_selection"]),
                "the parent's complete default16 source, package, config and actual installation selection changed")
        report["parent_installed_default_selection"] = parent_selection
        report["checks"]["same_source_parent_package_compiler_cold_and_installation_read_back"] = True
        target = original_config["hosts"][HOST]["ssh_target"]
        require(original_config["hia_worker"]["timeout_seconds"] == 120,
                "the existing Worker deadline must remain unchanged")
        config = copy.deepcopy(original_config)
        config["state_dir"] = str(private / "controller-state")
        config_path = private / "runtime-config.json"
        config_path.write_bytes(encoded(config) + b"\n")
        require(profile_reader.exact_value(
                    {key: value for key, value in config.items() if key != "state_dir"},
                    {key: value for key, value in original_config.items() if key != "state_dir"}),
                "lifecycle configuration changed installed authority or JSON value types")
        report["private_config"] = {"path": str(config_path), **pin(config_path.read_bytes()),
                                    "only_changed_field": "state_dir"}
        environment = {key: value for key, value in common.clean_environment().items()
                       if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        report["installed_default_selection"] = selected_installed_profile(config_path)
        command = report["installed_default_selection"]["argv"]
        service = installation / "hia-mcp-service"
        require(command[0] == str(service), "lifecycle does not execute the real installed default")
        selected_manifest = strict_json(capture(manifest_path, 16384, 0o400))
        execution_image, execution_chain = installed_worker_execution(
            strong, installation, depot, selected["package_sha256"], members, binding["worker_entry_sha256"])
        report["actual_worker_execution_chain"] = execution_chain
        for path, expected_pin in execution_chain["files"].items():
            capture(Path(path), 64 << 20, expected_pin["mode"])
        extension = strict_json(capture(source / "docs/HIA_JOB_CONTROL_V1_CATALOG_EXTENSION.json", 1 << 20))
        extension_tools = {row["name"]: row for row in extension["additional_tools"]}
        require(extension.get("contract") == CONTRACT and len(extension["additional_tools"]) == 2
                and set(extension_tools) == CONTROL_NAMES, "the same-source versioned catalog differs")
        expected_hia = {row["name"] for row in strict_json(catalog)["tools"]}
        require(len(expected_hia) == 11, "the original eleven HIA tool names changed")
        report["original_producer_sources"] = {}
        for name, expected in FROZEN_PRODUCERS.items():
            raw = capture(source / name, 1 << 20)
            require(digest(raw) == expected, "original component producer changed: " + name)
            report["original_producer_sources"][name] = pin(raw)
        corpus_raw = capture(source / LAUNCH_CORPUS, 4 << 20)
        require(digest(corpus_raw) == LAUNCH_CORPUS_SHA256, "the original launch name corpus changed")
        corpus = strict_json(corpus_raw)
        names = sorted({row["name"] for row in corpus["rows"]})
        require(len(names) == 114 and len(corpus["rows"]) == 228, "original launch corpus is incomplete")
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
            checked = (validate_launch_report(actual, names, binding["roles"], runtime_pin) if label == "launch"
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
        require(len(listed.get("tools", [])) == 16
                and {row["name"] for row in listed["tools"]} == expected_hia | CONTROL_NAMES
                    | {"request_history", "request_archive", "usage_stats"}
                and not listed.get("nextCursor"), "installed default must expose its exact sixteen-name profile")
        for listed_tool in listed["tools"]:
            if listed_tool["name"] in CONTROL_NAMES:
                require(profile_reader.exact_value(listed_tool["inputSchema"], extension_tools[listed_tool["name"]]["inputSchema"]),
                        "installed public control input schema differs from its captured same-source extension")
        report["installed_default_tools_list"] = listed
        completed_client = ToolClient(completed_call, catalog_path=source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json",
                                      journal=record_call)
        campaign = campaign_binding("installed-default16-" + nonce)
        report["campaign"] = campaign
        session = Session(completed_client, prefix=campaign["request_prefix"])
        report["discovery_jobs"] = jobs()
        require(report["discovery_jobs"] == auxiliary_jobs, "initial discovery jobs are not fully accounted for")
        scenario = scripted_loop(session, target_slot=campaign["target_slot"])
        require({row["tool"] for row in completed_client.records} == expected_hia,
                "installed default did not actually execute all original eleven HIA tools")
        report["installed_default_business_campaign"] = {"scenario": scenario, "calls": completed_client.records.copy()}
        report["installed_default_metadata"] = audit_views(expected_hia)
        report["checks"]["installed_default_all_eleven_hia_and_three_metadata_routes"] = True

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
        for case, restart in (("public-durable-cancel-after-publication", False),
                              ("public-durable-cancel-after-mcp-restart", True)):
            row, raw, handle = publish_blocked(case, session)
            operation = row["accepted"]["operation"]
            handles = worker_handles[operation["job_id"]]
            status = control_call("hia_job_status_v1", row)
            result = validate_control_reply(status, operation, "status")
            require(result["terminal_publication_confirmed"] is False and all(strong.live(fd) for fd in handles),
                    "initial public status does not describe the original live Worker")
            row["initial_public_status"] = status
            refusals = []
            for field, changed in (("job_id", "unrelated-private-job"), ("host", "unrelated-host"),
                                   ("request_sha256", "0" * 64)):
                refused = control_call("hia_job_cancel_v1", row, operation={**operation, field: changed})
                require(refused.get("contract_version") == CONTRACT and refused.get("status") == "rejected"
                        and refused.get("error", {}).get("code") == "HIA_JOB_OPERATION_MISMATCH"
                        and refused["error"].get("automatic_operation_retry") is False
                        and all(strong.live(fd) for fd in handles)
                        and not (Path(row["job"]["query"]["job_dir"]) / "cancel-request.json").exists(),
                        "wrong-operation cancellation reached the original live Worker")
                refusals.append({"field": field, "response": refused, "lease": active_lease.evidence()})
            row["wrong_operation_refusals"] = refusals
            if restart:
                row["lease_before_control_crash"] = active_lease.evidence()
                connection.crash()
                close_connection()
                require(jobs() == row["published_jobs"] and all(strong.live(fd) for fd in handles),
                        "private MCP crash changed the original real Worker")
                open_connection()
                replay = domain_call("hia_artifact", row["arguments"])
                validate_replay(row["accepted"], replay, row["published_jobs"], jobs())
                recovered = control_call("hia_job_status_v1", row)
                observed = validate_control_reply(recovered, operation, "status")
                require(observed["terminal_publication_confirmed"] is False
                        and all(strong.live(fd) for fd in handles),
                        "restarted public status did not recover the same live Worker")
                row["same_key_after_control_restart"] = replay
                row["public_status_after_restart"] = recovered
                row["lease_after_control_restart"] = active_lease.evidence()
            cancel_window = [time.time_ns() // 1_000_000, None]
            acknowledgement = control_call("hia_job_cancel_v1", row)
            cancel_window[1] = (time.time_ns() + 999_999) // 1_000_000
            result = validate_control_reply(acknowledgement, operation, "cancel")
            require(result.get("termination_confirmed") is False
                    and result["terminal_publication_confirmed"] is False,
                    "signal acknowledgement claimed unobserved termination")
            validate_cancel_ack(result.get("native_cancel_ack"), row["job"]["query"], row["original_owner"])
            row["public_cancel_ack"] = acknowledgement
            row["actual_cancel_window_unix_ms"] = cancel_window
            row["confirmed_public_terminal"] = public_cancel_terminal(row, handles, cancel_window)
            row["actual_control_metadata"] = audit_views(CONTROL_NAMES)
            release_input(row)
            row["scope"] = "actual installed Worker, original public operation and independently read terminal publication"
            row["status"] = "PASS"
            save()
        report["checks"]["public_status_cancel_and_restart_bind_original_installed_workers"] = True
        report["claims"]["public_durable_job_cancel_route_qualified"] = True
        report["claims"]["actual_public_cancel_after_crash_recovery"] = True
        report["claims"]["actual_installed_default_sixteen_routes"] = True
        close_connection()
        final_jobs = jobs()
        validate_final_inventory(report["cases"], auxiliary_jobs, final_jobs)
        report["auxiliary_jobs"] = auxiliary_jobs
        report["final_jobs"] = {identifier: {**entry, "terminal_readback": terminal(entry["query"])}
                                for identifier, entry in final_jobs.items()}
        require(jobs() == final_jobs, "final original terminal readback changed the complete job inventory")
        unchanged()
        require(public.installed_binding(installation, base, catalog)[3] == binding
                and exact_json(selected_installed_profile(original_config_path),
                               report["parent_installed_default_selection"])
                and exact_json(selected_installed_profile(config_path), report["installed_default_selection"]),
                "actual native installation/default/source profile changed during lifecycle acceptance")
        _, final_execution_chain = installed_worker_execution(
            strong, installation, depot, selected["package_sha256"], members, binding["worker_entry_sha256"])
        require(final_execution_chain == report["actual_worker_execution_chain"],
                "actual installed Worker entry/launcher/capsule bindings changed")
        report["checks"]["final_original_jobs_sources_and_installed_bytes_read_back"] = True
        report["watched_complete_inputs"] = watched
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
