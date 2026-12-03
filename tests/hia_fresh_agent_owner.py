#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Own a fresh same-package native installation and byte-transparent MCP sessions.

This observer does not solve a maintenance task or grant proof/adoption authority.
A ready receipt names actual installed bytes. The model receives only the native
MCP stream. Private same-UID control owns service checkpoints, crashes and final
cleanup; an unannounced EOF is retained as an unknown application outcome.
"""
from __future__ import annotations

import argparse
from hashlib import sha1, sha256
import importlib.util
import json
import os
from pathlib import Path
import re
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import time
import traceback

SCHEMA = "hepta.runtime.fresh-agent-native-owner.v1"
READY = "hepta.runtime.fresh-agent-native-ready.v1"
MAX_PENDING = 4 << 20
MAX_TRANSCRIPT = 512 << 20
MAX_SESSIONS = 128
HOST = "public_native"


def require(value, message):
    if not value:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def strict(raw):
    def pairs(rows):
        out = {}
        for key, value in rows:
            require(key not in out, "duplicate JSON field")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(ValueError(value)))


def save(path, value):
    raw = encoded(value) + b"\n"
    temporary = path.with_name(path.name + ".pending")
    with temporary.open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, path)
    return pin(raw)


def ordinary(path, limit, mode=None):
    path = Path(path).absolute()
    require(not any(p.is_symlink() for p in (path, *path.parents)),
            "linked custody path")
    fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
                and before.st_uid == os.geteuid() and 0 <= before.st_size <= limit,
                "custody file owner, type or extent differs")
        require(mode is None or stat.S_IMODE(before.st_mode) == mode, "custody mode differs")
        raw = bytearray()
        while len(raw) < before.st_size:
            chunk = os.read(fd, min(1 << 20, before.st_size - len(raw)))
            require(chunk, "short custody read")
            raw.extend(chunk)
        after = os.fstat(fd)
        fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size,
                            s.st_mtime_ns, s.st_ctime_ns)
        require(fields(before) == fields(after) == fields(path.stat(follow_symlinks=False)),
                "custody file changed during complete read")
        return bytes(raw)
    finally:
        os.close(fd)


def git(root, *args):
    return subprocess.check_output(["/usr/bin/git", "--no-replace-objects", "-C", str(root),
                                    *args], stderr=subprocess.PIPE, timeout=30)


def module(root, commit, name):
    path = root / name
    raw = ordinary(path, 2 << 20)
    require(raw == git(root, "show", commit + ":" + name), "observer dependency changed: " + name)
    spec = importlib.util.spec_from_file_location("fresh_" + path.stem, path)
    loaded = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = loaded
    exec(compile(raw, str(path), "exec", dont_inherit=True), loaded.__dict__)
    return loaded


def ticks(pid):
    raw = Path("/proc", str(pid), "stat").read_text()
    return int(raw[raw.rfind(")") + 2:].split()[19])


def peer(connection):
    return struct.unpack("3i", connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))


def register(owner, child, name):
    owner.processes[child.pid] = child
    owner.direct_pidfds[child.pid] = os.pidfd_open(child.pid)
    owner.observed_echild = False
    owner.events.append({"kind": "started", "name": name, "pid": child.pid,
                         "at_ns": time.monotonic_ns()})


def bind_socket(path):
    require(not path.exists() and not path.is_symlink(), "fresh IPC socket required")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.bind(str(path))
        path.chmod(0o600)
        connection.listen(4)
        connection.setblocking(False)
        info = path.stat(follow_symlinks=False)
        return connection, (info.st_dev, info.st_ino, info.st_uid, info.st_mode)
    except BaseException:
        connection.close()
        raise


def remove_socket(path, identity):
    if not path.exists():
        return
    info = path.stat(follow_symlinks=False)
    require((info.st_dev, info.st_ino, info.st_uid, info.st_mode) == identity,
            "IPC socket was replaced; preserve it")
    path.unlink()


class Envelope:
    """Interrupt blocking original observers without replacing their own limits."""

    def __init__(self, owner, deadline, phase):
        require(signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0),
                "fresh owner cannot replace another real-time timer")
        self.owner, self.phase = owner, phase
        self.handlers = {number: signal.getsignal(number)
                         for number in (signal.SIGALRM, signal.SIGINT, signal.SIGTERM)}
        self.closed = False
        signal.signal(signal.SIGALRM, self.expired)
        signal.signal(signal.SIGINT, self.interrupted)
        signal.signal(signal.SIGTERM, self.interrupted)
        signal.setitimer(signal.ITIMER_REAL, max(0.001, deadline - time.monotonic()))

    def expired(self, _number, _frame):
        self.owner.events.append({"kind": "envelope_expired", "phase": self.phase,
                                  "at_ns": time.monotonic_ns()})
        raise TimeoutError("fresh " + self.phase + " envelope expired")

    def interrupted(self, number, frame):
        self.owner.on_signal(number, frame)
        raise InterruptedError("fresh " + self.phase + " interrupted by " + str(number))

    def close(self):
        if not self.closed:
            signal.setitimer(signal.ITIMER_REAL, 0)
            for number, handler in self.handlers.items():
                signal.signal(number, handler)
            self.closed = True


class NativeJobs:
    """Use only original bound native observation/cancel roles on this fresh state."""

    def __init__(self, consumer, public, config, installation, target, binding, environment, output):
        self.consumer, self.public = consumer, public
        self.config, self.installation, self.target = config, installation, target
        self.binding, self.environment, self.output = binding, environment, output
        self.serial = 0
        self.records = {}
        self.deadline = None

    def control(self, role, query, cancel=False):
        require(self.deadline is not None and time.monotonic() + 15 <= self.deadline,
                "complete original native control window does not fit cleanup envelope")
        directory = Path(self.binding["controller_directory"])
        binary = directory / role
        raw = self.public.ordinary(binary, 2 << 20)
        require(pin(raw) == self.binding["roles"][role], "native cleanup role drift")
        packet = self.consumer.observation_frame(query)
        if cancel:
            images = [self.public.ordinary(directory / name, 1 << 20)
                      for name in ("hia-worker-prepare", "hia-job-receipt")]
            for name, raw_image in zip(("hia-worker-prepare", "hia-job-receipt"), images):
                require(pin(raw_image) == self.binding["roles"][name], "cancel authority drift")
            packet = self.consumer.cancellation_frame(query, *images)
        self.serial += 1
        label = "native-control-" + str(self.serial)
        result = self.consumer.capture_owned([binary], self.output, label, cwd=self.output,
            env={**self.environment, "PATH": "", "LANG": "C", "LC_ALL": "C"},
            timeout=15, packet=packet)
        require(result["stderr"]["bytes"] == 0, "native cleanup role emitted stderr")
        value = strict(self.public.ordinary(self.output / (label + ".stdout"), 8 << 20))
        require(value.get("job_id") == query["job_id"], "cleanup observed another job")
        return value

    def reconcile(self, deadline):
        self.deadline = deadline
        folder = Path(self.config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "fresh job namespace changed")
        paths = sorted(folder.glob("*.json"))
        require(len(paths) <= 4096, "complete original job inventory bound exceeded")
        errors = []
        for path in paths:
            row = {}
            self.records[path.name] = row
            try:
                require(time.monotonic() + 15 <= deadline,
                        "fresh job reconciliation reached its declared cleanup envelope")
                raw = self.public.ordinary(path, 4 << 20, mode=0o600)
                record = strict(raw)
                query = self.consumer.job_query(record, self.config, self.installation, self.target)
                require(path.name == query["job_id"] + ".json", "job filename binding differs")
                row.update(record=record, query=query, pin=pin(raw))
                try:
                    observed = self.control("hia-job-observation", query)
                except Exception as exc:
                    row["initial_observation_error"] = str(exc)
                    observed = {}
                if observed.get("terminal_publication_confirmed") is not True:
                    row["cancellation"] = self.control("hia-job-cancel", query, True)
                    cancel_deadline = min(deadline, time.monotonic() + 30)
                    while observed.get("terminal_publication_confirmed") is not True:
                        require(time.monotonic() < cancel_deadline, "owned native terminal is unconfirmed")
                        time.sleep(0.05)
                        observed = self.control("hia-job-observation", query)
                self.public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = strict(self.public.ordinary(remote / "request.json", 4 << 20, mode=0o600))
                require(all(request.get(k) == v for k, v in query.items()),
                        "remote request does not belong to this original fresh job")
                terminal_raw = self.public.ordinary(remote / "exit.json", 4 << 20, mode=0o600)
                witness = strict(self.public.ordinary(remote / "exit.witness.json", 4 << 20, mode=0o600))
                terminal = self.public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "terminal witness differs")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                errors.append(path.name + ": " + str(exc))
        require(not errors, "fresh native job cleanup: " + "; ".join(errors))
        return self.records


class Relay:
    """One native service, exact byte captures, bounded queues and explicit EOF scope."""

    def __init__(self, connection, command, environment, cwd, output, number, owner):
        self.socket, self.owner = connection, owner
        self.socket.setblocking(False)
        self.peer_pid, uid, _ = peer(connection)
        require(uid == os.geteuid(), "MCP IPC peer has another uid")
        self.directory = output / ("session-" + str(number))
        self.directory.mkdir(mode=0o700)
        self.input = (self.directory / "stdin").open("xb")
        self.output = (self.directory / "stdout").open("xb")
        self.errors = (self.directory / "stderr").open("xb")
        self.process = subprocess.Popen(list(map(str, command)), stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=self.errors, cwd=cwd, env=environment,
            start_new_session=True, bufsize=0)
        register(owner, self.process, "native-mcp-" + str(number))
        os.set_blocking(self.process.stdin.fileno(), False)
        os.set_blocking(self.process.stdout.fileno(), False)
        self.incoming, self.outgoing = bytearray(), bytearray()
        self.input_eof = self.output_eof = False
        self.closed_stdin = False
        self.client_reset = False
        self.close_at = None
        self.force_reason = None
        self.planned_eof = False
        self.record = {"session": number, "peer_pid": self.peer_pid, "service_pid": self.process.pid,
            "started_at_ns": time.monotonic_ns(), "state": "ACTIVE",
            "application_completion_inferred": False, "native_request_reconciliation_deferred": True,
            "input_bytes": 0, "output_bytes": 0, "checkpoint_authorized": False,
            "input_to_service_bytes": 0, "output_to_client_bytes": 0,
            "undelivered_input_bytes": 0, "undelivered_output_bytes": 0}

    def capture(self, stream, raw, key):
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
        self.record[key] += len(raw)
        require(self.record["input_bytes"] + self.record["output_bytes"] <= MAX_TRANSCRIPT,
                "MCP transcript bound exceeded; retained received bytes and unknown outcome")

    def signal(self, signum):
        try:
            signal.pidfd_send_signal(self.owner.direct_pidfds[self.process.pid], signum)
        except ProcessLookupError:
            pass

    def crash(self, reason):
        self.force_reason = reason
        self.signal(signal.SIGKILL)
        self.close_at = time.monotonic()

    def step(self):
        self.owner.tick()
        now = time.monotonic()
        if self.close_at is not None and self.process.returncode is None and now - self.close_at > 10:
            self.signal(signal.SIGKILL)
        readers, writers = [], []
        require(os.fstat(self.errors.fileno()).st_size <= MAX_TRANSCRIPT,
                "native stderr exceeded the retained transcript bound")
        if not self.input_eof and len(self.incoming) < MAX_PENDING:
            readers.append(self.socket)
        if not self.output_eof and len(self.outgoing) < MAX_PENDING:
            readers.append(self.process.stdout)
        if self.incoming and not self.closed_stdin:
            writers.append(self.process.stdin)
        if self.outgoing and not self.client_reset:
            writers.append(self.socket)
        readable, writable, _ = select.select(readers, writers, [], 0.05)
        if self.socket in readable:
            try:
                raw = self.socket.recv(min(65536, MAX_PENDING - len(self.incoming)))
            except ConnectionResetError:
                raw = b""
                self.force_reason = "CLIENT_RESET_UNKNOWN"
                self.client_reset = True
                self.record["undelivered_output_bytes"] += len(self.outgoing)
                self.outgoing.clear()
            if raw:
                self.capture(self.input, raw, "input_bytes")
                self.incoming.extend(raw)
            else:
                self.input_eof = True
                self.close_at = time.monotonic()
        if self.process.stdout in readable:
            raw = os.read(self.process.stdout.fileno(), min(65536, MAX_PENDING - len(self.outgoing)))
            if raw:
                self.capture(self.output, raw, "output_bytes")
                if self.client_reset:
                    self.record["undelivered_output_bytes"] += len(raw)
                else:
                    self.outgoing.extend(raw)
            else:
                self.output_eof = True
        if self.process.stdin in writable:
            try:
                count = os.write(self.process.stdin.fileno(), self.incoming)
                self.record["input_to_service_bytes"] += count
                del self.incoming[:count]
            except BrokenPipeError:
                self.force_reason = "SERVICE_INPUT_CLOSED_UNKNOWN"
                self.record["undelivered_input_bytes"] += len(self.incoming)
                self.incoming.clear()
                self.input_eof = True
        if self.socket in writable:
            try:
                count = self.socket.send(self.outgoing)
                self.record["output_to_client_bytes"] += count
                del self.outgoing[:count]
            except (BrokenPipeError, ConnectionResetError):
                self.force_reason = "CLIENT_RESET_UNKNOWN"
                self.client_reset = True
                self.record["undelivered_output_bytes"] += len(self.outgoing)
                self.outgoing.clear()
                self.input_eof = True
                self.close_at = time.monotonic()
        if self.input_eof and not self.incoming and not self.closed_stdin:
            self.process.stdin.close()
            self.closed_stdin = True
        if self.output_eof and self.process.returncode is None and self.close_at is None:
            self.close_at = time.monotonic()
        if self.process.returncode is not None and self.output_eof and not self.outgoing:
            return True
        if self.force_reason and self.process.returncode is not None and self.output_eof:
            return True
        return False

    def finish(self):
        if self.process.returncode is None:
            self.signal(signal.SIGTERM)
            deadline = time.monotonic() + 10
            while self.process.returncode is None and time.monotonic() < deadline:
                self.owner.tick()
                time.sleep(0.02)
            if self.process.returncode is None:
                self.signal(signal.SIGKILL)
                deadline = time.monotonic() + 3
                while self.process.returncode is None and time.monotonic() < deadline:
                    self.owner.tick()
                    time.sleep(0.02)
        require(self.process.returncode is not None, "native MCP leader not reaped")
        # A forced close may happen between reads. Preserve every remaining byte
        # actually available from the native process before closing its pipe.
        drain_deadline = time.monotonic() + 3
        while not self.output_eof and time.monotonic() < drain_deadline:
            try:
                raw = os.read(self.process.stdout.fileno(), 65536)
            except BlockingIOError:
                self.owner.tick()
                time.sleep(0.01)
                continue
            if not raw:
                self.output_eof = True
            else:
                self.capture(self.output, raw, "output_bytes")
                self.record["undelivered_output_bytes"] += len(raw)
        state = self.force_reason or (
            "CHECKPOINT_CLOSED" if self.planned_eof and self.input_eof
            and self.process.returncode == 0 and self.output_eof
            and not self.incoming and not self.outgoing
            and self.record["undelivered_input_bytes"] == self.record["undelivered_output_bytes"] == 0
            else "DISCONNECTED_UNKNOWN")
        self.record.update(state=state, returncode=self.process.returncode,
            finished_at_ns=time.monotonic_ns(), checkpoint_authorized=self.planned_eof,
            pending_input_bytes=len(self.incoming), pending_output_bytes=len(self.outgoing),
            native_stdout_complete=self.output_eof, output_eof=self.output_eof)
        for stream in (self.input, self.output, self.errors):
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        for stream in (self.process.stdin, self.process.stdout):
            if stream and not stream.closed:
                stream.close()
        self.socket.close()
        for name in ("stdin", "stdout", "stderr"):
            self.record[name] = pin((self.directory / name).read_bytes())
        save(self.directory / "result.json", self.record)
        return self.record


def serve(data_listener, control_listener, ownership, report, record, command,
          environment, cwd, output, verify_installed, verify_transport, deadline):
    """Serve actual byte streams after installation admission, under one owner.

    This seam also permits real pipe/socket/process controls without installing
    a product or pretending that a transport fixture qualifies native HIA.
    """
    relay = None
    stopping = False
    try:
        while not stopping:
            ownership.tick()
            require(not ownership.interrupted and time.monotonic() < deadline,
                    "fresh owner interrupted or reached its declared envelope")
            verify_transport()
            readable, _, _ = select.select([data_listener, control_listener], [], [],
                                           0 if relay else 0.1)
            if control_listener in readable:
                control, _ = control_listener.accept()
                with control:
                    control.settimeout(min(5, max(0.01, deadline - time.monotonic())))
                    try:
                        require(peer(control)[1] == os.geteuid(), "private control uid differs")
                        raw = bytearray()
                        while b"\n" not in raw:
                            part = control.recv(4096 - len(raw))
                            require(part and len(raw) + len(part) <= 4096,
                                    "bounded complete control line required")
                            raw.extend(part)
                        line, tail = bytes(raw).split(b"\n", 1)
                        require(not tail, "one control request per connection")
                        request = strict(line)
                        require(type(request) is dict and request.get("op")
                                in {"status", "checkpoint", "crash", "shutdown"},
                                "unknown private control operation")
                        op = request["op"]
                        require(set(request) == ({"op", "session"} if op in {"checkpoint", "crash"}
                                                 else {"op"}), "private control has extra fields")
                        if op in {"checkpoint", "crash"}:
                            require(relay is not None and type(request["session"]) is int
                                    and request["session"] == relay.record["session"],
                                    "exact live session required")
                            if op == "checkpoint":
                                relay.planned_eof = True
                                relay.record["checkpoint_authorized"] = True
                            else:
                                relay.crash("OWNER_REQUESTED_CRASH")
                        if op == "shutdown":
                            stopping = True
                        response = {"ok": True, "status": report["status"], "owner_pid": os.getpid(),
                            "ready_sha256": report["ready"]["sha256"],
                            "active": None if relay is None else relay.record,
                            "sessions": report["sessions"], "shutdown_requested": stopping}
                    except Exception as exc:
                        report.setdefault("control_rejections", []).append({
                            "type": type(exc).__name__, "message": str(exc),
                            "at_ns": time.monotonic_ns()})
                        require(len(report["control_rejections"]) <= 4096,
                                "bounded control rejection inventory exceeded")
                        response = {"ok": False, "owner_pid": os.getpid(),
                            "ready_sha256": report["ready"]["sha256"],
                            "error": {"type": type(exc).__name__, "message": str(exc)}}
                    try:
                        control.sendall(encoded(response) + b"\n")
                    except (BrokenPipeError, ConnectionResetError, TimeoutError) as exc:
                        report.setdefault("control_response_errors", []).append({
                            "type": type(exc).__name__, "at_ns": time.monotonic_ns()})
                        require(len(report["control_response_errors"]) <= 4096,
                                "bounded control response error inventory exceeded")
            if data_listener in readable and not stopping:
                connection, _ = data_listener.accept()
                if relay is not None or peer(connection)[1] != os.geteuid():
                    connection.close()
                else:
                    try:
                        require(len(report["sessions"]) < MAX_SESSIONS,
                                "declared fresh session count exceeded")
                        verify_installed()
                        relay = Relay(connection, command, environment, cwd, output,
                                      len(report["sessions"]) + 1, ownership)
                    except BaseException:
                        connection.close()
                        raise
                    report["active"] = relay.record
                    record()
            if relay is not None:
                if stopping:
                    relay.force_reason = "OWNER_SHUTDOWN"
                if stopping or relay.step():
                    report["sessions"].append(relay.finish())
                    relay = None
                    report["active"] = None
                    record()
    finally:
        if relay is not None:
            try:
                relay.force_reason = "OWNER_FAILURE"
                report["sessions"].append(relay.finish())
                report["active"] = None
            except BaseException as exc:
                report["cleanup_errors"].append("native service: " + str(exc))
            record()


def fresh_base(private, installation, source, target):
    return {"state_dir": str(private / "controller-state"),
        "controller_workspace_roots": [str(private.parent)],
        "hosts": {HOST: {"execution_mode": "operator", "ssh_target": target, "platform": "linux",
            "remote_state_dir": str(private / "owner-state"), "allow_execute": True,
            "allow_write": True, "allow_job_network": True, "allow_detached_fallback": False,
            "allowed_cwd_prefixes": [str(private)],
            "allowed_read_path_prefixes": [str(private), str(source), "/usr/bin", "/bin"],
            "allowed_write_path_prefixes": [str(private)]}},
        "hia_worker": {"host": HOST, "python_executable": "/unbound/native-worker",
            "working_directory": str(installation), "state_root": str(private / "worker-state"),
            "artifact_roots": [str(private / "inputs")], "worker_sha256": "0" * 64,
            "backend_sha256": "0" * 64, "catalog_sha256": "0" * 64,
            "native_helpers_sha256": "0" * 64, "native_helpers_manifest": "/unbound/worker.json",
            "timeout_seconds": 120, "memory_max_bytes": 1073741824}}


def validate_physical_parent(value, admission, parent, parent_raw, parent_path,
                             lifecycle_raw, lifecycle_path):
    """Require cleanup of the exact qualified parent before fresh SSH ownership."""
    require(type(value) is dict
            and value.get("schema") == "hepta.runtime.physical-current-native-campaign.v1"
            and value.get("status") == "PASS" and "error" not in value
            and value.get("cleanup_errors") == [],
            "original physical owner must finish cleanly before fresh SSH ownership")
    expected = {
        "acceptance": {"path": str(parent_path), **pin(parent_raw)},
        "lifecycle": {"path": str(lifecycle_path), **pin(lifecycle_raw)},
        "installed_binding": parent["installed_binding"],
        "distribution": parent["distribution_inputs"][0],
    }
    require(value.get("sources") == parent["sources"]
            and value.get("source_admission") == admission
            and value.get("result") == expected,
            "physical cleanup belongs to another source, parent, lifecycle or installation")


def run(args):
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "fresh native owner requires a non-root Linux x86-64 operator")
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize,
            "run owner with -I -B and assertions")
    require(3810 <= args.work_seconds <= 21600, "explicit owner work envelope must be 3810..21600s")
    for value in (args.expected_runtime_source, args.observer_commit, args.observer_blob):
        require(re.fullmatch("[0-9a-f]{40}", value), "complete source identities required")
    runtime, source, output = (Path(v).absolute() for v in (args.runtime_source, args.hepta, args.output))
    require(runtime.resolve(strict=True) == runtime and source.resolve(strict=True) == source,
            "canonical exact product source roots required")
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_symlink() and not output.is_relative_to(runtime)
            and not output.is_relative_to(source), "fresh independent owner output required")
    own = Path(__file__).read_bytes()
    require(sha1(b"blob " + str(len(own)).encode() + b"\0" + own).hexdigest() == args.observer_blob
            and git(runtime, "show", args.observer_commit + ":tests/hia_fresh_agent_owner.py") == own,
            "separately published observer bytes differ")
    os.umask(0o077)
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    (private / "inputs").mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "HOLD", "sessions": [], "cleanup_errors": [],
        "started_at_ns": time.monotonic_ns(), "work_seconds": args.work_seconds,
        "cleanup_seconds": 180, "final_pidfd_cleanup_seconds": 3,
        "observer": {"commit": args.observer_commit, "blob": args.observer_blob, **pin(own)},
        "claims": {"model_task_success": False, "installation_is_not_task_qualification": True,
            "serialized_reports_are_not_proof_authority": True, "production_activated": False,
            "original_campaign_modified": False, "original_stage_budgets_changed": False}}
    def record():
        save(output / "owner.json", report)
    common = public = consumer = campaign = lifecycle = physical = None
    ownership = ssh = jobs = envelope = None
    listeners = []
    ready_path = output / "ready.json"
    deadline = time.monotonic() + args.work_seconds
    try:
        record()
        campaign = module(runtime, args.expected_runtime_source, "tests/hia_current_native_campaign.py")
        admission = campaign.select_source(runtime, args.expected_runtime_source)
        require(campaign.git(source, "rev-parse", "HEAD").decode().strip()
                == admission["hepta_source"]["commit"], "selected Hepta source differs")
        expected_hepta = admission["hepta_source"]["commit"]
        common = module(runtime, args.expected_runtime_source, "tests/hia_native_helper_mcp_integration.py")
        public = module(runtime, args.expected_runtime_source, "tests/hia_installed_public_jobs_integration.py")
        consumer = module(runtime, args.expected_runtime_source, "tests/hia_current_native_acceptance.py")
        lifecycle = module(runtime, args.expected_runtime_source, "tests/hia_current_native_lifecycle.py")
        physical = module(runtime, args.expected_runtime_source, "tests/hia_current_native_physical.py")
        owner_module = module(runtime, args.expected_runtime_source, ".github/scripts/hia_native_prepare.py")
        ownership = owner_module.Owner()
        envelope = Envelope(ownership, deadline, "work")
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, expected_hepta)}
        require(report["sources"]["hepta"]["tree"] == admission["hepta_source"]["tree"], "Hepta tree drift")
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_native_cold_chain import collection_members
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_agent_native_qualification import campaign_binding
        parent_path = Path(args.parent_report).absolute()
        require(not parent_path.is_relative_to(output), "parent report cannot be supplied by this owner")
        parent_raw = public.ordinary(parent_path, 64 << 20, mode=0o600)
        require(sha256(parent_raw).hexdigest() == args.parent_report_sha256, "parent receipt changed")
        parent = lifecycle.validate_parent(strict(parent_raw), args.expected_runtime_source, expected_hepta)
        require(parent["sources"] == report["sources"], "parent source identity differs")
        default_raw = public.ordinary(parent_path.parent / "default-distribution/result.json", 64 << 20)
        require(pin(default_raw) == parent["public_default_report"], "parent public build receipt changed")
        defaults = consumer.validate_default_report(strict(default_raw), expected_hepta)
        selected = parent["distribution_inputs"][0]
        package = common.ordinary_bytes(Path(selected["package"]), 512 << 20, single_link=False)
        require(sha256(package).hexdigest() == selected["package_sha256"], "actual complete package changed")
        members, _ = collection_members(package, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"],
                "complete parent package member identities differ")
        depot = Path(selected["depot"])
        require({p.name for p in depot.iterdir()} == set(members), "ordinary depot inventory changed")
        for name, row in members.items():
            require(pin(public.ordinary(depot / name, 512 << 20, mode=row["mode"]))
                    == consumer.content(row), "ordinary installed member changed: " + name)
        cold = read_cold_build_inputs(Path(selected["cold_report"]))
        require(cold.native and cold.source_head == expected_hepta and str(cold.compiler) == selected["compiler"],
                "fresh installation requires the original complete same-source native cold")
        require(pin(cold.report_bytes) == consumer.content(defaults[0]["actual_cold"])
                and pin(cold.compiler_bytes) == consumer.content(defaults[0]["actual_compiler"]),
                "actual cold/compiler differs from qualified public build")
        cold.unchanged()
        report["cold_inputs"] = {
            "source_head": cold.source_head, "native": cold.native,
            "compiler": {"path": str(cold.compiler), **pin(cold.compiler_bytes)},
            "report": {"path": selected["cold_report"], **pin(cold.report_bytes)}}
        catalog = public.ordinary(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        require(pin(catalog) == admission["catalog"], "complete native tool catalog differs")
        old_base = strict(public.ordinary(parent_path.parent / "private/input-runtime-config.json", 64 << 20, mode=0o600))
        old_installation = parent_path.parent / "private/native-installation"
        require(public.installed_binding(old_installation, old_base, catalog)[3] == parent["installed_binding"],
                "original nineteen-role installation changed")
        # The supplied parent is fully closed before another known_hosts owner starts.
        lifecycle_path = parent_path.parent.parent / "lifecycle/report.json"
        lifecycle_raw = public.ordinary(lifecycle_path, 64 << 20, mode=0o600)
        campaign.validate_lifecycle(parent, strict(lifecycle_raw), parent_raw, parent_path)
        physical_raw = public.ordinary(parent_path.parent.parent / "physical-campaign.json", 64 << 20, mode=0o600)
        physical_report = strict(physical_raw)
        validate_physical_parent(physical_report, admission, parent, parent_raw, parent_path,
                                 lifecycle_raw, lifecycle_path)
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        report["parent_lifecycle"] = pin(lifecycle_raw)
        report["parent_physical"] = pin(physical_raw)
        report["distribution"] = selected
        report["namespace"] = campaign_binding(args.campaign_id)
        report["preexisting_user_scope"] = physical.preexisting_user_scope()
        environment = {k: v for k, v in common.clean_environment().items()
            if not k.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        ssh_output = output / "ssh"
        ssh_output.mkdir(mode=0o700)
        ssh_private = ssh_output / "private"
        ssh_private.mkdir(mode=0o700)
        ssh = common.DisposableSSH(ssh_private, ssh_output, environment)
        ssh.start()
        require(not ssh.linger_enabled_here, "fresh owner cannot enable user linger")
        for proc, name in ((ssh.agent, "private-ssh-agent"), (ssh.daemon, "private-sshd")):
            register(ownership, proc, name)
        installation = private / "native-installation"
        base = fresh_base(private, installation, source, ssh.target)
        base_path = private / "input-runtime-config.json"
        public.write_json(base_path, base)
        installer = depot / "hia-worker-install"
        require(not ownership.interrupted and deadline - time.monotonic() >= 3630,
                "complete original installation window does not fit remaining owner envelope")
        consumer.capture_owned(["/usr/bin/strace", "-f", "-qq", "-s", "4096", "-e",
            "trace=execve,execveat", "-o", output / "native-worker-install.exec.trace", installer,
            "--source", source, "--output", installation, "--compiler", selected["compiler"],
            "--cold-report", selected["cold_report"], "--package", selected["package"],
            "--package-sha256", selected["package_sha256"], "--runtime-config", base_path,
            "--artifact-root", private / "inputs", "--timeout-seconds", "3600"],
            output, "native-worker-install", cwd=source,
            env={"PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=3630)
        report["install_receipt"] = public.install_receipt(
            public.ordinary(output / "native-worker-install.stdout", 64 << 20), selected["package_sha256"])
        report["install_trace"] = public.trace_native_install(output / "native-worker-install.exec.trace", installer)
        config_path, config, manifest, binding = public.installed_binding(installation, base, catalog)
        report["installed_binding"] = binding
        worker_profile = public.ordinary(installation / "worker.json", 64 << 20)
        require(sha256(worker_profile).hexdigest() == binding["worker_profile_sha256"],
                "checker authority profile changed after installation admission")
        report["checker_authority"] = {
            "kind": "actual-installed-native-worker-profile",
            "profile": {"path": str(installation / "worker.json"), **pin(worker_profile)},
            "profile_schema": strict(worker_profile).get("schema"),
            "worker_entry_sha256": binding["worker_entry_sha256"],
            "independent_checker_sha256": None,
            "scope": "The actual installed profile defines checker member authority; no synthetic unified checker digest."}
        command = [depot / "hia-mcp-service", config_path, binding["runtime_config_sha256"],
                   manifest, binding["controller_manifest_sha256"]]
        jobs_output = output / "native-job-reconciliation"
        jobs_output.mkdir(mode=0o700)
        jobs = NativeJobs(consumer, public, config, installation, ssh.target, binding, ssh.env, jobs_output)
        require(not (Path(config["state_dir"]) / "jobs").exists(), "fresh installation has preexisting controller jobs")
        for name in ("data.sock", "control.sock"):
            listener, identity = bind_socket(private / name)
            listeners.append((private / name, listener, identity))
        data_listener, control_listener = listeners[0][1], listeners[1][1]
        ready = {"schema": READY, "owner_pid": os.getpid(), "owner_start_ticks": ticks(os.getpid()),
            "uid": os.geteuid(), "boot_sha256": sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest(),
            "data_socket": str(listeners[0][0]), "control_socket": str(listeners[1][0]),
            "output": str(output), "observer": report["observer"], "sources": report["sources"],
            "namespace": report["namespace"], "installed_binding": binding,
            "cold_inputs": report["cold_inputs"], "checker_authority": report["checker_authority"],
            "package_sha256": selected["package_sha256"], "installation_ready": True,
            "model_task_success": False, "server_argv": list(map(str, command))}
        report["ready"] = save(ready_path, ready)
        report["status"] = "READY"
        record()
        def verify_installed():
            require(public.installed_binding(installation, base, catalog)[3] == binding,
                    "installed identity drift before native service start")
        def verify_transport():
            require(ssh.agent.returncode is None and ssh.daemon.returncode is None,
                    "owned SSH transport exited")
        serve(data_listener, control_listener, ownership, report, record, command,
              ssh.env, source, output, verify_installed, verify_transport, deadline)
        report["status"] = "STOPPING"
        require(public.installed_binding(installation, base, catalog)[3] == binding, "installed terminal identity drift")
        cold.unchanged()
        require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                and common.source_identity(source, expected_hepta) == report["sources"]["hepta"],
                "product source changed during fresh owner")
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        if envelope is not None:
            envelope.close()
        cleanup_deadline = time.monotonic() + 180
        cleanup_envelope = None
        try:
            if ownership is not None:
                cleanup_envelope = Envelope(ownership, cleanup_deadline, "cleanup")
            if jobs is not None:
                try:
                    report["native_jobs"] = jobs.reconcile(cleanup_deadline)
                except BaseException as exc:
                    report["native_jobs"] = jobs.records
                    report["cleanup_errors"].append("native jobs: " + str(exc))
            for path, listener, identity in listeners:
                listener.close()
                try:
                    remove_socket(path, identity)
                except BaseException as exc:
                    report["cleanup_errors"].append(str(exc))
            if ssh is not None:
                try:
                    report["cleanup_errors"].extend(ssh.close())
                except BaseException as exc:
                    report["cleanup_errors"].append("SSH: " + str(exc))
        except BaseException as exc:
            report["cleanup_errors"].append("cleanup envelope: " + str(exc))
        finally:
            if cleanup_envelope is not None:
                cleanup_envelope.close()
            if ownership is not None:
                try:
                    report["process_cleanup"] = ownership.cleanup()
                    report["process_events"] = ownership.events
                    if not report["process_cleanup"]["complete"]:
                        report["cleanup_errors"].append("fresh owner has unreaped descendants")
                finally:
                    ownership.close()
        report["finished_at_ns"] = time.monotonic_ns()
        report["status"] = "OWNER_CLEANUP_PASS" if not report.get("error") and not report["cleanup_errors"] else "HOLD"
        record()
    return 0 if report["status"] == "OWNER_CLEANUP_PASS" else 1


def read_ready(path, expected):
    raw = ordinary(path, 1 << 20, mode=0o600)
    require(sha256(raw).hexdigest() == expected, "ready receipt differs from administrator pin")
    ready = strict(raw)
    require(ready.get("schema") == READY and ready.get("installation_ready") is True
            and ready.get("uid") == os.geteuid() and type(ready.get("owner_pid")) is int
            and ticks(ready["owner_pid"]) == ready["owner_start_ticks"]
            and sha256(Path("/proc/sys/kernel/random/boot_id").read_bytes()).hexdigest()
                == ready["boot_sha256"], "ready owner is not the original live process")
    ready["_ready_sha256"] = expected
    return ready


def connect_ready(ready, field):
    path = Path(ready[field])
    expected_name = {"data_socket": "data.sock", "control_socket": "control.sock"}[field]
    require(path == Path(ready["output"]) / "private" / expected_name
            and path.parent.resolve(strict=True) == path.parent
            and not any(p.is_symlink() for p in (path, *path.parents)), "IPC socket escaped owner private directory")
    info = path.stat(follow_symlinks=False)
    require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o600, "private IPC socket type, owner or mode differs")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(5)
        connection.connect(str(path))
        pid, uid, _ = peer(connection)
        require((pid, uid) == (ready["owner_pid"], ready["uid"]), "IPC peer is not original owner")
        return connection
    except BaseException:
        connection.close()
        raise


def control_request(ready, value):
    with connect_ready(ready, "control_socket") as connection:
        connection.sendall(encoded(value) + b"\n")
        raw = bytearray()
        while b"\n" not in raw:
            chunk = connection.recv(65536)
            require(chunk and len(raw) + len(chunk) <= 4 << 20, "bounded complete control response required")
            raw.extend(chunk)
        line, tail = bytes(raw).split(b"\n", 1)
        require(not tail, "control response has trailing bytes")
        value = strict(line)
        require(value.get("ok") is True and value.get("owner_pid") == ready["owner_pid"]
                and value.get("ready_sha256") == ready["_ready_sha256"],
                "private control response has another owner, ready receipt or rejected operation")
        return value


def attach(args):
    ready = read_ready(Path(args.ready).absolute(), args.ready_sha256)
    connection = connect_ready(ready, "data_socket")
    connection.setblocking(False)
    incoming, outgoing = bytearray(), bytearray()
    stdin_eof = remote_eof = half_closed = False
    received = 0
    session = None
    descriptors = (sys.stdin.fileno(), sys.stdout.fileno())
    was_blocking = tuple(os.get_blocking(fd) for fd in descriptors)
    try:
        for fd in descriptors:
            os.set_blocking(fd, False)
        deadline = time.monotonic() + 180
        while session is None:
            state = control_request(ready, {"op": "status"})
            active = state.get("active")
            if active and active["peer_pid"] == os.getpid():
                session = active["session"]
                break
            require(time.monotonic() < deadline, "owner did not admit this exact attachment")
            time.sleep(0.05)
        while not remote_eof or outgoing:
            readers, writers = [], []
            if not stdin_eof and len(incoming) < MAX_PENDING:
                readers.append(descriptors[0])
            if not remote_eof and len(outgoing) < MAX_PENDING:
                readers.append(connection)
            if incoming:
                writers.append(connection)
            if outgoing:
                writers.append(descriptors[1])
            readable, writable, _ = select.select(readers, writers, [], 1)
            if descriptors[0] in readable:
                raw = os.read(descriptors[0], min(65536, MAX_PENDING - len(incoming)))
                if raw:
                    incoming.extend(raw)
                else:
                    stdin_eof = True
            if connection in readable:
                raw = connection.recv(min(65536, MAX_PENDING - len(outgoing)))
                if raw:
                    received += len(raw)
                    outgoing.extend(raw)
                else:
                    remote_eof = True
            if connection in writable:
                count = connection.send(incoming[:65536])
                del incoming[:count]
            if descriptors[1] in writable:
                count = os.write(descriptors[1], outgoing[:65536])
                del outgoing[:count]
            if stdin_eof and not incoming and not half_closed:
                connection.shutdown(socket.SHUT_WR)
                half_closed = True
    finally:
        connection.close()
        for fd, blocking in zip(descriptors, was_blocking):
            os.set_blocking(fd, blocking)
    deadline = time.monotonic() + 3
    record = None
    while record is None:
        state = control_request(ready, {"op": "status"})
        record = next((row for row in state["sessions"] if row["session"] == session
                       and row["peer_pid"] == os.getpid()), None)
        if record is not None or time.monotonic() >= deadline:
            break
        time.sleep(0.02)
    require(stdin_eof and not incoming and received and record is not None
            and record["state"] == "CHECKPOINT_CLOSED" and record.get("native_stdout_complete") is True
            and record.get("checkpoint_authorized") is True,
            "MCP attachment ended without an administrator checkpoint; application outcome remains unknown")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    run_parser = sub.add_parser("run")
    for name in ("runtime-source", "hepta", "output", "parent-report", "parent-report-sha256",
                 "expected-runtime-source", "observer-commit", "observer-blob", "campaign-id"):
        run_parser.add_argument("--" + name, required=True)
    run_parser.add_argument("--work-seconds", type=int, required=True)
    for name in ("attach", "control"):
        selected = sub.add_parser(name)
        selected.add_argument("--ready", required=True)
        selected.add_argument("--ready-sha256", required=True)
        if name == "control":
            selected.add_argument("--op", choices=("status", "checkpoint", "crash", "shutdown"), required=True)
            selected.add_argument("--session", type=int)
    args = parser.parse_args(argv)
    try:
        if args.mode == "run":
            return run(args)
        if args.mode == "attach":
            return attach(args)
        request = {"op": args.op}
        if args.session is not None:
            request["session"] = args.session
        ready = read_ready(Path(args.ready).absolute(), args.ready_sha256)
        print(json.dumps(control_request(ready, request), sort_keys=True))
        return 0
    except BaseException as exc:
        print(type(exc).__name__ + ": " + str(exc), file=sys.stderr, flush=True)
        return 74


if __name__ == "__main__":
    raise SystemExit(main())

