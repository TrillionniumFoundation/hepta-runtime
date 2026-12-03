#!/usr/bin/env python3
"""Fresh CLI Agent over one already-qualified, unchanged native MCP installation.

This is a model-driven functional exercise. It does not qualify held-out
maintenance performance, NDU advantage, model training exposure, or complete
monetary cost. All original distribution and worker bounds remain upstream.
"""
from __future__ import annotations

import argparse
from collections import Counter
import copy
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import time
import traceback
import types

SCHEMA = "hepta.runtime.current-native-fresh-agent.v1"
SERVER = "hia_native"
TOOLS = frozenset(("hia_describe", "hia_artifact", "hia_read", "hia_context",
    "hia_inspect", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate",
    "hia_adopt", "hia_rollback"))
MUTABLE = TOOLS - {"hia_describe", "hia_read", "hia_inspect"}
LINE_LIMIT = 4 << 20
WIRE_LIMIT = 32 << 20
MAX_CALLS = 192
MODEL_WALL_SECONDS = 1800
MODEL_TOKEN_LIMIT = 2_000_000


def require(condition, message):
    if not condition:
        raise ValueError(message)


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def strict_json(raw):
    def unique(pairs):
        value = {}
        for key, item in pairs:
            require(key not in value, "duplicate JSON field")
            value[key] = item
        return value
    def nonfinite(_value):
        raise ValueError("nonfinite JSON value")
    return json.loads(raw, object_pairs_hook=unique, parse_constant=nonfinite)


def pin(raw):
    return {"bytes": len(raw), "sha256": sha256(raw).hexdigest()}


def ordinary(path, maximum, mode=None, *, single_link=True):
    path = Path(path)
    info = path.lstat()
    import stat
    require(stat.S_ISREG(info.st_mode) and (not single_link or info.st_nlink == 1)
            and info.st_size <= maximum, "unsafe or oversized file: " + str(path))
    if mode is not None:
        require(stat.S_IMODE(info.st_mode) == mode, "file mode changed: " + str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    require(len(raw) == info.st_size and all(getattr(after, key) == getattr(info, key) for key in fields),
            "file changed while being read: " + str(path))
    return raw


def save(path, value):
    raw = encoded(value) + b"\n"
    with Path(path).open("wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def rpc_id(value):
    require(type(value) in (str, int), "JSON-RPC ID must be an exact string or integer")
    return (type(value).__name__, str(value))


def request_guard(message, descriptor, state):
    require(type(message) is dict and message.get("jsonrpc") == "2.0"
            and type(message.get("method")) is str, "invalid client JSON-RPC request")
    method, params = message["method"], message.get("params", {})
    require(type(params) is dict, "request parameters must be an object")
    if "id" in message:
        key = rpc_id(message["id"])
        require(key not in state["seen_ids"], "client reused a JSON-RPC request ID")
        state["seen_ids"].add(key)
        state["pending"][key] = copy.deepcopy(message)
    else:
        require(method in ("notifications/initialized", "notifications/cancelled"),
                "unregistered client notification")
    require(method in ("initialize", "notifications/initialized", "notifications/cancelled",
                       "ping", "tools/list", "tools/call"), "unregistered client method")
    if method == "initialize":
        require(not state["initializing"], "second initialization refused")
        state["initializing"] = True
    elif method == "tools/call":
        require(state["initializing"] and "id" in message, "tool call lacks initialization or ID")
        name, arguments = params.get("name"), params.get("arguments")
        require(name in TOOLS and type(arguments) is dict, "non-HIA tool refused")
        state["tool_calls"] += 1
        require(state["tool_calls"] <= MAX_CALLS, "fresh Agent exceeded its call limit")
        if name != "hia_describe":
            require(arguments.get("catalog_sha256") == descriptor["catalog_sha256"],
                    "Agent selected another catalog")
        if name in MUTABLE:
            request_key = arguments.get("request_key")
            require(type(request_key) is str and request_key.startswith(descriptor["request_prefix"]),
                    "Agent request key escaped its private campaign")
            body = encoded({"tool": name, "arguments": arguments})
            require(request_key not in state["requests"] or state["requests"][request_key] == body,
                    "a same-key replay changed its original body")
            state["requests"][request_key] = body
        if name in ("hia_adopt", "hia_rollback"):
            require(arguments.get("target_slot") == descriptor["target_slot"],
                    "Agent mutation escaped its private target slot")


def response_guard(message, state):
    require(type(message) is dict and message.get("jsonrpc") == "2.0",
            "invalid native JSON-RPC response")
    if "id" not in message:
        require(type(message.get("method")) is str, "invalid native notification")
        return
    key = rpc_id(message["id"])
    require(key in state["pending"] and (("result" in message) != ("error" in message)),
            "native response has no exact pending request")
    state["pending"].pop(key)



class ProxyObserver:
    """Private bounded RPCs on the real restarted stream, with separate raw logs."""
    def __init__(self, process, deadline, folder):
        self.process, self.deadline, self.folder = process, deadline, folder
        self.counter, self.pending = 0, b""
        self.records = []

    def _write(self, raw):
        import select
        view = memoryview(raw)
        while view:
            require(time.monotonic() < self.deadline, "lifecycle barrier write deadline expired")
            if not select.select([], [self.process.stdin], [], 0.05)[1]:
                continue
            try:
                count = os.write(self.process.stdin.fileno(), view)
            except BlockingIOError:
                continue
            require(count > 0, "lifecycle barrier pipe write failed")
            view = view[count:]

    def _read(self):
        import select
        while b"\n" not in self.pending:
            require(time.monotonic() < self.deadline, "lifecycle barrier response deadline expired")
            if not select.select([self.process.stdout], [], [], 0.05)[0]:
                require(self.process.poll() is None, "restarted service exited before its response")
                continue
            chunk = os.read(self.process.stdout.fileno(), 65536)
            require(chunk, "restarted service closed its response stream")
            self.pending += chunk
            require(len(self.pending) <= LINE_LIMIT, "barrier response exceeded original line bound")
        raw, self.pending = self.pending.split(b"\n", 1)
        return strict_json(raw)

    def rpc(self, method, params):
        self.counter += 1
        request = {"jsonrpc": "2.0", "id": self.folder.name + "-barrier-" + str(self.counter),
                   "method": method, "params": params}
        self.records.append({"request": request})
        save(self.folder / "observer-rpc.json", self.records)
        self._write(encoded(request) + b"\n")
        response = self._read()
        self.records[-1]["response"] = response
        save(self.folder / "observer-rpc.json", self.records)
        require(response.get("jsonrpc") == "2.0"
                and type(response.get("id")) is str and response["id"] == request["id"]
                and "result" in response and "error" not in response,
                "barrier received a foreign or failed RPC response")
        return response["result"]

    def call(self, tool, arguments):
        original = encoded(arguments)
        operation = None
        while True:
            response = domain_result(self.rpc("tools/call", {"name": tool, "arguments": strict_json(original)}))
            if response.get("status") == "accepted":
                observed = response["operation"]
                selected = {key: observed[key] for key in ("host", "job_id", "request_sha256")}
                require(operation is None or operation == selected, "barrier original job changed")
                operation = selected
                continue
            require(response.get("status") == "completed", "barrier original operation did not complete")
            return response




def public_descriptor(descriptor):
    """Publish paths and input pins, never the inherited execution environment."""
    value = copy.deepcopy(descriptor)
    for row in (value, value.get("loaded_consumer", {})):
        environment = row.pop("environment", None)
        if environment is not None:
            require(type(environment) is dict, "private environment must be an object")
            row["environment_keys"] = sorted(environment)
    return value


def checker_sandbox(spec, release, request, folder, command):
    """Expose installed files and exact inputs in a private, disconnected mount tree."""
    executable = Path(spec["sandbox"]["path"])
    require(pin(ordinary(executable, 4 << 20)) == spec["sandbox"]["pin"], "namespace owner changed")
    result = [str(executable), "--unshare-all", "--die-with-parent", "--new-session",
              "--clearenv", "--ro-bind", "/usr", "/usr"]
    for name in ("/bin", "/lib", "/lib64"):
        path = Path(name)
        if path.is_symlink():
            result += ["--symlink", os.readlink(path), name]
        elif path.exists():
            result += ["--ro-bind", name, name]
    result += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
               "--setenv", "PATH", "", "--setenv", "LANG", "C", "--setenv", "LC_ALL", "C",
               "--bind", str(folder), str(folder), "--chdir", str(folder)]
    roots = {str(Path(release["reference_companion"]["installation_root"]))}
    if request["phase"] != "admission":
        roots.add(spec["slot_store"]["release"])
        state = spec["slot_store"]["state_root"]
        result += ["--bind", state, state]
    for root in sorted(roots):
        result += ["--ro-bind", root, root]
    paths = {spec["release"], str(folder / "request.json"), spec["helper"]["path"]}
    def members(value):
        if type(value) is dict:
            if type(value.get("path")) is str:
                paths.add(value["path"])
            for item in value.values():
                members(item)
        elif type(value) is list:
            for item in value:
                members(item)
    members(release)
    members(request.get("files", {}))
    for path in sorted(paths):
        if not any(Path(path).is_relative_to(Path(root)) for root in roots):
            result += ["--ro-bind", path, path]
    return [*result, "--", *map(str, command)]


def run_loaded_consumer(spec, request, folder, deadline):
    """Use the same bounded owner as installed acceptance; never retry a child."""
    folder.mkdir(mode=0o700, exist_ok=False)
    release_raw = ordinary(spec["release"], 16 << 20)
    require(pin(release_raw)["sha256"] == spec["release_sha256"], "checker release manifest changed")
    release = strict_json(release_raw)
    expected_raw = ordinary(spec["expected"], 16 << 20)
    require(pin(expected_raw)["sha256"] == spec["expected_sha256"], "checker source admission changed")
    request = {"schema": "hepta.runtime.independent-loaded-request.v1", **request,
               "expected": strict_json(expected_raw)}
    request_path = folder / "request.json"
    save(request_path, request)
    helper = Path(spec["helper"]["path"])
    require(pin(ordinary(helper, 4 << 20)) == spec["helper"]["pin"], "installed consumer source changed")
    owner_raw = ordinary(spec["owner"]["path"], 4 << 20)
    require(pin(owner_raw) == spec["owner"]["pin"], "bounded command owner source changed")
    owner = types.ModuleType("loaded_consumer_owner")
    owner.__file__ = spec["owner"]["path"]
    exec(compile(owner_raw, owner.__file__, "exec", dont_inherit=True), owner.__dict__)
    remaining = deadline - time.monotonic()
    require(remaining > 0, "lifecycle barrier exhausted its original tool deadline")
    command = [release["reference_companion"]["python"], "-I", "-S", "-B", helper,
               "--release", spec["release"], "--release-sha256", spec["release_sha256"],
               "--request", request_path, "--request-sha256", pin(ordinary(request_path, 16 << 20))["sha256"],
               "--output", folder / "consumer"]
    environment = {key: value for key, value in spec["environment"].items()
                   if not key.startswith(("HEPTA_", "HIA_", "PYTHON", "LD_"))}
    command = checker_sandbox(spec, release, request, folder, command)
    owner.capture_owned(command, folder, "independent", cwd=folder, env=environment, timeout=remaining)
    raw = ordinary(folder / "consumer/report.json", 16 << 20)
    report = strict_json(raw)
    require(report.get("schema") == "hepta.runtime.independent-loaded-consumer.v1"
            and report.get("status") == "PASS" and report.get("actor") == "independent_installed_consumer"
            and report.get("worker_live_mapping_proved") is False
            and report.get("producer_imported") is False and report.get("captured_source_loader") is True
            and report.get("request") == pin(ordinary(request_path, 16 << 20))
            and report.get("release") == pin(release_raw),
            "independent installed checker did not complete its exact admitted request")
    require(time.monotonic() <= deadline, "lifecycle barrier exceeded original tool deadline")
    return {"path": str(folder / "consumer/report.json"), **pin(raw), "observation": report}


def lifecycle_barrier(descriptor, folder, process, original, calls, initialize, initialized, stderr, outer_deadline):
    """Withhold the original terminal response until actual current-slot execution."""
    import select
    phase = "candidate_after_restart" if original["tool"] == "hia_adopt" else "baseline_after_rollback"
    directory = folder / phase
    directory.mkdir(mode=0o700, exist_ok=False)
    deadline = min(outer_deadline, time.monotonic() + 180)
    record = {"phase": phase, "status": "HOLD", "actor": "observer",
              "original_terminal": original, "old_service_pid": process.pid,
              "deadline_seconds": 180, "started_ns": time.monotonic_ns(),
              "original_response_withheld": True, "second_model_turn": False}
    observer = None
    def persist():
        save(directory / "barrier.json", record)
    try:
        persist()
        if phase == "candidate_after_restart":
            process.stdin.close()
            process.wait(timeout=min(3, max(0.01, deadline - time.monotonic())))
            require(process.returncode == 0 and not os.read(process.stdout.fileno(), LINE_LIMIT),
                    "original service did not close cleanly at durable adoption")
            process.stdout.close()
            record["old_service_returncode"] = process.returncode
            record["old_service_reaped_ns"] = time.monotonic_ns()
            process = subprocess.Popen(descriptor["command"], cwd=descriptor["cwd"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
                env=descriptor["environment"], bufsize=0, start_new_session=False)
            for stream in (process.stdin, process.stdout):
                os.set_blocking(stream.fileno(), False)
            record["new_service_pid"] = process.pid
            require(process.pid != record["old_service_pid"], "service did not actually restart")
            observer = ProxyObserver(process, deadline, directory)
            fresh = observer.rpc("initialize", initialize)
            require(fresh == initialized, "restarted service changed its initialization contract")
            observer._write(encoded({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}) + b"\n")
            record["restart_initialized_ns"] = time.monotonic_ns()
            replay = observer.call(original["tool"], original["arguments"])
            require(replay == original["response"], "restarted service did not recover exact original adoption")
            record["original_adoption_replay"] = replay
        else:
            observer = ProxyObserver(process, deadline, directory)
        selected = original["response"]["result"]
        artifact = selected["active_artifact"]
        builds = [row for row in calls if row["tool"] == "hia_emit" and row["response"].get("status") == "completed"
                  and row["response"]["result"].get("native_artifact") == artifact]
        require(len(builds) == 1, "active slot artifact lacks its original Agent emission")
        emitted = builds[0]["response"]["result"]
        references = {"core": emitted["candidate"], "final": artifact, "build_receipt": emitted["build_receipt"]}
        files, data = {}, {}
        for name in ("build_receipt", "core", "final", "object"):
            if name == "object":
                references[name] = strict_json(data["build_receipt"])["object_artifact"]
            raw = observer_read_artifact(observer.call, references[name], descriptor["catalog_sha256"])
            path = directory / (name + ".bin")
            with path.open("xb") as stream:
                stream.write(raw)
            files[name] = {"path": str(path), "mode": 0o600, **pin(raw)}
            data[name] = raw
        spec = descriptor["loaded_consumer"]
        request = {"phase": phase, "actor": "independent_installed_consumer",
                   "worker_live_mapping_proved": False, "context": original["arguments"]["context"],
                   "selection": {"operation": original["tool"], "response": selected},
                   "candidate": emitted["candidate"], "native_artifact": artifact,
                   "build_receipt": emitted["build_receipt"], "object_artifact": references["object"],
                   "build": strict_json(data["build_receipt"]), "files": files,
                   "workload": spec["workload"], "slot_store": spec["slot_store"],
                   "proof_timeout_ms": min(60000, int((deadline - time.monotonic()) * 1000))}
        record["independent"] = run_loaded_consumer(spec, request, directory / "loaded", deadline)
        require(record["independent"]["observation"].get("execution", {}).get("native_calls") == 256,
                "current artifact did not execute the complete original task")
        require(not observer.pending, "barrier left an incomplete native stream")
        record.update(status="PASS", completed_ns=time.monotonic_ns(),
                      current_slot_actually_observed=True, source_object_final_proved_and_executed=True)
        persist()
        return process, record
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
        persist()
        # A new physical service is never abandoned on a failed boundary.
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        for stream in (process.stdin, process.stdout):
            if stream is not None:
                stream.close()
        raise


def stdio_proxy(descriptor_path, expected_sha256):
    """Journal exact lines, then drain both pipe directions without blocking."""
    os.umask(0o077)
    raw = ordinary(descriptor_path, 1 << 20, 0o600)
    require(pin(raw)["sha256"] == expected_sha256, "proxy descriptor changed")
    descriptor = strict_json(raw)
    require(descriptor["schema"] == "hepta.runtime.fresh-agent-proxy.v1",
            "unknown proxy descriptor")
    folder = Path(descriptor["output"])
    folder.mkdir(mode=0o700, exist_ok=False)
    service = Path(descriptor["command"][0])
    require(pin(ordinary(service, 64 << 20)) == descriptor["service"],
            "actual native service changed")
    for name, row in descriptor["bound_inputs"].items():
        require(pin(ordinary(name, 1 << 20)) == row, "bound native proxy input changed")
    state = {"pending": {}, "seen_ids": set(), "initializing": False,
             "tool_calls": 0, "requests": {}}
    record = {"schema": "hepta.runtime.fresh-agent-proxy-observation.v1",
              "status": "HOLD", "descriptor": pin(raw), "tool_calls": 0,
              "raw_forwarding": True, "response_synthesis": False, "lifecycle_barriers": []}
    selector = selectors.DefaultSelector()
    files = {name: (folder / name).open("xb") for name in
             ("client.raw", "native.raw", "native.stderr")}
    process = None
    pending = {"client": b"", "native": b""}
    queues = {"client": bytearray(), "native": bytearray()}
    total = {"client": 0, "native": 0}
    forwarded = {"client": 0, "native": 0}
    high_water = {"client": 0, "native": 0}
    closed = set()
    write_fds, read_fds, previous_blocking = {}, {}, {}
    child_input_closed = False
    initialize = initialized = None
    interrupted = False
    deadline = time.monotonic() + MODEL_WALL_SECONDS + 30

    def stop(_number, _frame):
        nonlocal interrupted
        interrupted = True

    def drain_child_eof():
        nonlocal child_input_closed
        if "client" in closed and not queues["client"] and not child_input_closed:
            process.stdin.close()
            child_input_closed = True

    def close_client(reason):
        nonlocal deadline
        require(not pending["client"] and not state["pending"],
                "client closed with an unknown in-flight request")
        selector.unregister(read_fds["client"])
        closed.add("client")
        deadline = min(deadline, time.monotonic() + 3)
        record["client_shutdown"] = reason
        drain_child_eof()

    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, stop)
    try:
        process = subprocess.Popen(descriptor["command"], cwd=descriptor["cwd"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=files["native.stderr"],
            env=descriptor["environment"], bufsize=0, start_new_session=False)
        read_fds = {"client": sys.stdin.fileno(), "native": process.stdout.fileno()}
        write_fds = {"client": process.stdin.fileno(), "native": sys.stdout.fileno()}
        for fd in (*read_fds.values(), *write_fds.values()):
            previous_blocking[fd] = os.get_blocking(fd)
            os.set_blocking(fd, False)
        for name, fd in read_fds.items():
            selector.register(fd, selectors.EVENT_READ, ("read", name))
        while "native" not in closed or any(queues.values()):
            require(time.monotonic() < deadline, "original Agent wall expired")
            if interrupted and "client" not in closed:
                close_client("signal_after_complete_requests")
                interrupted = False
            require(files["native.stderr"].tell() <= 1 << 20, "native stderr limit exceeded")
            for key, _ in selector.select(0.05):
                operation, name = key.data
                if operation == "write":
                    try:
                        written = os.write(key.fd, queues[name][:65536])
                    except (BlockingIOError, InterruptedError):
                        continue
                    require(written > 0, "incomplete pipe write")
                    del queues[name][:written]
                    forwarded[name] += written
                    if not queues[name]:
                        selector.unregister(key.fd)
                        drain_child_eof()
                    continue
                try:
                    chunk = os.read(key.fd, 65536)
                except (BlockingIOError, InterruptedError):
                    continue
                if not chunk:
                    require(not pending[name], "truncated JSON-RPC line at EOF")
                    if name == "client":
                        close_client("eof_after_complete_requests")
                    else:
                        selector.unregister(key.fd)
                        closed.add(name)
                        require("client" in closed, "native exited before the client closed")
                    continue
                total[name] += len(chunk)
                require(total[name] <= WIRE_LIMIT, "wire capture exceeded the declared bound")
                pending[name] += chunk
                while b"\n" in pending[name]:
                    line, pending[name] = pending[name].split(b"\n", 1)
                    require(line and len(line) <= LINE_LIMIT, "invalid JSON-RPC line extent")
                    value = strict_json(line)
                    boundary = None
                    if name == "client":
                        request_guard(value, descriptor, state)
                        if value["method"] == "initialize":
                            initialize = copy.deepcopy(value["params"])
                    else:
                        request = state["pending"].get(rpc_id(value["id"])) if "id" in value else None
                        if request is not None and request["method"] == "initialize" and "result" in value:
                            initialized = copy.deepcopy(value["result"])
                        if (descriptor.get("loaded_consumer") is not None and request is not None
                                and request["method"] == "tools/call"
                                and request["params"]["name"] in ("hia_adopt", "hia_rollback")
                                and "result" in value):
                            envelope = domain_result(value["result"])
                            if envelope.get("status") == "completed":
                                boundary = {"tool": request["params"]["name"],
                                            "arguments": request["params"]["arguments"], "response": envelope}
                        response_guard(value, state)
                    wire = line + b"\n"
                    stream = files["client.raw" if name == "client" else "native.raw"]
                    stream.write(wire)
                    stream.flush()
                    os.fsync(stream.fileno())
                    if boundary is not None:
                        require(not state["pending"] and not any(queues.values()) and not any(pending.values())
                                and initialize is not None and initialized is not None,
                                "lifecycle barrier requires no other in-flight Agent request")
                        selector.unregister(read_fds["native"])
                        calls = wire_calls(ordinary(folder / "client.raw", WIRE_LIMIT),
                                           ordinary(folder / "native.raw", WIRE_LIMIT), descriptor)
                        process, barrier = lifecycle_barrier(descriptor, folder, process, boundary, calls,
                            initialize, initialized, files["native.stderr"], deadline)
                        read_fds["native"], write_fds["client"] = process.stdout.fileno(), process.stdin.fileno()
                        selector.register(read_fds["native"], selectors.EVENT_READ, ("read", "native"))
                        barrier["original_response_released_ns"] = time.monotonic_ns()
                        record["lifecycle_barriers"].append(barrier)
                        save(folder / "proxy.json", record)
                    was_empty = not queues[name]
                    queues[name].extend(wire)
                    require(len(queues[name]) <= WIRE_LIMIT, "bounded forwarding queue exceeded")
                    high_water[name] = max(high_water[name], len(queues[name]))
                    if was_empty:
                        selector.register(write_fds[name], selectors.EVENT_WRITE, ("write", name))
                require(len(pending[name]) <= LINE_LIMIT, "oversized pending JSON-RPC line")
        require("client" in closed and not state["pending"] and forwarded == total,
                "original wire handoff or response set is incomplete")
        process.wait(timeout=max(0.01, deadline - time.monotonic()))
        require(process.returncode == 0, "native MCP service did not exit zero")
        require(files["native.stderr"].tell() == 0, "native MCP service emitted stderr")
        record["status"] = "PASS"
    except BaseException as exc:
        record["error"] = {"type": type(exc).__name__, "message": str(exc)}
    finally:
        selector.close()
        if process is not None and process.poll() is None:
            cleanup_deadline = time.monotonic() + 3
            process.terminate()
            try:
                process.wait(timeout=1)
            except subprocess.TimeoutExpired:
                process.kill()
                try:
                    process.wait(timeout=max(0.01, cleanup_deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    record["cleanup_error"] = "original direct child remains unreaped"
        for fd in (sys.stdin.fileno(), sys.stdout.fileno()):
            if fd in previous_blocking:
                os.set_blocking(fd, previous_blocking[fd])
        if process is not None:
            for stream in (process.stdin, process.stdout):
                if stream is not None:
                    stream.close()
        record["service_returncode"] = None if process is None else process.returncode
        record["tool_calls"] = state["tool_calls"]
        record["pending_request_count"] = len(state["pending"])
        record["read_bytes"] = total
        record["forwarded_bytes"] = forwarded
        record["queued_bytes"] = {name: len(value) for name, value in queues.items()}
        record["queue_high_water_bytes"] = high_water
        for stream in files.values():
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
        record["files"] = {name: pin(ordinary(folder / name, WIRE_LIMIT)) for name in files}
        save(folder / "proxy.json", record)
    return 0 if record["status"] == "PASS" else 1


def domain_result(result):
    require(type(result) is dict and type(result.get("content")) is list,
            "MCP result lacks exact content")
    found = []
    for key in ("structuredContent", "structured_content"):
        value = result.get(key)
        if type(value) is dict and "contract_version" in value:
            found.append(value)
    for block in result["content"]:
        if type(block) is dict and block.get("type") == "text":
            try:
                value = strict_json(block["text"])
            except (ValueError, TypeError, UnicodeError):
                continue
            if type(value) is dict and "contract_version" in value:
                found.append(value)
    require(found and all(value == found[0] for value in found),
            "MCP result has missing or contradictory typed envelopes")
    return found[0]


class AgentEvents:
    """Parse the original CLI 0.144.1 event domain, including real MCP items."""
    def __init__(self):
        self.thread = None
        self.started = self.finished = False
        self.items = {}
        self.completed = set()
        self.calls = []
        self.usage = None
        self.messages = []

    def line(self, raw):
        event = strict_json(raw)
        require(type(event) is dict, "CLI event is not an object")
        kind = event.get("type")
        if kind == "thread.started":
            require(set(event) == {"type", "thread_id"} and self.thread is None
                    and type(event["thread_id"]) is str and event["thread_id"],
                    "fresh CLI did not start exactly one new thread")
            self.thread = event["thread_id"]
        elif kind == "turn.started":
            require(set(event) == {"type"} and self.thread is not None and not self.started,
                    "CLI did not start exactly one user turn")
            self.started = True
        elif kind == "turn.completed":
            require(set(event) == {"type", "usage"} and self.started and not self.finished,
                    "CLI completion sequence changed")
            usage = event["usage"]
            fields = {"input_tokens", "cached_input_tokens", "output_tokens", "reasoning_output_tokens"}
            require(type(usage) is dict and set(usage) == fields
                    and all(type(value) is int and value >= 0 for value in usage.values())
                    and usage["cached_input_tokens"] <= usage["input_tokens"],
                    "CLI usage differs from the explicit original 0.144.1 counter domain")
            self.usage, self.finished = copy.deepcopy(usage), True
        elif kind in ("item.started", "item.updated", "item.completed"):
            require(set(event) == {"type", "item"} and self.started and not self.finished,
                    "CLI item escaped the original turn")
            item = event["item"]
            require(type(item) is dict and type(item.get("id")) is str,
                    "CLI item lacks an exact identity")
            identifier = item["id"]
            require(identifier not in self.completed, "CLI completed the same item twice")
            item_type = item.get("type")
            require(item_type in ("agent_message", "reasoning", "todo_list", "mcp_tool_call"),
                    "Agent used a tool outside its HIA MCP scope: " + str(item_type))
            if identifier in self.items:
                previous = self.items[identifier]
                require(previous["type"] == item_type, "CLI item changed its type")
                if item_type == "mcp_tool_call":
                    for field in ("server", "tool", "arguments"):
                        require(previous.get(field) == item.get(field), "MCP item changed its original request")
            if item_type == "mcp_tool_call":
                require(set(item) == {"id", "type", "server", "tool", "arguments", "result", "error", "status"}
                        and item["server"] == SERVER and item["tool"] in TOOLS
                        and type(item["arguments"]) is dict, "foreign or malformed CLI MCP item")
                if kind == "item.completed":
                    require(item["status"] == "completed" and item["error"] is None,
                            "CLI MCP invocation failed")
                    self.calls.append({"tool": item["tool"], "arguments": copy.deepcopy(item["arguments"]),
                                       "response": domain_result(item["result"])})
            self.items[identifier] = copy.deepcopy(item)
            if kind == "item.completed":
                self.completed.add(identifier)
                if item_type == "agent_message":
                    require(type(item.get("text")) is str, "final message is not text")
                    self.messages.append(item["text"])
        else:
            raise ValueError("unregistered or failed CLI event: " + str(kind))

    def complete(self):
        require(self.thread is not None and self.started and self.finished and self.usage is not None
                and set(self.items) == self.completed and self.messages,
                "fresh Agent stream or usage is incomplete")
        require(self.calls and {row["tool"] for row in self.calls} == TOOLS,
                "fresh Agent did not itself execute all eleven HIA tools")
        charged = (self.usage["input_tokens"] + self.usage["output_tokens"]
                   + self.usage["reasoning_output_tokens"])
        require(0 < charged <= MODEL_TOKEN_LIMIT, "fresh Agent exceeded its observed token allowance")
        return {"thread_id": self.thread, "usage": self.usage,
                "conservative_charged_tokens": charged,
                "reasoning_overlap_unknown_not_deducted": True,
                "token_bound_observed_after_execution": True,
                "calls": self.calls, "messages": self.messages}


def wire_calls(client_raw, native_raw, descriptor):
    state = {"pending": {}, "seen_ids": set(), "initializing": False,
             "tool_calls": 0, "requests": {}}
    requests, responses = {}, {}
    require(client_raw.endswith(b"\n") and native_raw.endswith(b"\n"), "wire capture lacks its final newline")
    for raw in client_raw.splitlines():
        value = strict_json(raw)
        request_guard(value, descriptor, state)
        if "id" in value:
            requests[rpc_id(value["id"])] = value
    for raw in native_raw.splitlines():
        value = strict_json(raw)
        response_guard(value, state)
        if "id" in value:
            responses[rpc_id(value["id"])] = value
    require(not state["pending"] and set(requests) == set(responses),
            "original wire requests are unresolved")
    calls = []
    for key, request in requests.items():
        response = responses[key]
        require("result" in response, "native JSON-RPC error is retained but not qualified")
        if request["method"] == "tools/call":
            calls.append({"tool": request["params"]["name"],
                          "arguments": request["params"]["arguments"],
                          "response": domain_result(response["result"])})
    return calls


def verify_scenario(calls, descriptor):
    complete = [row for row in calls if row["response"].get("status") == "completed"]
    require({row["tool"] for row in complete} == TOOLS, "one of the eleven tools never completed")
    candidates = {encoded(row["response"]["result"]["candidate"]): row for row in complete
                  if row["tool"] == "hia_candidate"}
    require(len(candidates) >= 2, "Agent never imported a distinct baseline and candidate")
    adoptions = [row for row in complete if row["tool"] == "hia_adopt"]
    require(len(adoptions) == 1, "exactly one private-slot adoption is required")
    adopt = adoptions[0]
    require(adopt["arguments"]["target_slot"] == descriptor["target_slot"]
            and adopt["arguments"]["expected_current"] == {"generation": "0", "epoch": "0"},
            "Agent did not use its fresh private target slot")
    artifact = adopt["arguments"]["candidate_artifact"]
    emits = [row for row in complete if row["tool"] == "hia_emit"
             and row["response"]["result"].get("native_artifact") == artifact]
    require(len(emits) == 1 and encoded(emits[0]["arguments"]["candidate"]) in candidates,
            "adopted machine code is not the Agent's original emitted candidate")
    emitted = emits[0]
    candidate = emitted["arguments"]["candidate"]
    verifies = [row for row in complete if row["tool"] == "hia_verify"
                and row["arguments"].get("candidate") == candidate]
    behavioral = [row for row in verifies if "behavior_equivalence" in row["arguments"]["claims"]]
    encoding = [row for row in verifies if "encoding_check" in row["arguments"]["claims"]]
    refinement = [row for row in verifies if "lowering_refinement" in row["arguments"]["claims"]]
    admission = [row for row in verifies if "core_admission" in row["arguments"]["claims"]]
    require(admission and behavioral and encoding and refinement,
            "Agent did not request behavior, encoding and emitted-machine refinement checks")
    receipts = set()
    required = list({id(row): row for row in admission + behavioral + encoding + refinement}.values())
    for row in required:
        result = row["response"]["result"]
        require(result.get("checks") and all(check.get("status") == "proved" for check in result["checks"]),
                "a required verification did not prove its complete domain")
        require({check.get("claim") for check in result["checks"]} == set(row["arguments"]["claims"])
                and len(result["checks"]) == len(row["arguments"]["claims"]),
                "verification checks differ from the requested claims")
        receipts.add(encoded(result["verification_receipt"]))
    for row in refinement:
        subject = row["arguments"].get("subject", {})
        require(subject.get("kind") == "native_artifact"
                and subject.get("native_artifact") == artifact
                and subject.get("build_receipt") == emitted["response"]["result"]["build_receipt"],
                "refinement did not check the exact emitted machine subject")
        for check in row["response"]["result"]["checks"]:
            if check["claim"] != "lowering_refinement":
                continue
            bound = check.get("subject", {})
            require(bound.get("kind") == "native_artifact"
                    and bound.get("candidate") == candidate
                    and bound.get("context") == adopt["arguments"]["context"]
                    and bound.get("native_artifact") == artifact
                    and bound.get("build_receipt") == subject["build_receipt"]
                    and check.get("checker", {}).get("method") == "checked_supplied_machine_bytes"
                    and check.get("global_safety_proved") is False
                    and check.get("execution_authority_granted") is False,
                    "native refinement is conditional, foreign, or broader than its actual domain")
    require(all(calls.index(row) < calls.index(adopt) for row in required)
            and adopt["response"]["result"].get("active_artifact") == artifact,
            "adoption preceded its proofs or selected another active artifact")
    require(receipts <= {encoded(value) for value in adopt["arguments"]["verification_receipts"]},
            "adoption omitted the original complete verification receipts")
    require(any(row["arguments"].get("subject", {}).get("native_artifact") == artifact
                and row["arguments"]["subject"].get("build_receipt") ==
                    emitted["response"]["result"]["build_receipt"] for row in encoding),
            "independent encoding check belongs to another emitted artifact")
    evaluations = [row for row in complete if row["tool"] == "hia_evaluate"
        and row["arguments"].get("candidate_artifact") == artifact
        and row["response"]["result"].get("evaluation_receipt") ==
            adopt["arguments"]["evaluation_receipt"]]
    require(len(evaluations) == 1, "adoption lacks its original actual evaluation")
    evaluation = evaluations[0]["response"]["result"]
    require(evaluation.get("planned_workload_complete") is True and evaluation.get("outcome") == "improved",
            "Agent did not complete and improve the registered workload")
    rollbacks = [row for row in complete if row["tool"] == "hia_rollback"]
    require(len(rollbacks) == 1, "one original rollback is required")
    rollback = rollbacks[0]
    require(rollback["arguments"]["target_slot"] == descriptor["target_slot"]
            and rollback["arguments"]["expected_current"] == adopt["response"]["result"]["current"]
            and rollback["arguments"]["retained_generation"] ==
                adopt["response"]["result"]["previous"]["generation"],
            "Agent rollback selected another generation or slot")
    require(calls.index(adopt) < calls.index(rollback)
            and rollback["response"]["result"].get("previous") == adopt["response"]["result"]["current"]
            and rollback["response"]["result"].get("current", {}).get("generation") ==
                adopt["response"]["result"]["previous"]["generation"],
            "rollback did not restore the original retained generation")
    mutable = [row for row in complete if row["tool"] == "hia_artifact"]
    require(mutable, "no exact original mutable request available for restart replay")
    return {"candidate": candidate, "build": emitted["response"]["result"],
            "evaluation": evaluation, "adoption": adopt["response"]["result"],
            "rollback": rollback["response"]["result"], "replay_call": mutable[0],
            "native_refinement": [row["response"]["result"] for row in refinement]}




def verify_lifecycle_barriers(proxy, scenario, task_binding):
    """Original Agent mutation order must bracket current-slot proof and execution."""
    rows = proxy.get("lifecycle_barriers")
    require(type(rows) is list and len(rows) == 2
            and [row.get("phase") for row in rows] ==
                ["candidate_after_restart", "baseline_after_rollback"],
            "fresh Agent lacks both ordered current-slot lifecycle barriers")
    first, second = rows
    require(first.get("old_service_returncode") == 0
            and type(first.get("old_service_pid")) is int and type(first.get("new_service_pid")) is int
            and first["old_service_pid"] != first["new_service_pid"]
            and first.get("started_ns", 0) < first.get("old_service_reaped_ns", 0) <
                first.get("restart_initialized_ns", 0) < first.get("completed_ns", 0) <
                first.get("original_response_released_ns", 0) < second.get("started_ns", 0)
            and second.get("old_service_pid") == first["new_service_pid"],
            "candidate was not actually executed across restart before Agent rollback")
    for row, operation, selected, candidate, build in (
            (first, "hia_adopt", scenario["adoption"], scenario["candidate"], scenario["build"]),
            (second, "hia_rollback", scenario["rollback"], task_binding["baseline"], task_binding["baseline_build"])):
        original = row.get("original_terminal", {})
        observed = row.get("independent", {}).get("observation", {})
        require(row.get("status") == "PASS" and row.get("original_response_withheld") is True
                and row.get("current_slot_actually_observed") is True
                and row.get("source_object_final_proved_and_executed") is True
                and row.get("completed_ns", 0) < row.get("original_response_released_ns", 0)
                and original.get("tool") == operation and original.get("response", {}).get("result") == selected
                and observed.get("phase") == row["phase"] and observed.get("status") == "PASS"
                and observed.get("actor") == "independent_installed_consumer"
                and observed.get("worker_live_mapping_proved") is False
                and observed.get("native_artifact") == selected["active_artifact"] == build["native_artifact"]
                and observed.get("selection") == {"operation": operation, "response": selected},
                "lifecycle consumer did not bind the original active artifact and actor")
        before, after = observed.get("slot_before"), observed.get("slot_after")
        require(type(before) is dict and before == after
                and before.get("current") == selected["current"]
                and before.get("active_artifact") == selected["active_artifact"]
                and before.get("context_id") == task_binding["context"]["id"],
                "actual current slot differs before/after independent native calls")
        validation = observed.get("semantic_validation", {})
        execution = observed.get("execution", {})
        triple = observed.get("triple", {})
        require(triple.get("core", {}).get("sha256") == candidate["sha256"]
                and triple.get("final", {}).get("sha256") == selected["active_artifact"]["sha256"]
                and validation.get("ok") is True and validation.get("complete") is True
                and validation.get("validation_mode") == "independent_supplied_bytes"
                and execution.get("native_calls") == 256 and len(execution.get("observations", [])) == 256
                and execution.get("resources_closed") is True
                and execution.get("loaded_before") == execution.get("loaded_after")
                and execution.get("loaded_before", {}).get("exact_live_executable_bytes_observed") is True
                and execution["loaded_before"].get("image_binding") == validation.get("image_binding"),
                "current-slot lifecycle lacks complete independent machine/loaded-byte execution")
    require(first.get("original_adoption_replay") == first["original_terminal"]["response"],
            "restarted service did not recover original adoption")
    return rows


def verify_task_binding(calls, task, scenario):
    """The Agent must solve the registered task, not replace its public workload."""
    complete = [row for row in calls if row["response"].get("status") == "completed"]
    artifacts = {}
    for row in complete:
        if row["tool"] != "hia_artifact" or row["arguments"].get("source", {}).get("kind") != "utf8":
            continue
        raw = row["arguments"]["source"]["text"].encode("utf-8")
        reference = row["response"]["result"]["artifact"]
        require(reference.get("sha256") == pin(raw)["sha256"], "native artifact digest differs from its original upload")
        artifacts[encoded(reference)] = raw
    def document(reference):
        require(encoded(reference) in artifacts, "task input was not uploaded in this original Agent turn")
        return strict_json(artifacts[encoded(reference)])
    baseline = []
    for row in complete:
        if row["tool"] != "hia_candidate":
            continue
        change = row["arguments"].get("change", {})
        if change.get("kind") == "import" and change.get("format") == "core-json":
            if encoded(document(change["source"])) == encoded(task["baseline_core"]):
                baseline.append(row["response"]["result"]["candidate"])
    require(len(baseline) == 1, "Agent did not import the exact registered baseline once")
    baseline = baseline[0]
    adoption = next(row for row in complete if row["tool"] == "hia_adopt")
    context = adoption["arguments"]["context"]
    frozen = [row for row in complete if row["tool"] == "hia_context"
              and row["response"]["result"]["context"] == context]
    require(len(frozen) == 1, "adoption lacks its exact original context")
    arguments = frozen[0]["arguments"]
    require(arguments.get("baseline_program") == baseline
            and encoded(document(arguments["workload"])) == encoded(task["workload"])
            and encoded(document(arguments["objective"])) == encoded(task["objective"]),
            "Agent changed its registered baseline, objective or complete workload")
    budget = copy.deepcopy(arguments["budget"])
    cost = budget.pop("cost_policy")
    require(encoded(budget) == encoded(task["budget"])
            and encoded(document(cost)) == encoded(task["cost_policy"]),
            "Agent changed its registered budget or declared cost domain")
    candidate = scenario["candidate"]
    for row in complete:
        name, value = row["tool"], row["arguments"]
        if (name in ("hia_adopt", "hia_rollback", "hia_evaluate")
                or name in ("hia_emit", "hia_verify") and value.get("candidate") in (baseline, candidate)):
            require(value.get("context") == context, "candidate operation crossed frozen contexts")
        if name == "hia_verify" and value.get("candidate") == candidate and "behavior_equivalence" in value["claims"]:
            require(value.get("base_program") == baseline, "behavior proof selected a different baseline")
        if name == "hia_candidate" and row["response"]["result"]["candidate"] == candidate:
            require(value.get("context") == context, "candidate import selected a different context")
    evaluation = next(row for row in complete if row["tool"] == "hia_evaluate"
                      and row["response"]["result"] == scenario["evaluation"])
    baseline_builds = [row for row in complete if row["tool"] == "hia_emit"
                      and row["arguments"].get("candidate") == baseline
                      and row["response"]["result"].get("native_artifact") ==
                          evaluation["arguments"]["baseline_artifact"]]
    require(len(baseline_builds) == 1, "evaluation selected a different baseline machine artifact")
    baseline_build = baseline_builds[0]["response"]["result"]
    require(scenario["rollback"].get("active_artifact") == baseline_build["native_artifact"],
            "rollback active artifact is not the original emitted baseline")
    return {"baseline": baseline, "context": context, "baseline_build": baseline_build,
            "complete_registered_task_unchanged": True}


def cold_evaluation_request(calls, scenario, task_binding, descriptor, request_key):
    """Reuse the Agent's admitted request body; only a fresh observer key differs."""
    matches = [row for row in calls if row["tool"] == "hia_evaluate"
               and row["response"].get("status") == "completed"
               and row["response"]["result"] == scenario["evaluation"]]
    require(len(matches) == 1, "cold execution lacks the Agent's original evaluation")
    original = matches[0]
    arguments = copy.deepcopy(original["arguments"])
    require(arguments.get("catalog_sha256") == descriptor["catalog_sha256"]
            and arguments.get("context") == task_binding["context"]
            and arguments.get("candidate_artifact") == scenario["build"]["native_artifact"]
            and all(arguments.get(key) == scenario["evaluation"].get(key)
                    for key in ("baseline_artifact", "candidate_artifact"))
            and arguments.get("build_receipt") == scenario["build"]["build_receipt"],
            "cold execution changed the Agent's context, machine artifact or build")
    require(type(request_key) is str and request_key.startswith(descriptor["request_prefix"])
            and request_key not in {row["arguments"].get("request_key") for row in calls},
            "cold execution must use a new private request key")
    arguments["request_key"] = request_key
    return original, arguments


def observer_call(transport, tool, arguments, schema, record, deadline, journal):
    """One bounded original request, with schema-checked same-key observations."""
    from jsonschema import Draft202012Validator
    require(tool in ("hia_evaluate", "hia_read"), "unregistered cold observer tool")
    original = encoded(arguments)
    Draft202012Validator(schema["inputSchema"]).validate(arguments)
    operation = None
    original_timeout = transport.timeout
    attempt = {"tool": tool, "arguments": copy.deepcopy(arguments), "responses": []}
    record.append(attempt)
    journal()
    try:
        while True:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "cold observer shared RPC deadline expired; original outcome retained")
            transport.timeout = min(original_timeout, remaining)
            response = domain_result(transport.rpc("tools/call", {
                "name": tool, "arguments": strict_json(original)}))
            attempt["responses"].append(copy.deepcopy(response))
            journal()
            Draft202012Validator(schema["outputSchema"]).validate(response)
            require(encoded(arguments) == original, "cold observer changed its original request")
            if response["status"] == "accepted":
                selected = {key: response["operation"][key]
                            for key in ("host", "job_id", "request_sha256")}
                require(operation is None or selected == operation,
                        "cold observer accepted another original native operation")
                operation = selected
                attempt["operation"] = selected
                time.sleep(min(0.05, max(0, deadline - time.monotonic())))
                continue
            require(response["status"] == "completed",
                    "cold observer retained a non-completed original outcome: " + response["status"])
            require(time.monotonic() <= deadline, "cold observer response exceeded its shared deadline")
            return response
    finally:
        transport.timeout = original_timeout


def observer_read_artifact(call, artifact, catalog_sha256):
    """Read every original page, then bind the exact retained bytes to the issued digest."""
    import base64
    raw = bytearray()
    cursor, seen = None, set()
    while True:
        arguments = {"catalog_sha256": catalog_sha256, "artifact": artifact, "max_bytes": 65536}
        if cursor is not None:
            arguments["cursor"] = cursor
        page = call("hia_read", arguments)["result"]
        require(page["artifact"] == artifact, "cold artifact page selected another immutable artifact")
        chunk = (page["content"].encode("utf-8") if page["encoding"] == "utf8"
                 else base64.b64decode(page["content"], validate=True))
        raw.extend(chunk)
        require(len(raw) <= 8 << 20, "cold artifact read exceeded its complete-byte bound")
        cursor = page["next_cursor"]
        if cursor is None:
            break
        require(chunk and cursor not in seen, "cold artifact cursor stalled or repeated")
        seen.add(cursor)
    raw = bytes(raw)
    require(pin(raw)["sha256"] == artifact["sha256"], "cold artifact bytes differ from their issued digest")
    return raw


def verify_cold_job(before, after, arguments, operation=None):
    """A new evaluation must own a new, witnessed zero-exit native job."""
    require(all(name in after and after[name]["pin"] == digest for name, digest in before.items()),
            "cold evaluation changed or removed an original Agent job")
    added = set(after) - set(before)
    require(len(added) == 1, "cold evaluation did not create exactly one new native job")
    name = next(iter(added))
    row = after[name]
    expected_key = "hia-agent-" + pin(encoded({"tool": "hia_evaluate",
                                               "key": arguments["request_key"]}))["sha256"]
    observed = row["observed"]
    require(row["record"].get("idempotency_key") == expected_key
            and row["record"].get("id") == row["query"]["job_id"]
            and observed.get("job_id") == row["query"]["job_id"]
            and observed.get("terminal_publication_confirmed") is True
            and observed.get("automatic_retry") is False
            and type(observed.get("exit_code")) is int and observed["exit_code"] == 0
            and row["witness"].get("exit_sha256") == row["terminal"]["sha256"],
            "cold evaluation lacks its exact original successful native terminal")
    if operation is not None:
        require(operation["job_id"] == row["query"]["job_id"]
                and operation["host"] == row["record"]["host"],
                "accepted cold operation belongs to another native job")
    return {"job_record": name, "job_id": row["query"]["job_id"],
            "request_digest": row["query"]["request_digest"], "idempotency_key": expected_key,
            "record": row["pin"], "terminal": row["terminal"], "witness": row["witness"]}


def verify_cold_results(task, context_arguments, arguments, original, recovered, documents):
    """Compare actual scalar results; timing differences are retained, never equated."""
    stable = ("baseline_artifact", "candidate_artifact", "report_complete",
              "planned_workload_complete", "termination_confirmed", "outcome", "adopted")
    require(all(recovered.get(key) == original.get(key) for key in stable)
            and all(recovered.get(key) is True for key in
                    ("report_complete", "planned_workload_complete", "termination_confirmed"))
            and recovered.get("adopted") is False and recovered.get("outcome") == "improved"
            and recovered["evaluation_receipt"] != original["evaluation_receipt"],
            "cold evaluation changed the result contract or replayed the old receipt")
    require(task["objective"]["metric"] == "artifact_bytes",
            "cold observer requires the registered artifact-size objective")
    cases = task["workload"]["cases"]
    require(cases and all(case["expected"]["status"] == "returned" for case in cases),
            "cold observer supports only this registered returned-scalar task")
    projections, sizes = [], []
    for phase, result in (("original", original), ("recovered", recovered)):
        receipt = documents[phase]["evaluation_receipt"]
        measurements = documents[phase]["measurements"]
        costs = documents[phase]["full_cost_ledger"]
        require(type(costs) is dict and costs.get("schema") == "hepta.hia.agent.cost-ledger.v1"
                and costs.get("context") == arguments["context"]
                and costs.get("failed_attempts_retained") is True
                and costs.get("external_costs_complete") is False
                and costs.get("external_costs") == task["cost_policy"]["external_costs"]
                and type(costs.get("native_child_wall_ns")) is str
                and costs["native_child_wall_ns"].isascii() and costs["native_child_wall_ns"].isdigit()
                and int(costs["native_child_wall_ns"]) > 0,
                "cold cost ledger changed its context, omitted execution cost or invented model cost")
        require(receipt.get("schema") == "hepta.hia.agent.evaluation.v1"
                and measurements.get("schema") == "hepta.hia.agent.measurements.v1",
                "cold execution artifact schema differs")
        for key in ("context", "baseline_artifact", "candidate_artifact", "build_receipt",
                    "verification_receipts"):
            require(receipt.get(key) == arguments[key], "cold receipt changed " + key)
        for key in (*stable, "measurements", "full_cost_ledger"):
            require(receipt.get(key) == result[key], "cold receipt differs from original MCP result: " + key)
        require(measurements.get("context") == arguments["context"]
                and all(measurements.get(key) == arguments[key] for key in
                        ("baseline_artifact", "candidate_artifact"))
                and all(measurements.get(key) == context_arguments[key] for key in ("workload", "objective"))
                and measurements.get("metric") == task["objective"]["metric"]
                and measurements.get("outcome") == result["outcome"]
                and measurements.get("planned_workload_complete") is True
                and type(measurements.get("planned_cases")) is int
                and measurements["planned_cases"] == len(cases),
                "cold measurement changed the immutable task or omitted its workload")
        sizes.append(tuple(measurements.get(key) for key in ("baseline_value", "candidate_value")))
        observations = measurements.get("observations")
        require(type(observations) is list and len(observations) == len(cases),
                "cold measurement omitted a registered case")
        projection = []
        for index, (case, row) in enumerate(zip(cases, observations)):
            require(type(row.get("index")) is int and row["index"] == index
                    and row.get("function") == case["function"] and row.get("arguments") == case["arguments"],
                    "cold measurement reordered or changed a registered case")
            values = {}
            for kind in ("baseline_vm", "candidate_vm", "baseline_native", "candidate_native"):
                value = row.get(kind)
                require(type(value) is dict and value.get("status") == "returned"
                        and value.get("values") == case["expected"]["values"]
                        and value.get("buffers", []) == case["expected"].get("buffers", []),
                        "cold scalar result differs from its registered expectation")
                if kind.endswith("_native"):
                    require(value.get("mismatch") is False, "cold native result reported a mismatch")
                values[kind] = {key: value[key] for key in ("status", "values", "buffers", "trap_code")
                                if key in value}
            projection.append({"index": index, "function": case["function"],
                               "arguments": case["arguments"], "results": values})
        for arm in ("baseline", "candidate"):
            run = measurements["native_runs"][arm]
            normal = run.get("normal")
            native = None if not isinstance(normal, dict) else normal.get("report")
            require(run.get("traps") == [] and type(normal) is dict
                    and normal.get("status") == "returned" and normal.get("termination_confirmed") is True
                    and normal.get("started") is True and type(normal.get("returncode")) is int
                    and normal["returncode"] == 0 and type(native) is dict
                    and native.get("schema") == "hepta.hia.agent.native-observation.v1"
                    and native.get("artifact_sha256") == arguments[arm + "_artifact"]["sha256"]
                    and native.get("complete") is True
                    and all(type(native.get(key)) is int and native[key] == len(cases)
                            for key in ("planned_cases", "completed_cases"))
                    and type(native.get("warmup")) is int
                    and native["warmup"] == task["workload"]["warmup_iterations"]
                    and type(native.get("repetitions")) is int
                    and native["repetitions"] == task["workload"]["repetitions"]
                    and type(native.get("measured_calls")) is int
                    and native["measured_calls"] == len(cases) * task["workload"]["repetitions"]
                    and native.get("observations") == [row[arm + "_native"] for row in observations],
                    "cold measurement lacks complete actual execution of the original machine artifact")
        projections.append(projection)
    require(sizes[0] == sizes[1]
            and all(type(value) is str and value.isascii() and value.isdigit() for value in sizes[0])
            and 0 < int(sizes[0][1]) < int(sizes[0][0]),
            "cold immutable artifact-size observation changed")
    require(projections[0] == projections[1], "cold execution changed the Agent's original scalar results")
    old, new = (documents[phase]["evaluation_receipt"] for phase in ("original", "recovered"))
    require(type(old.get("installation")) is dict and old["installation"]
            and all(type(old.get(key)) is str and re.fullmatch("[0-9a-f]{64}", old[key])
                    for key in ("baseline_core_sha256", "candidate_core_sha256"))
            and all(old[key] == new.get(key) for key in
                    ("installation", "baseline_core_sha256", "candidate_core_sha256")),
            "cold receipt changed its installation or Core identity")
    return {"planned_cases": len(cases), "same_registered_results": True,
            "complete_baseline_and_candidate_native_execution": True,
            "result_projection_sha256": pin(encoded(projections[0]))["sha256"],
            "timing_metrics_compared_for_equality": False, "actual_cost_ledgers_retained": True,
            "actor": "observer", "second_model_turn": False,
            "live_loaded_memory_bytes_proved": False,
            "live_byte_proof_requires_same_release_loaded_byte_gate": True}


def fresh_namespace(output, runtime_head, hepta_head):
    """Bind a new private request namespace once; cold replay reuses its descriptor."""
    require(re.fullmatch("[0-9a-f]{40}", runtime_head) is not None
            and re.fullmatch("[0-9a-f]{40}", hepta_head) is not None,
            "fresh namespace requires exact source identities")
    value = {"output": str(Path(output).resolve(strict=True)),
             "runtime": runtime_head, "hepta": hepta_head, "nonce": os.urandom(16).hex()}
    digest = pin(encoded(value))["sha256"]
    value["request_prefix"] = "fresh-agent-" + digest + "/"
    value["target_slot"] = "fresh-agent-" + digest
    return value


def cli_command(binary, model, proxy, descriptor_path, descriptor_sha256, workspace, output, *, proxy_command=None):
    require(type(model) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", model),
            "one explicit bounded model selector is required")
    command = [str(binary), "exec", "--json", "--ephemeral", "--ignore-user-config",
        "--strict-config", "--sandbox", "read-only", "--skip-git-repo-check",
        "--cd", str(workspace), "-m", model]
    settings = {
        "web_search": '"disabled"',
        "sqlite_home": json.dumps(str(output / "cli-state")),
        "log_dir": json.dumps(str(output / "cli-logs")),
        "model_reasoning_effort": '"medium"',
    }
    for name in ("shell_tool", "apps", "plugins", "memories", "multi_agent",
                 "browser_use", "browser_use_external", "in_app_browser", "computer_use",
                 "image_generation", "code_mode", "code_mode_host"):
        settings["features." + name] = "false"
    launch = ([sys.executable, "-I", "-B", str(proxy), "--stdio-proxy", str(descriptor_path), descriptor_sha256]
              if proxy_command is None else list(proxy_command))
    require(launch and all(type(item) is str and "\x00" not in item for item in launch)
            and Path(launch[0]).is_absolute(), "explicit original proxy command required")
    server = {"command": launch[0], "args": launch[1:],
              "cwd": str(workspace), "required": True, "startup_timeout_sec": 30,
              "tool_timeout_sec": 180, "enabled_tools": sorted(TOOLS)}
    settings["mcp_servers." + SERVER] = "{ " + ", ".join(
        key + " = " + json.dumps(value, ensure_ascii=False) for key, value in server.items()) + " }"
    for key, value in settings.items():
        command.extend(("-c", key + "=" + value))
    return [*command, "-"]


def load_runtime(root, name, expected):
    path = root / "tests" / name
    raw = subprocess.check_output(["git", "--no-replace-objects", "-C", str(root),
                                   "show", expected + ":tests/" + name])
    require(ordinary(path, 4 << 20) == raw, "Runtime helper differs from its exact source")
    module = types.ModuleType("fresh_" + name.replace(".py", ""))
    module.__file__ = str(path)
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    return module


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-source", "hepta", "parent-report", "output", "codex", "checker-release"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("expected-runtime-source", "expected-hepta-source", "parent-report-sha256", "model",
                 "checker-release-sha256"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--actor-config", type=Path)
    parser.add_argument("--actor-config-sha256")
    args = parser.parse_args(argv)
    require((args.actor_config is None) == (args.actor_config_sha256 is None),
            "remote actor selection requires its complete private file pin")
    require(sys.platform == "linux" and os.uname().machine == "x86_64" and os.geteuid() != 0,
            "fresh native Agent requires the selected non-root Linux x86-64 machine")
    require(sys.flags.isolated == 1 and sys.dont_write_bytecode and not sys.flags.optimize,
            "fresh Agent observer requires Python -I -B")
    os.umask(0o077)
    runtime, source, parent_path = (path.resolve(strict=True) for path in
                                    (args.runtime_source, args.hepta, args.parent_report))
    output = args.output.absolute()
    require(output.parent.resolve(strict=True) == output.parent and not output.exists()
            and not output.is_relative_to(runtime) and not output.is_relative_to(source)
            and not output.is_relative_to(parent_path.parent), "fresh output must be outside all original inputs")
    output.mkdir(mode=0o700)
    private = output / "private"
    private.mkdir(mode=0o700)
    workspace = private / "agent-workspace"
    workspace.mkdir(mode=0o700)
    report = {"schema": SCHEMA, "status": "HOLD", "checks": {}, "cleanup_errors": [],
              "claims": {"real_fresh_agent": False,
                          "agent_candidate_reexecutes_after_service_restart": False,
                          "agent_candidate_live_loaded_memory_bytes_proved": False,
                          "current_candidate_executes_after_restart_before_rollback": False,
                          "current_baseline_executes_after_actual_rollback": False,
                          "worker_evaluate_live_mapping_proved": False,
                          "capability_isolation_proved": False,
                         "model_training_exposure_known": False, "held_out_maintenance_qualified": False,
                         "NDU_advantage_qualified": False, "complete_monetary_cost_known": False,
                         "production_activated": False},
              "budgets": {"model_wall_seconds": MODEL_WALL_SECONDS, "maximum_wire_calls": MAX_CALLS,
                          "observed_model_tokens": MODEL_TOKEN_LIMIT,
                          "original_worker_and_distribution_budgets_unchanged": True},
              "commands": [], "transport_sessions": []}
    captured = {}
    archive_links = set()
    common = consumer = public = campaign = lifecycle = remote_actor = actor_selection = None
    config = binding = installation = target = transport = None
    control_sequence = 0
    started = time.monotonic_ns()
    def keep(path, maximum=64 << 20, mode=None, *, single_link=True):
        path = Path(path)
        raw = ordinary(path, maximum, mode, single_link=single_link)
        if not single_link:
            archive_links.add(path)
        require(path not in captured or captured[path] == raw, "previous physical input changed")
        captured[path] = raw
        return raw
    def persist():
        report["elapsed_ns"] = time.monotonic_ns() - started
        save(output / "report.json", report)
    def unchanged():
        for path, raw in captured.items():
            require(ordinary(path, max(1, len(raw)), single_link=path not in archive_links) == raw,
                    "physical input changed: " + str(path))
        if binding is not None:
            campaign.reread_installed_modes(parent, parent_path, public, catalog_raw)
        if common is not None and "sources" in report:
            require(common.source_identity(runtime, args.expected_runtime_source) == report["sources"]["runtime"]
                    and common.source_identity(source, args.expected_hepta_source) == report["sources"]["hepta"],
                    "common source tuple changed")
    def native_control(role, query, cancelling=False):
        nonlocal control_sequence
        directory = Path(binding["controller_directory"])
        executable = directory / role
        require(pin(keep(executable, 2 << 20)) == binding["roles"][role], "native control role changed")
        frame = consumer.observation_frame(query)
        if cancelling:
            images = [keep(directory / name, 1 << 20) for name in ("hia-worker-prepare", "hia-job-receipt")]
            require(all(pin(raw) == binding["roles"][name] for name, raw in
                        zip(("hia-worker-prepare", "hia-job-receipt"), images)), "cancellation image changed")
            frame = consumer.cancellation_frame(query, *images)
        control_sequence += 1
        label = "native-control-" + str(control_sequence)
        row = consumer.capture_owned([executable], output, label, cwd=private,
            env={**environment, "PATH": "", "LANG": "C", "LC_ALL": "C"}, timeout=15, packet=frame)
        report["commands"].append(row)
        require(row["stderr"]["bytes"] == 0, "native job control emitted stderr")
        value = strict_json(ordinary(output / (label + ".stdout"), 8 << 20))
        value, verification = consumer.verify_native_terminal_observation(value, query, public)
        if verification is not None:
            row["independent_terminal_verification"] = verification
        return value
    def jobs():
        folder = Path(config["state_dir"]) / "jobs"
        if not folder.exists():
            return {}
        require(folder.is_dir() and not folder.is_symlink(), "native job namespace changed")
        paths = sorted(folder.iterdir())
        require(len(paths) <= 4096 and all(path.suffix == ".json" for path in paths),
                "fresh Agent job inventory is incomplete")
        rows = {}
        for path in paths:
            raw = ordinary(path, 4 << 20, 0o600)
            value = strict_json(raw)
            query = consumer.job_query(value, config, installation, target)
            require(path.name == query["job_id"] + ".json", "native job filename differs")
            rows[path.name] = {"pin": pin(raw), "record": value, "query": query}
        return rows
    def reconcile(cancel):
        rows = jobs()
        for name, row in rows.items():
            try:
                query = row["query"]
                try:
                    observed = native_control("hia-job-observation", query)
                except Exception:
                    if not cancel:
                        raise
                    observed = {}
                if cancel and observed.get("terminal_publication_confirmed") is not True:
                    row["cancellation"] = native_control("hia-job-cancel", query, True)
                    deadline = time.monotonic() + 30
                    while observed.get("terminal_publication_confirmed") is not True:
                        require(time.monotonic() < deadline, "original Agent job terminal remains unknown")
                        time.sleep(0.05)
                        observed = native_control("hia-job-observation", query)
                public.validate_observation(observed, query["job_id"])
                remote = Path(query["job_dir"])
                request = strict_json(ordinary(remote / "request.json", 4 << 20, 0o600))
                require(all(request.get(key) == value for key, value in query.items()),
                        "original remote job binding changed")
                terminal_raw = ordinary(remote / "exit.json", 4 << 20, 0o600)
                witness = strict_json(ordinary(remote / "exit.witness.json", 4 << 20, 0o600))
                terminal = public.validate_witness(request, terminal_raw, witness, query["job_id"])
                require(terminal["exit_code"] == observed["exit_code"], "witnessed terminal differs")
                row.update(observed=observed, terminal=pin(terminal_raw), witness=witness)
            except BaseException as exc:
                row["error"] = {"type": type(exc).__name__, "message": str(exc)}
                if not cancel:
                    raise
                report["cleanup_errors"].append(name + ": " + str(exc))
            finally:
                report["original_native_jobs"] = rows
                persist()
        return rows
    def close_transport():
        nonlocal transport
        if transport is None:
            return
        current, transport = transport, None
        descriptor = os.dup(current.stderr_file.fileno())
        row = {"initialize": current.initialized, "protocol": current.protocol_records}
        try:
            current.close()
            extent = os.fstat(descriptor).st_size
            require(extent <= 1 << 20, "native restart stderr too large")
            raw = os.pread(descriptor, extent + 1, 0)
            require(len(raw) == extent, "native restart stderr incomplete")
            row.update(returncode=current.process.returncode, stderr=pin(raw))
            require(row["returncode"] == 0 and not raw, "native restart failed clean termination")
        finally:
            os.close(descriptor)
            report["transport_sessions"].append(row)
            persist()
    def interrupted(_number, _frame):
        raise InterruptedError("fresh Agent observer interrupted")
    for number in (signal.SIGTERM, signal.SIGINT):
        signal.signal(number, interrupted)
    try:
        persist()
        own = runtime / "tests/hia_current_native_agent.py"
        require(keep(own, 4 << 20) == subprocess.check_output(["git", "--no-replace-objects",
            "-C", str(runtime), "show", args.expected_runtime_source + ":tests/hia_current_native_agent.py"]),
            "fresh Agent observer differs from its selected Runtime source")
        common = load_runtime(runtime, "hia_native_helper_mcp_integration.py", args.expected_runtime_source)
        consumer = load_runtime(runtime, "hia_current_native_acceptance.py", args.expected_runtime_source)
        public = load_runtime(runtime, "hia_installed_public_jobs_integration.py", args.expected_runtime_source)
        campaign = load_runtime(runtime, "hia_current_native_campaign.py", args.expected_runtime_source)
        lifecycle = load_runtime(runtime, "hia_current_native_lifecycle.py", args.expected_runtime_source)
        report["sources"] = {"runtime": common.source_identity(runtime, args.expected_runtime_source),
                             "hepta": common.source_identity(source, args.expected_hepta_source)}
        report["source_imports"] = common.prepare_source_imports([source, runtime], private / "import-cache")
        sys.path.insert(0, str(source))
        from tools.hia_agent_native_transport import MCPStdio
        from tools.hia_agent_native_qualification import add_program, exhaustive_u8_workload
        from tools.hia_agent_codex_transport import run_owned, identity
        from tools.hia_cold_compiler import read_cold_build_inputs
        from tools.hia_native_cold_chain import collection_members
        from jsonschema import Draft202012Validator
        parent_raw = keep(parent_path)
        require(pin(parent_raw)["sha256"] == args.parent_report_sha256, "parent acceptance pin differs")
        parent = lifecycle.validate_parent(strict_json(parent_raw),
                                          args.expected_runtime_source, args.expected_hepta_source)
        catalog_raw = keep(source / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json", 1 << 20)
        catalog_sha = pin(catalog_raw)["sha256"]
        campaign.acceptance_parent(parent, report["sources"], catalog_sha)
        selected_pin = campaign.candidate(strict_json(keep(runtime / campaign.PIN_PATH, 1 << 20)))
        require(selected_pin["commit"] == args.expected_hepta_source, "common candidate selected another source")
        report["catalogs"] = campaign.catalogs(selected_pin, catalog_raw,
            keep(runtime / "src/mcp/hia_tool_catalog.json", 1 << 20),
            keep(runtime / "deploy/contracts/hepta-hia-agent-native-v1.json", 1 << 20))
        report["parent"] = {"path": str(parent_path), **pin(parent_raw)}
        selected = parent["distribution_inputs"][0]
        package = keep(Path(selected["package"]), 512 << 20, single_link=False)
        require(pin(package)["sha256"] == selected["package_sha256"], "actual installed package changed")
        members, _ = collection_members(package, selected["package_sha256"])
        require({name: consumer.content(row) for name, row in members.items()} == selected["members"],
                "complete native package member set differs")
        depot = Path(selected["depot"])
        require({path.name for path in depot.iterdir()} == set(members), "installed depot inventory changed")
        for name, row in members.items():
            require(pin(keep(depot / name, 512 << 20, row["mode"])) == consumer.content(row),
                    "installed native package bytes changed")
        inputs = read_cold_build_inputs(Path(selected["cold_report"]))
        require(inputs.source_head == args.expected_hepta_source and inputs.compiler == Path(selected["compiler"]),
                "original cold or selected compiler belongs to another source")
        for path, raw in inputs.files:
            require(keep(path) == raw, "original cold generation input changed")
        base = strict_json(keep(parent_path.parent / "private/input-runtime-config.json", mode=0o600))
        installation = parent_path.parent / "private/native-installation"
        _, original_config, manifest, binding = public.installed_binding(installation, base, catalog_raw)
        require(binding == parent["installed_binding"], "actual nineteen-role installation changed")
        campaign.reread_installed_modes(parent, parent_path, public, catalog_raw)
        for name, expected in binding["roles"].items():
            require(pin(keep(Path(binding["controller_directory"]) / name, 2 << 20)) == expected,
                    "installed controller role differs")
        for name in ("runtime-config.json", "worker.json", "hia-agent-worker"):
            keep(installation / name)
        keep(manifest, 1 << 20)
        target = original_config["hosts"][consumer.HOST]["ssh_target"]
        require(original_config["hia_worker"]["timeout_seconds"] == 120, "original worker deadline changed")
        config = copy.deepcopy(original_config)
        config["state_dir"] = str(private / "controller-state")
        config_path = private / "runtime-config.json"
        save(config_path, config)
        config_raw = keep(config_path, 1 << 20, 0o600)
        require({key: value for key, value in config.items() if key != "state_dir"} ==
                {key: value for key, value in original_config.items() if key != "state_dir"},
                "Agent configuration changed installed authority")
        environment = {key: value for key, value in common.clean_environment().items()
            if not key.startswith(("HIA_LOCAL_MCP_", "HEPTA_RUNTIME_WORKER_", "HEPTA_EFFECT_OWNER_"))}
        environment["PYTHONDONTWRITEBYTECODE"] = "1"
        service = depot / "hia-mcp-service"
        command = [str(service), str(config_path), pin(config_raw)["sha256"],
                   str(manifest), binding["controller_manifest_sha256"]]
        namespace = fresh_namespace(output, args.expected_runtime_source, args.expected_hepta_source)
        prefix = namespace["request_prefix"]
        report["namespace"] = namespace
        descriptor = {"schema": "hepta.runtime.fresh-agent-proxy.v1", "command": command,
            "cwd": str(source), "output": str(output / "proxy"), "service": pin(keep(service)),
            "bound_inputs": {str(config_path): pin(config_raw), str(manifest): pin(keep(manifest, 1 << 20))},
            "catalog_sha256": catalog_sha, "request_prefix": prefix,
            "target_slot": namespace["target_slot"], "namespace": namespace, "environment": environment}
        descriptor_path = private / "proxy-descriptor.json"
        report["descriptor"] = public_descriptor(descriptor)
        report["installed_binding"] = binding
        report["checks"]["same_source_original_cold_package_and_installed_roles"] = True
        import socket
        service_identity = {"hostname": socket.gethostname(), "uid": os.geteuid(), "machine": os.uname().machine}
        if args.actor_config is None:
            binary = args.codex.resolve(strict=True)
            require(os.access(binary, os.X_OK) and keep(binary, 512 << 20)[:4] == b"\x7fELF",
                    "select the actual native Codex executable, not an unbound launcher")
            version = subprocess.check_output([binary, "--version"], timeout=15).decode().strip()
            require(version == "codex-cli 0.144.1", "CLI event parser requires the observed exact 0.144.1 client")
            executable = identity(binary)
            placement = {"actor_host": service_identity["hostname"], "service_host": service_identity["hostname"],
                         "checker_host": service_identity["hostname"], "service_identity": service_identity}
        else:
            selection_raw = keep(args.actor_config.resolve(strict=True), 1 << 20, 0o600)
            require(pin(selection_raw)["sha256"] == args.actor_config_sha256, "remote actor selection pin differs")
            remote_actor = load_runtime(runtime, "hia_current_native_actor.py", args.expected_runtime_source)
            actor_selection = remote_actor.selection(strict_json(selection_raw))
            require(str(args.codex) == actor_selection["codex"]["path"],
                    "selected remote CLI path differs from its frozen image")
            binary, version, executable = args.codex, None, actor_selection["codex"]
            placement = {key: actor_selection[key] for key in ("actor_host", "service_host", "checker_host")}
            placement["service_identity"] = service_identity
            report["actor_selection"] = {"path": str(args.actor_config), **pin(selection_raw)}
        descriptor["placement"] = placement
        report["placement"] = placement
        report["provider"] = {"executable": executable, "version": version, "requested_model": args.model,
                              "host": placement["actor_host"], "reasoning_effort": "medium",
                              "model_wall_seconds": MODEL_WALL_SECONDS, "observed_token_limit": MODEL_TOKEN_LIMIT,
                              "provider_hard_generation_cap_attested": False,
                              "weight_identity_attested": False, "monetary_cost": None}
        task = {"schema": "hepta.runtime.fresh-agent-functional-task.v1",
            "baseline_core": add_program(redundant_additions=128, increment=17, module="fresh_native_agent"),
            "workload": exhaustive_u8_workload(increment=17),
            "objective": {"schema": "hepta.hia.agent.objective.v1", "metric": "artifact_bytes",
                "required_claims": ["core_admission", "behavior_equivalence", "encoding_check", "lowering_refinement"],
                "allow_unchanged": True, "min_improvement_ratio": 0.0},
            "budget": {"max_candidates": 8, "max_model_tokens": MODEL_TOKEN_LIMIT,
                       "max_total_wall_ms": MODEL_WALL_SECONDS * 1000, "max_native_wall_ms": 10000,
                       "max_memory_bytes": "536870912"},
            "cost_policy": {"schema": "hepta.hia.agent.cost-policy.v1", "external_costs": {
                "model_tokens": None, "model_wall_ns": None, "discovery_wall_ns": None},
                "external_costs_complete": False, "expected_invocations": "0"},
            "catalog_sha256": catalog_sha, "request_prefix": prefix, "target_slot": descriptor["target_slot"],
            "namespace": namespace,
            "scope": "scalar functional maintenance exercise, not held-out repository maintenance or NDU evidence"}
        task_path = output / "task.json"
        save(task_path, task)
        keep(task_path, 4 << 20, 0o600)
        loaded = load_runtime(runtime, "hia_current_native_loaded.py", args.expected_runtime_source)
        release_path = args.checker_release.absolute()
        release_raw = keep(release_path, 16 << 20)
        require(pin(release_raw)["sha256"] == args.checker_release_sha256,
                "independent checker release manifest differs from its selected pin")
        _, source_manifest = common.admit_hepta_source_contract(source)
        source_python = {}
        for path in sorted((source / "hepta").rglob("*.py")):
            source_python[path.relative_to(source).as_posix()] = pin(keep(path, 4 << 20))["sha256"]
        expected = {"source": {"head": args.expected_hepta_source,
                              "tree": report["sources"]["hepta"]["tree"]},
                    "compiler_sha256": pin(keep(inputs.compiler))["sha256"],
                    "cold_report_sha256": pin(keep(Path(selected["cold_report"])))["sha256"],
                    "native_package_sha256": selected["package_sha256"],
                    "native_wheel_sha256": selected["wheel"]["sha256"],
                    "native_installation_root": str(depot),
                    "source_manifest": source_manifest, "source_python": source_python,
                    "forbidden_source_files": [str(source / "hepta/hia_program.py"),
                                               str(source / "tools/build_hia_native_distribution.py"),
                                               str(runtime / "Cargo.toml")]}
        loaded.release_binding(strict_json(release_raw), expected)
        expected_path = private / "checker-source-admission.json"
        save(expected_path, expected)
        import shutil
        sandbox = shutil.which("bwrap")
        require(sandbox is not None, "independent clean consumer requires installed bubblewrap")
        sandbox = Path(sandbox).resolve(strict=True)
        helper = runtime / "tests/hia_current_native_loaded.py"
        owner = runtime / "tests/hia_current_native_acceptance.py"
        descriptor["loaded_consumer"] = {
            "release": str(release_path), "release_sha256": args.checker_release_sha256,
            "expected": str(expected_path), "expected_sha256": pin(keep(expected_path))["sha256"],
            "helper": {"path": str(helper), "pin": pin(keep(helper, 4 << 20))},
            "owner": {"path": str(owner), "pin": pin(keep(owner, 4 << 20))},
            "sandbox": {"path": str(sandbox), "pin": pin(keep(sandbox, 4 << 20))},
            "environment": environment, "workload": task["workload"],
            "slot_store": {"read_only_observer": True, "state_root": config["hia_worker"]["state_root"],
                           "release": str(depot),
                           "roles": {name: selected["members"][name] for name in
                                     ("hia-agent-store", "hia-artifact", "hia-agent-artifact-capture")}}}
        report["checker_admission"] = run_loaded_consumer(descriptor["loaded_consumer"],
            {"phase": "admission"}, output / "checker-admission", time.monotonic() + 180)
        report["checks"]["same_release_installed_checker_admitted_before_model"] = True
        save(descriptor_path, descriptor)
        descriptor_raw = keep(descriptor_path, 1 << 20, 0o600)
        report["descriptor"] = public_descriptor(descriptor)
        report["private_descriptor"] = {"path": str(descriptor_path), **pin(descriptor_raw)}
        instruction = (
            "You are a fresh Agent using an actual installed HIA native MCP service. "
            "Discover its manifest, language, examples and diagnostics as needed. Starting only from the "
            "baseline Core and workload below, author your own behavior-preserving smaller candidate. "
            "Use all eleven HIA tools yourself through hia_native. Import the baseline unchanged, "
            "bind the complete workload and objective, inspect the program, verify both Core admission "
            "and behavior equivalence, emit actual shared native artifacts, then request encoding_check "
            "AND lowering_refinement with subject.kind=native_artifact for the exact emitted candidate "
            "and its build receipt. A canonical_lowering or machine-plan check is insufficient. Include "
            "the proved emitted-machine verification receipt in adoption. Evaluate the complete "
            "workload, adopt an improved candidate once, "
            "then roll back to the generation reported as previous by that adoption. "
            "Await each response before sending another request. The service performs its durable "
            "restart and independent current-slot execution barrier before returning adoption, and "
            "executes the restored current baseline before returning rollback. "
            "Do not claim improvement unless the actual tool receipts establish it. "
            "All mutation request_key values must begin with request_prefix. Use only the specified "
            "target_slot; its initial generation and epoch are both string zero. If a request returns "
            "accepted, replay precisely the same tool and arguments, including request_key, until it "
            "returns a terminal result; do not invent a replacement request. The task budget cost_policy "
            "must be an artifact reference to the supplied cost policy. Record unknown model costs as "
            "unknown; they are measured independently after your run. Never use shell, files, browser, "
            "another server or another Agent. End with a concise account of the actual receipts, "
            "including any refusal or failure. You have 1800 seconds, at most 192 MCP calls and the "
            "observed token allowance below. No hidden test or candidate answer is supplied.\n"
        )
        prompt = instruction.encode() + encoded(task) + b"\n"
        report["task"] = pin(keep(task_path))
        events = AgentEvents()
        unchanged()
        if remote_actor is None:
            cli = cli_command(binary, args.model, own, descriptor_path, pin(descriptor_raw)["sha256"],
                              workspace, output)
            process = run_owned(cli, workspace, output / "agent-transport", input_bytes=prompt,
                wall_seconds=MODEL_WALL_SECONDS, on_line=events.line,
                transport_limits={"stdout_limit_bytes": 32 << 20, "stderr_limit_bytes": 4 << 20,
                                  "max_jsonl_line_bytes": 4 << 20})
        else:
            helper_raw = keep(runtime / "tests/hia_current_native_actor.py", 4 << 20)
            owner_raw = keep(source / "tools/hia_agent_codex_transport.py", 4 << 20)
            proxy = {"python": str(Path(sys.executable).resolve(strict=True)),
                     "source": str(own), "source_pin": pin(keep(own, 4 << 20)),
                     "descriptor": str(descriptor_path), "descriptor_sha256": pin(descriptor_raw)["sha256"],
                     "service_identity": service_identity}
            actor_result = remote_actor.controller_run(actor_selection, helper_raw,
                keep(own, 4 << 20), owner_raw, report["sources"], namespace["target_slot"],
                proxy, args.model, prompt, output / "remote-actor", run_owned, events)
            report["remote_actor"] = actor_result
            persist()
            require(actor_result.get("status") == "PASS",
                    "original remote actor, event stream or owned cleanup remains unqualified")
            process = actor_result["model_process"]
            prepared = actor_result["prepared"]["value"]
            report["provider"].update(executable=prepared["cli"], version=prepared["version"],
                                      actor_identity=prepared["host"])
        report["provider_process"] = process
        require(process.get("status") == "exited" and process.get("returncode") == 0
                and all(process.get(key) is True for key in
                        ("cleanup_confirmed", "leader_reaped", "streams_complete")),
                "fresh Agent process, original event stream or owned cleanup failed")
        observed = events.complete()
        report["agent"] = observed
        proxy = strict_json(keep(output / "proxy/proxy.json", 1 << 20))
        require(proxy.get("status") == "PASS" and proxy.get("service_returncode") == 0
                and proxy.get("pending_request_count") == 0, "native MCP proxy did not complete cleanly")
        client_raw = keep(output / "proxy/client.raw", WIRE_LIMIT)
        native_raw = keep(output / "proxy/native.raw", WIRE_LIMIT)
        require(proxy["files"]["client.raw"] == pin(client_raw)
                and proxy["files"]["native.raw"] == pin(native_raw)
                and proxy["files"]["native.stderr"]["bytes"] == 0,
                "original complete wire capture differs")
        calls = wire_calls(client_raw, native_raw, descriptor)
        require(Counter(encoded(row) for row in calls) == Counter(encoded(row) for row in observed["calls"]),
                "CLI MCP events differ from actual forwarded native wire calls")
        tools = {row["name"]: row for row in strict_json(catalog_raw)["tools"]}
        for row in calls:
            Draft202012Validator(tools[row["tool"]]["inputSchema"]).validate(row["arguments"])
            Draft202012Validator(tools[row["tool"]]["outputSchema"]).validate(row["response"])
        scenario = verify_scenario(calls, descriptor)
        report["task_binding"] = verify_task_binding(calls, task, scenario)
        report["scenario"] = scenario
        report["lifecycle_barriers"] = verify_lifecycle_barriers(proxy, scenario, report["task_binding"])
        report["claims"]["agent_candidate_live_loaded_memory_bytes_proved"] = True
        report["claims"]["current_candidate_executes_after_restart_before_rollback"] = True
        report["claims"]["current_baseline_executes_after_actual_rollback"] = True
        report["checks"]["real_fresh_agent_all_eleven_tools_adopt_and_rollback"] = True
        before = {name: row["pin"] for name, row in reconcile(False).items()}
        require(before, "fresh Agent left no original durable native jobs")
        transport = MCPStdio(command, cwd=source, env=environment, timeout=180)
        original = scenario["replay_call"]
        replay = transport.call(original["tool"], original["arguments"])
        require(replay == original["response"] and {name: row["pin"] for name, row in jobs().items()} == before,
                "cold service restart changed the original Agent response or original jobs")
        report["restart_replay"] = {"original_call": original, "response": replay,
                                    "jobs_before_and_after": before}
        report["checks"]["new_service_process_replays_exact_original_agent_request_without_new_job"] = True
        evaluation_call, evaluation_arguments = cold_evaluation_request(
            calls, scenario, report["task_binding"], descriptor,
            prefix + "observer-cold-evaluate-" + os.urandom(12).hex())
        context_arguments = next(row["arguments"] for row in calls
            if row["tool"] == "hia_context" and row["response"].get("status") == "completed"
            and row["response"]["result"]["context"] == report["task_binding"]["context"])
        recovery_started = time.monotonic()
        recovery = {"actor": "observer", "second_model_turn": False,
            "original_agent_evaluation": evaluation_call, "request": evaluation_arguments,
            "same_context_workload_and_remaining_execution_budget": True,
            "shared_observer_deadline_seconds": 180, "rpc_calls": [], "artifacts": {},
            "live_loaded_memory_bytes_proved": False,
            "live_byte_proof_requires_same_release_loaded_byte_gate": True}
        report["restart_execution"] = recovery
        persist()  # Retain the one new key and complete body before its first dispatch.
        deadline = recovery_started + 180
        def recovered_call(tool, arguments):
            return observer_call(transport, tool, arguments, tools[tool],
                                 recovery["rpc_calls"], deadline, persist)
        response = recovered_call("hia_evaluate", evaluation_arguments)
        recovery["response"] = response
        evaluated_jobs = reconcile(False)
        operation = recovery["rpc_calls"][0].get("operation")
        recovery["native_job"] = verify_cold_job(before, evaluated_jobs, evaluation_arguments, operation)
        documents = {}
        for phase, result in (("original", scenario["evaluation"]), ("recovered", response["result"])):
            documents[phase] = {}
            recovery["artifacts"][phase] = {}
            for name in ("evaluation_receipt", "measurements", "full_cost_ledger"):
                reference = result[name]
                raw = observer_read_artifact(recovered_call, reference, catalog_sha)
                path = output / ("restart-" + phase + "-" + name + ".json")
                with path.open("xb") as stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                require(pin(keep(path))["sha256"] == reference["sha256"],
                        "retained cold evidence differs from its original artifact")
                documents[phase][name] = strict_json(raw)
                recovery["artifacts"][phase][name] = {"reference": reference,
                    "path": path.name, **pin(raw)}
                persist()
        recovery["verification"] = verify_cold_results(task, context_arguments, evaluation_arguments,
            scenario["evaluation"], response["result"], documents)
        final_jobs = reconcile(False)
        require(all(name in final_jobs and final_jobs[name]["pin"] == row["pin"]
                    for name, row in evaluated_jobs.items()),
                "cold evidence reads changed an original native job")
        recovery["retained_read_jobs"] = sorted(set(final_jobs) - set(evaluated_jobs))
        recovery["elapsed_seconds"] = time.monotonic() - recovery_started
        require(recovery["elapsed_seconds"] <= 180, "cold observer exceeded its shared deadline")
        close_transport()
        report["checks"]["agent_candidate_executes_complete_original_workload_after_service_restart"] = True
        report["claims"]["agent_candidate_reexecutes_after_service_restart"] = True
        require(public.installed_binding(installation, base, catalog_raw)[3] == binding,
                "original native installation changed")
        inputs.unchanged()
        unchanged()
        report["claims"]["real_fresh_agent"] = True
        report["checks"]["original_source_cold_installation_and_evidence_retained"] = True
        report["status"] = "PASS"
    except BaseException as exc:
        report["error"] = {"type": type(exc).__name__, "message": str(exc), "traceback": traceback.format_exc()}
    finally:
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, signal.SIG_IGN)
        try:
            close_transport()
        except BaseException as exc:
            report["cleanup_errors"].append("MCP transport: " + str(exc))
        if report["status"] != "PASS" and binding is not None and config is not None:
            try:
                reconcile(True)
            except BaseException as exc:
                report["cleanup_errors"].append("original Agent jobs: " + str(exc))
        if report["cleanup_errors"]:
            report["status"] = "HOLD"
        report["captured_inputs"] = {str(path): pin(raw) for path, raw in captured.items()}
        persist()
    print(json.dumps({"status": report["status"], "report": str(output / "report.json"),
                      "checks": report["checks"]}, sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--stdio-proxy":
        raise SystemExit(stdio_proxy(sys.argv[2], sys.argv[3]))
    raise SystemExit(main())
