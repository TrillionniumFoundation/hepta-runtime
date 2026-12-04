#!/usr/bin/env python3
"""Qualify the actual public HIA route, retained configuration and owned EOF.

The Worker is an explicit unavailable fixture. Complete public transport results
are compared with the same complete native service; installed Worker business
and the remaining catalog handlers are separate gates.
"""
from __future__ import annotations
import argparse
import fcntl
import hashlib
import importlib.util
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

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}

def need(value, message):
    if not value:
        raise AssertionError(message)

def write(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, ensure_ascii=False, sort_keys=True, indent=2)
        stream.write("\n")

def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"

class Session:
    def __init__(self, binary, controller, controller_sha, configuration, folder):
        folder.mkdir()
        self.folder = folder
        self.configuration = folder / "runtime-config.json"
        self.original = json.dumps(configuration, sort_keys=True, separators=(",", ":")).encode()
        self.configuration.write_bytes(self.original)
        self.configuration.chmod(0o600)
        self.state = Path(configuration["state_dir"])
        self.state.mkdir(parents=True, mode=0o700, exist_ok=False)
        self.state.chmod(0o700)
        self.stderr = (folder / "runtime.stderr").open("xb")
        self.stdout = (folder / "runtime.stdout").open("xb")
        self.stdin = (folder / "runtime.stdin").open("xb")
        self.pending = bytearray()
        self.received = []
        command = ["/usr/bin/strace", "-ff", "-qq", "-yy", "-s", "32768",
                   "-e", "trace=execve,execveat,write,wait4,clone,fork,vfork,exit,exit_group,flock",
                   "-o", str(folder / "native.trace"), str(binary), "--config", str(self.configuration),
                   "--hia-controller", str(controller), "--hia-controller-sha256", controller_sha]
        write(folder / "command.json", {"argv": command, "env": {"PATH": ""},
                                       "scope": "private unavailable Worker fixture"})
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=self.stderr, env={"PATH": ""}, start_new_session=True, bufsize=0)
        self.started = time.monotonic()

    def send(self, value):
        wire = encoded(value)
        self.stdin.write(wire)
        self.stdin.flush()
        self.process.stdin.write(wire)
        self.process.stdin.flush()

    def receive(self, timeout=30):
        deadline = time.monotonic() + timeout
        selector = selectors.DefaultSelector()
        selector.register(self.process.stdout, selectors.EVENT_READ)
        try:
            while b"\n" not in self.pending:
                left = deadline - time.monotonic()
                need(left > 0 and selector.select(left), ("Public response timeout", self.process.poll(), bytes(self.pending)))
                data = os.read(self.process.stdout.fileno(), 65536)
                need(data, ("Public stdout ended before a response", self.process.poll(), bytes(self.pending)))
                self.stdout.write(data); self.stdout.flush()
                self.pending += data
            at = self.pending.index(10) + 1
            raw = bytes(self.pending[:at]); del self.pending[:at]
            value = json.loads(raw)
            need(type(value) is dict and value.get("jsonrpc") == "2.0", "Public JSON-RPC envelope differs.")
            self.received.append(value)
            return value
        finally:
            selector.close()

    def initialize(self, capabilities):
        self.send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-11-25", "capabilities": capabilities,
                              "clientInfo": {"name": "native-public-hia-controls", "version": "1"}}})
        value = self.receive()
        need(value.get("id") == 1 and "result" in value, ("Public initialize failed", value))
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        return value

    def close_input(self):
        if self.process.stdin is not None:
            self.process.stdin.close()
            self.process.stdin = None

    def finish(self, timeout=30):
        self.close_input()
        tail, _ = self.process.communicate(timeout=timeout)
        self.stdout.write(tail); self.stdout.flush()
        self.stdout.close(); self.stderr.close(); self.stdin.close()
        wire = (self.folder / "runtime.stdout").read_bytes()
        values = [json.loads(line) for line in wire.splitlines() if line]
        need(all(type(row) is dict and row.get("jsonrpc") == "2.0" for row in values),
             "Public final response envelope differs.")
        need(self.process.returncode == 0, ("Public owner did not exit cleanly", self.process.returncode))
        need((self.folder / "runtime.stderr").read_bytes() == b"", "Public runtime wrote diagnostics.")
        return values

    def abort(self):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(timeout=10)
        for stream in (self.stdout, self.stderr, self.stdin):
            if not stream.closed:
                stream.close()

def locks_released(state):
    for name in ("controller.owner.lock", "controller.lock"):
        fd = os.open(state / name, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(fd)

def descendants(pid):
    result, pending = set(), [pid]
    while pending:
        owner = pending.pop()
        try:
            children = Path("/proc/" + str(owner) + "/task/" + str(owner) + "/children").read_text().split()
        except FileNotFoundError:
            continue
        for raw in children:
            child = int(raw)
            if child not in result:
                result.add(child); pending.append(child)
    return result

def service_child(session, expected):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        found = []
        for pid in descendants(session.process.pid):
            try:
                raw = Path("/proc/" + str(pid) + "/exe").read_bytes()
            except (FileNotFoundError, PermissionError, ProcessLookupError):
                continue
            if PIN(raw) == expected:
                found.append(pid)
        if found:
            need(len(found) == 1, ("Multiple complete native service owners", found))
            return found[0]
        time.sleep(0.005)
    raise AssertionError("The actual public route never retained the source-bound complete service process.")

def trace_evidence(folder, binary):
    rows = {}
    executions = []
    for path in sorted(folder.glob("native.trace.*")):
        raw = path.read_bytes()
        rows[path.name] = PIN(raw)
        text = raw.decode()
        for line in text.splitlines():
            if ("execve(" in line or "execveat(" in line) and re.search(r"= 0$", line):
                executions.append(line)
                need(not re.search(r'"[^"]*(?:python[0-9.]*|/bash|/sh|/env)"', line),
                     "A Python or shell fallback was actually executed.")
                if "execve(" in line:
                    target = re.search(r'execve\("([^"]+)"', line)
                    need(target and (target[1] == str(binary) or target[1].startswith("/proc/self/fd/")),
                         ("Unbound path executable", line))
                else:
                    need("AT_EMPTY_PATH" in line, ("Unexpected native executable descriptor ABI", line))
    need(executions and any('execve("' + str(binary) + '"' in line for line in executions),
         "The real public executable was not observed.")
    return {"traces": rows, "actual_executions": executions, "python_or_shell_executions": 0}

def run(args):
    root = args.runtime.resolve(strict=True)
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path[:0] = [str(root / "scripts"), str(root / "tests/hia_native")]
    import public_hia_owner_build as builder
    import public_hia_owner_hub_process as baseline
    manifest_raw = args.public_manifest.read_bytes()
    manifest = json.loads(manifest_raw)
    need(manifest["schema"] == "hepta.runtime.public-hia-owner-build.v1" and manifest["status"] == "PASS",
         "Complete public build did not pass.")
    need(manifest["source_binding"] == builder.source_check(root), "Public build source closure changed.")
    binary = args.public_manifest.parent / manifest["elf"]
    need(PIN(binary.read_bytes()) == {"bytes": manifest["elf_bytes"], "sha256": manifest["elf_sha256"]},
         "Complete public executable differs.")
    service_meta = manifest["service"]
    service, checked_service = builder.checked_service(root, Path(service_meta["manifest"]), service_meta["sha256"])
    need(checked_service == service_meta, "Complete native service source construction changed.")
    controller = args.controller.resolve(strict=True)
    controller_pin = SHA(controller.read_bytes())
    configuration = json.loads(args.configuration.read_bytes())
    expected = baseline.baseline(service, controller, controller_pin, configuration, output)
    write(output / "complete-service-expected.json", [
        {"tool": name, "policy": version - 1, "envelope": value[0], "response": value[1]}
        for (name, version), value in expected.items()])
    observations, sessions = [], []
    source_before = manifest["source_binding"]
    candidate_pin = PIN(binary.read_bytes())

    def cfg(label):
        value = dict(configuration)
        value["state_dir"] = str(output / (label + "-state"))
        return value

    def request(identifier, name, version=2):
        return {"jsonrpc": "2.0", "id": identifier, "method": "tools/call",
                "params": {"name": name, "arguments": {"unexpected_fixture_field": []},
                           "_meta": {"io.modelcontextprotocol/protocolVersion":
                                     "2026-07-28" if version == 3 else "2025-11-25",
                                     "io.modelcontextprotocol/clientCapabilities": baseline.CAPABILITIES}}}

    def compare(value, name, version):
        key, payload = expected[(name, version)]
        need(key in value and value[key] == payload, ("Complete public native result differs", name, version, value, payload))
        if key == "result":
            need(type(value[key]) is dict and type(value[key].get("structuredContent")) is dict,
                 "Structured CallToolResult was quoted or discarded.")
        return {"tool": name, "version": version, "id": value["id"], "envelope": key, "payload": payload}

    try:
        normal = Session(binary, controller, controller_pin, cfg("normal"), output / "normal")
        sessions.append(normal)
        normal.initialize(baseline.CAPABILITIES)
        baseline.assert_held(normal.state)
        normal.send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        listing = normal.receive()
        tools = listing.get("result", {}).get("tools", [])
        names = [row["name"] for row in tools]
        need(listing.get("id") == 2 and len(names) == 124 and len(set(names)) == 124,
             ("Complete configured public catalog differs", len(names)))
        need(sorted(name for name in names if name.startswith("hia_")) == sorted(baseline.TOOLS),
             "The complete eleven-tool HIA catalog differs.")
        need("weight_continuation_certificate" in names, "Certificate declaration is absent.")
        normal.send(request("unknown-name", "not_a_registered_native_tool"))
        unknown = normal.receive()
        need(unknown == {"jsonrpc": "2.0", "id": "unknown-name", "error": {"code": -32602, "message": "Unknown tool"}},
             ("Unknown-name behavior changed", unknown))
        # Mutate the original path before the first service request. The public
        # owner must pass the bytes already held by the actual config owner.
        normal.configuration.write_bytes(b"configuration changed after native capture")
        expected_ids = {}
        for version in (2, 3):
            for name in baseline.TOOLS:
                identifier = "请求:" + str(version) + ":" + name
                expected_ids[identifier] = (name, version)
                normal.send(request(identifier, name, version))
        seen = set()
        for _ in expected_ids:
            value = normal.receive()
            identifier = value.get("id")
            need(identifier in expected_ids and identifier not in seen, ("Response id lost or repeated", value))
            seen.add(identifier)
            observations.append(compare(value, *expected_ids[identifier]))
        pid = service_child(normal, PIN(service.read_bytes()))
        baseline.assert_held(normal.state)
        normal.send(request("same-owner-successor", "hia_describe"))
        observations.append(compare(normal.receive(), "hia_describe", 2))
        need(service_child(normal, PIN(service.read_bytes())) == pid, "Public successor restarted the service owner.")
        normal.send({"jsonrpc": "2.0", "id": "certificate-typed", "method": "tools/call",
                     "params": {"name": "weight_continuation_certificate", "arguments": {}}})
        cert = normal.receive()
        need(cert.get("id") == "certificate-typed" and cert.get("error", {}).get("code") == -32602
             and cert["error"].get("message") != "Unknown tool", ("Certificate typed owner was not entered", cert))
        normal.finish()
        locks_released(normal.state)
        need(not Path("/proc/" + str(pid)).exists(), "Native service remains alive after public EOF.")
        normal_trace = trace_evidence(normal.folder, binary)

        pending = Session(binary, controller, controller_pin, cfg("pending"), output / "pending")
        sessions.append(pending)
        pending.initialize(baseline.CAPABILITIES)
        pending.send(request("warmup", "hia_describe"))
        compare(pending.receive(), "hia_describe", 2)
        child = service_child(pending, PIN(service.read_bytes()))
        os.kill(child, signal.SIGSTOP)
        try:
            pending.send(request("eof-first", "hia_read"))
            pending.send(request("eof-second", "hia_context", 3))
            time.sleep(0.05)
            pending.close_input()
            time.sleep(0.05)
            need(pending.process.poll() is None, "Public owner returned before the stopped service could terminate.")
            baseline.assert_held(pending.state)
        finally:
            os.kill(child, signal.SIGCONT)
        final = pending.finish()
        for row in final:
            if row.get("id") in ("eof-first", "eof-second"):
                if "error" in row and row["error"].get("code") == -32800:
                    continue
                compare(row, "hia_read" if row["id"] == "eof-first" else "hia_context",
                        2 if row["id"] == "eof-first" else 3)
        locks_released(pending.state)
        need(not Path("/proc/" + str(child)).exists(), "Pending native service was not reaped after EOF.")
        pending_trace = trace_evidence(pending.folder, binary)
        need(builder.source_check(root) == source_before and PIN(binary.read_bytes()) == candidate_pin
             and args.public_manifest.read_bytes() == manifest_raw, "Public source or artifact changed during qualification.")
        report = {"schema": "hepta.runtime.public-hia-owner.stdio-controls.v1", "status": "PASS",
                  "public_build": PIN(manifest_raw), "elf": candidate_pin, "controller": PIN(controller.read_bytes()),
                  "qualifier": PIN(Path(__file__).read_bytes()),
                  "baseline_qualifier": PIN(Path(baseline.__file__).read_bytes()),
                  "catalog_tools": len(names), "exact_hia_names": list(baseline.TOOLS),
                  "complete_public_hia_responses": observations, "unknown_tool": unknown,
                  "certificate_typed_response": cert, "captured_configuration_survived_path_mutation": True,
                  "same_service_pid_through_successor": pid,
                  "normal_eof_actual_service_reap_and_lock_release": True,
                  "pending_eof_actual_service_reap_and_lock_release": True,
                  "normal_native_execution": normal_trace, "pending_native_execution": pending_trace,
                  "actual_installed_worker_qualified": False, "fixture_worker_unavailable": True,
                  "public_certificate_business_qualified": False, "all_136_handlers_qualified": False,
                  "all_bound_sources_terminal_stable": True}
        write(output / "report.json", report)
        print(json.dumps({"status": report["status"], "responses": len(observations), "report": str(output / "report.json")}), flush=True)
    except BaseException as error:
        write(output / "failure.json", {"type": type(error).__name__, "error": str(error), "traceback": traceback.format_exc(),
                                      "sessions": [{"directory": str(s.folder), "pid": s.process.pid, "returncode": s.process.poll()} for s in sessions]})
        raise
    finally:
        for session in sessions:
            session.abort()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "public-manifest", "controller", "configuration", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    run(parser.parse_args())

if __name__ == "__main__":
    main()
