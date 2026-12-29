#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compose native slot dispatch, durable audit, schemas and MCP response.

All dispatch, protocol, schema, audit record and response decisions execute HIA.
The fixture supplies a controlled business envelope at the child-transport
boundary. It does not qualify an installed worker, SQL business transactions,
production activation or the matching-current cold compiler gate.
"""
from __future__ import annotations

import argparse
import collections
import ctypes
import fcntl
import importlib.util
import json
import os
from pathlib import Path
import signal
import socket
import struct
import sys
import time
import traceback

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("slot_typed_owner_fixture", HERE / "qualify_dispatch_typed.py")
typed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(typed)
require, pin, wire, save = typed.require, typed.pin, typed.wire, typed.save
AUDIT_ROLES = ("session", "files", "records", "archive", "layout", "retention",
    "root", "scan", "write", "recovery", "leases", "open", "response", "metadata",
    "intent", "history", "archive_query", "batch", "index", "index_tree", "json")


def word(buffer, offset=0):
    return struct.unpack("<Q", buffer.read(8, offset))[0]


class Syscalls:
    """The retained numeric Linux ABI, with bounded offset translation only."""
    def __init__(self):
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.syscall.restype = ctypes.c_long
        self.calls = collections.Counter()

    def invoke(self, plan, state):
        number, *words = struct.unpack("<8Q", plan.read(64))
        pointers = words.pop()
        args = []
        for value in words:
            kind = pointers & 3
            pointers >>= 2
            if kind:
                require(kind in (2, 3), "empty native request has no source pointers")
                selected = plan if kind == 2 else state
                require(value < selected.size, "syscall pointer escapes native buffer")
                value += selected.address
            args.append(ctypes.c_ulonglong(value))
        require(pointers == 0 and len(args) == 6, "syscall descriptor extent differs")
        self.calls[number] += 1
        ctypes.set_errno(0)
        result = self.libc.syscall(ctypes.c_long(number), *args)
        if result == -1:
            result = -ctypes.get_errno()
        state.word(8, result & typed.MASK)

    def relocate(self, plan, state):
        at, count, target = struct.unpack("<3Q", plan.read(24))
        require(0 < count <= 4099 and at + count * 8 <= state.size
                and target + count * 8 <= state.size, "relocation descriptor differs")
        for index in range(count):
            value = word(state, at + index * 8)
            require(value == typed.MASK or value < state.size, "relocation pointer escapes state")
            state.word(target + index * 8, 0 if value == typed.MASK else state.address + value)
        state.word(8, 0)


def daemon(images, Buffer, View, log):
    state, plan = Buffer(32 << 20), Buffer(128)
    syscalls, counts = Syscalls(), collections.Counter()
    try:
        signal.alarm(120)
        for _ in range(1000000):
            module = word(state, 16)
            require(module < 19, "audit owner module outside retained domain")
            role = "audit_" + AUDIT_ROLES[module]
            result = images[role].call(b"", plan, state)
            counts[role] += 1
            if result == 6:
                continue
            if result == 1:
                if word(plan) == 60:
                    save(log, {"status": "EXIT", "exit_code": word(plan, 8),
                        "native_calls": dict(counts), "syscalls": dict(syscalls.calls)})
                    os._exit(word(plan, 8))
                syscalls.invoke(plan, state)
            elif result == 2:
                syscalls.relocate(plan, state)
            elif result in (4, 8):
                at, size, dst, capacity, scratch, work_size = struct.unpack("<6Q", plan.read(48))
                selected = "audit_json" if result == 4 else "audit_index_tree"
                rc = images[selected].call(state.read(size, at), View(state, dst, capacity),
                                            View(state, scratch, work_size))
                counts[selected] += 1
                state.word(8, rc)
            else:
                raise ValueError("native audit returned an unsupported action: " + str(result))
        raise ValueError("audit fixture instruction budget exceeded")
    except BaseException:
        save(log, {"status": "FAIL", "error": traceback.format_exc(),
            "native_calls": dict(counts), "syscalls": dict(syscalls.calls),
            "module": word(state, 16), "phase": word(state)})
        os._exit(120)


class Audit:
    def __init__(self, fixture, directory):
        self.fixture, self.directory = fixture, directory
        directory.mkdir(mode=0o700)
        self.state_root = directory / "state"
        self.state_root.mkdir(mode=0o700)
        self.state_fd = os.open(self.state_root, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        self.audit_fd = os.memfd_create("hia-slot-audit-fixture", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        os.fchmod(self.audit_fd, 0o600)
        os.ftruncate(self.audit_fd, 2 << 20)
        fcntl.fcntl(self.audit_fd, 1033, 7)
        fcntl.lockf(self.audit_fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, 64)
        self.socket, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.pid = os.fork()
        if self.pid == 0:
            self.socket.close()
            os.dup2(child.fileno(), 0)
            os.dup2(child.fileno(), 1)
            child.close()
            daemon(fixture.images, fixture.Buffer, fixture.View, directory / "DAEMON.json")
            os._exit(121)
        child.close()
        self.closed = False
        self.wait_status = None
        try:
            self.socket.settimeout(15)
            root = os.fsencode(self.state_root)
            setup = bytearray(512 + len(root))
            struct.pack_into("<11Q", setup, 0, int.from_bytes(b"HIAAUD01", "little"),
                1, 0, len(setup), self.state_fd, self.audit_fd, typed.MASK, os.getpid(),
                0, os.getpid(), len(root))
            setup[512:] = root
            self.socket.sendall(setup)
            received = self.socket.recv(512)
            require(len(received) == 512 and received[:8] == b"HIAAUO01"
                    and struct.unpack_from("<Q", received, 24)[0] == 0,
                    "actual audit bootstrap failed: " + received[192:].rstrip(b"\0").decode(errors="replace"))
            self.bootstrap_reply = pin(received)
            self.socket.setblocking(False)
        except BaseException:
            self.close()
            raise

    def bind(self, state, generation):
        for at, value in ((32, os.getpid()), (384, self.state_fd), (416, self.audit_fd),
                          (424, os.getpid()), (432, 0), (448, generation),
                          (1864, self.socket.fileno()), (1904, self.pid)):
            state.word(at, value)
        self.fixture.bind(state, "state_root", self.fixture.C["INITIAL"], os.fsencode(self.state_root))
        self.fixture.bind(state, "audit_owner", self.fixture.C["INITIAL"] + 8192, b"1" * 64)

    def records(self, request_id):
        rows = []
        for path in self.state_root.rglob("*.json"):
            raw = path.read_bytes()
            try:
                value = json.loads(raw)
            except (ValueError, UnicodeDecodeError):
                continue
            if type(value) is dict and value.get("request_id") == request_id:
                require(set(value) == {"request_id", "owner", "tool_name", "state",
                    "accepted_unix_ms", "elapsed_ms"}, "durable audit leaked nonmetadata fields")
                require(value["owner"] == "1" * 64, "durable audit owner differs from its bound identity")
                rows.append({"path": str(path.relative_to(self.state_root)), "record": value, **pin(raw)})
        return rows

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            try:
                self.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.socket.close()
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                done, status = os.waitpid(self.pid, os.WNOHANG)
                if done:
                    self.wait_status = status
                    break
                time.sleep(0.01)
            else:
                try:
                    os.kill(self.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                _, self.wait_status = os.waitpid(self.pid, 0)
        finally:
            self.pid = None
            for name in ("audit_fd", "state_fd"):
                descriptor = getattr(self, name)
                setattr(self, name, None)
                if descriptor is not None:
                    os.close(descriptor)


class OrdinaryFixture(typed.Fixture):
    def exchange(self, state, raw, label):
        sdk_out, sdk_work = self.Buffer(160), self.Buffer(32768)
        try:
            sdk = self.call("sdk", raw, sdk_out, sdk_work, label + "-sdk")
            state.word(self.C["SDK_STATUS"], sdk)
            state.write(sdk_out.read(), self.C["SDK_DESCRIPTOR"])
            return self.call("http_session", raw,
                self.View(state, self.C["SESSION_OUT"], 16777728),
                self.View(state, self.C["SESSION_WORK"], self.C["W_SESSION"]), label + "-session")
        finally:
            sdk_out.close()
            sdk_work.close()

    def pure(self, state, plan, label):
        role, at, size, dst, capacity, scratch, work_size = struct.unpack("<7Q", plan.read(56))
        names = {self.C["P_OUTPUT_SCHEMA"]: "output_schema", self.C["P_REPLY"]: "reply",
            self.C["P_CANONICAL"]: "canonical", self.C["P_INPUT_SCHEMA"]: "input_schema",
            self.C["P_ADMISSION"]: "admission"}
        require(role in names, "unexpected ordinary pure continuation")
        selected = names[role]
        # The HIA input-schema wrapper owns its full original 8 MiB output.
        # This bounded fixture copies only the returned diagnostic, never an
        # invented success word or a reconstructed JSON object.
        external_capacity = min(capacity, 1 << 20) if selected == "input_schema" else capacity
        result = self.call(selected, state.read(size, at), self.View(state, dst, external_capacity),
            self.View(state, scratch, work_size), label + "-" + selected)
        if selected == "input_schema":
            require(result == 0 or result >= 0xffffff00 or result <= external_capacity,
                    "fixture diagnostic exceeds its external capture bound")
        state.word(8, result)
        return result

    def run_case(self, audit, index, payload, *, invalid_input=False):
        state, plan = self.Buffer(self.C["STATE_BYTES"]), self.Buffer(128)
        label = "ordinary-" + str(index)
        syscalls = Syscalls()
        try:
            init = wire({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-11-25", "capabilities": {},
                "clientInfo": {"name": "hia-slot-ordinary-fixture", "version": "1"}}})
            require(0 < self.exchange(state, init, label + "-init") < 16777728,
                    "actual SDK/session initialize failed")
            require(self.exchange(state, wire({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                                  label + "-initialized") == 0, "initialized notification failed")
            arguments = {"catalog_sha256": typed.CATALOG, "request_key": "ordinary-key-" + str(index),
                         "target_slot": "live"}
            payload = json.loads(wire(payload))
            if "result" in payload:
                payload["result"]["request_key"] = arguments["request_key"]
            if invalid_input:
                arguments["unexpected_authority"] = True
            request = wire({"jsonrpc": "2.0", "id": "ordinary-请求-" + str(index), "method": "tools/call",
                "params": {"name": "hia_slot_status", "arguments": arguments}})
            require(self.exchange(state, request, label) == 0xffffffeb,
                    "actual session did not produce a dispatch descriptor")
            require(word(self.View(state, self.C["SESSION_OUT"], 96), 32) == 16,
                    "actual session slot ordinal differs")
            state.write(request, self.C["REQUEST"])
            state.word(200, len(request))
            state.word(64, self.C["CACHE"])
            self.bind(state, "catalog_pin", self.C["CACHE"] + 4096, typed.CATALOG.encode())
            self.bind(state, "context", self.C["INITIAL"] + 16384,
                wire({"profile": {"catalog_sha256": typed.CATALOG}, "host": {}}))
            audit.bind(state, index + 1)
            state.word(0, 0)
            state.word(16, 3)
            bridge_calls, first = 0, len(self.rows)
            audit_id = None
            for _ in range(10000):
                owner, phase = word(state, 16), word(state)
                if owner == 2 and phase == 19:
                    break
                if owner == 4:
                    require(word(state, 528) == 20 and word(state, 512) == 3 and word(state, 520) == 4,
                            "ordinary dispatch selected a different business boundary")
                    bridge_calls += 1
                    require(bridge_calls == 1 and not invalid_input, "refused input reached business dispatch")
                    normalized_at, normalized_size = struct.unpack("<2Q", state.read(16, self.S["arguments"]))
                    require(json.loads(state.read(normalized_size, normalized_at)) == arguments,
                            "HIA admission changed the keyed original arguments")
                    raw = wire(payload)
                    state.write(raw, self.C["CHILD_OUT"])
                    for at, value in ((600, 0), (608, 0), (616, 0), (624, len(raw)), (0, 4), (16, 3), (8, 0)):
                        state.word(at, value)
                    continue
                names = {3: "dispatch", 5: "response", 9: "audit_transport"}
                require(owner in names, "unexpected ordinary owner: " + str(owner))
                result = self.call(names[owner], b"", plan, state, label + "-" + names[owner] + "-" + str(phase))
                if word(state, 456) == 1 and audit_id is None:
                    at, size = struct.unpack("<2Q", state.read(16, self.S["audit_id"]))
                    require(size == 64, "actual audit did not return a complete ticket")
                    audit_id = state.read(size, at).decode()
                    initial_records = audit.records(audit_id)
                    require(initial_records and all(x["record"]["state"] == "unknown" for x in initial_records),
                            "durable Unknown did not precede business dispatch")
                if result == 6:
                    continue
                if result == 1:
                    require(owner == 9, "fixture only exposes audit syscalls")
                    syscalls.invoke(plan, state)
                elif result == 5:
                    self.pure(state, plan, label)
                elif result == 4:
                    at, size, dst, capacity, scratch, work_size = struct.unpack("<6Q", plan.read(48))
                    rc = self.call("json", state.read(size, at), self.View(state, dst, capacity),
                        self.View(state, scratch, work_size), label + "-json")
                    state.word(8, rc)
                else:
                    raise ValueError("ordinary native owner returned unsupported action: " + str(result))
            else:
                raise ValueError("ordinary owner instruction budget exceeded")
            require(audit_id is not None and word(state, 456) == 0 and word(state, 2016) == 0,
                    "ordinary audit finish did not actually succeed")
            actual = state.read(word(state, 240), word(state, 232))
            at, size = struct.unpack("<2Q", state.read(16, self.S["response"]))
            require(actual == typed.expected_reply("ordinary-请求-" + str(index),
                    state.read(size, at), word(state, 280), bool(word(state, 272))),
                    "complete ordinary MCP reply bytes differ")
            reply = json.loads(actual)
            require(reply["id"] == "ordinary-请求-" + str(index), "ordinary reply identity changed")
            expected_error = invalid_input or "authority" in payload
            if expected_error:
                require("error" in reply and "result" not in reply, "invalid bytes escaped the typed route")
                require(reply["error"]["code"] == (-32602 if invalid_input else -32603),
                        "native refusal changed the independent protocol error code")
            else:
                require(reply["result"]["structuredContent"] == payload and
                        reply["result"]["content"][0]["text"] == wire(payload).decode(),
                        "ordinary typed payload differs from the complete native reply")
            records = audit.records(audit_id)
            expected_state = "unknown" if expected_error else "completed"
            require(records and all(x["record"]["tool_name"] == "hia_slot_status"
                    and x["record"]["state"] == expected_state for x in records),
                    "actual durable audit completion differs")
            (self.output / (label + ".json")).write_bytes(actual)
            return {"case": label, "reply": pin(actual), "audit_request_id": audit_id,
                "durable_records": records, "business_boundary_calls": bridge_calls,
                "full_RPC_wrapper_bytes_equal": True,
                "independent_expected_error_code": (-32602 if invalid_input else -32603) if expected_error else None,
                "invalid_input": invalid_input, "audit_state": expected_state,
                "actual_native_calls": len(self.rows) - first, "audit_syscalls": dict(syscalls.calls)}
        finally:
            plan.close()
            state.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize and sys.dont_write_bytecode,
            "native qualification requires nonoptimized execution without bytecode")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "ambient native selectors refused")
    runtime, hepta, bootstrap = [getattr(args, name).resolve(strict=True)
        for name in ("runtime", "hepta", "bootstrap")]
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(hepta))
    upstream = runtime / "authoring/public_hia_service_upstream/examples/hia_bootstrap"
    images, builds, audit = {}, {}, None
    report = {"status": "INCOMPLETE", "current_cold_qualified": False,
        "installed_worker_qualified": False, "ordinary_audit_composed": False,
        "default_route_enabled": False, "old_stack_removed": False,
        "controlled_business_response_fixture": True, "SQL_business_transactions_qualified": False}
    started = time.monotonic()
    own_source = Path(__file__).read_bytes()
    try:
        for role in ("dispatch", "response", "admission", "http_session"):
            images[role], builds[role] = typed.compile_flat(role, runtime /
                ("native/public_hia_slot_service_" + role + "_v1.hepta"), output / role, bootstrap)
        for role, basename in (("audit_transport", "mcp_service_audit_transport"),
                ("canonical", "mcp_canonical"), ("json", "mcp_service_json"), ("reply", "mcp_service_reply")):
            images[role], builds[role] = typed.compile_flat(role, upstream / (basename + ".hepta"),
                output / role, bootstrap)
        for role in AUDIT_ROLES:
            name = "audit_" + role
            images[name], builds[name] = typed.compile_flat(name, upstream /
                ("mcp_request_audit_" + role + ".hepta"), output / name, bootstrap)
        for role in ("sdk_request", "input_schema", "output_schema"):
            name = "sdk" if role == "sdk_request" else role
            images[name], builds[name] = typed.build_direct(name, runtime /
                ("native/public_hia_slot_service_" + role + "_v1.hepta"), output / name,
                owned=role != "sdk_request", output_bytes=8389120 if role == "input_schema" else 1 << 20)
        fixture = OrdinaryFixture(runtime, images, output)
        audit = Audit(fixture, output / "durable-audit")
        examples = fixture.examples.fixtures()
        cases = [fixture.run_case(audit, 0, examples[0]),
            fixture.run_case(audit, 1, {**examples[0], "authority": True}),
            fixture.run_case(audit, 2, examples[0], invalid_input=True)]
        audit.close()
        daemon_report = json.loads((output / "durable-audit/DAEMON.json").read_bytes())
        require(daemon_report["status"] == "EXIT" and daemon_report["exit_code"] == 0
                and os.waitstatus_to_exitcode(audit.wait_status) == 0, "native audit daemon did not exit cleanly")
        audit = None
        typed.recheck_build_sources(builds)
        fixture.recheck()
        require(Path(__file__).read_bytes() == own_source, "ordinary fixture source changed")
        report.update(status="ACTUAL_NATIVE_ORDINARY_AUDIT_TYPED_PASS", cases=cases,
            fixture_sources={**fixture.fixture_sources, str(Path(__file__).resolve()): pin(own_source)},
            ordinary_audit_composed=True, actual_parent_native_calls=len(fixture.rows),
            actual_audit_native_calls=sum(daemon_report["native_calls"].values()),
            actual_audit_daemon=daemon_report, observations=fixture.rows,
            audit_acknowledgements_synthesized=False, durable_unknown_precedes_business=True,
            compiler_profiles=["explicit-B3-development", "explicit-direct-development"])
    except BaseException:
        report["error"] = traceback.format_exc()
        raise
    finally:
        cleanup_errors = []
        if audit is not None:
            try:
                audit.close()
            except BaseException:
                cleanup_errors.append(traceback.format_exc())
        for image in images.values():
            try:
                image.close()
            except BaseException:
                cleanup_errors.append(traceback.format_exc())
        report.update(builds=builds, elapsed_seconds=time.monotonic() - started,
                      cleanup_errors=cleanup_errors)
        if cleanup_errors:
            report["status"] = "INCOMPLETE"
        save(output / "RESULT.json", report)
    require(not report["cleanup_errors"], "native fixture cleanup failed; see the complete receipt")
    print(json.dumps({key: report[key] for key in ("status", "actual_parent_native_calls",
        "actual_audit_native_calls", "ordinary_audit_composed", "current_cold_qualified")}), flush=True)


if __name__ == "__main__":
    main()
