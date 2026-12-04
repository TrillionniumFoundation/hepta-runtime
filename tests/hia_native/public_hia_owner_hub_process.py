#!/usr/bin/env python3
"""Run the actual persistent HIA hub against the complete native lease service.

This is a component transport/ownership qualification. The explicit Worker
fixture is deliberately unavailable; this file does not qualify Worker business.
"""
from __future__ import annotations
import argparse
import ctypes
import fcntl
import hashlib
import json
import mmap
import os
import selectors
import signal
import stat
import struct
import subprocess
import sys
import time
from pathlib import Path
sys.dont_write_bytecode = True
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
CAPABILITIES = {"experimental": {"relay_identity": {"marker": "capabilities-not-tool-arguments"}},
                "roots": {"listChanged": True}}
PENDING, CANCELLED = 0xFFFFFFDF, 0xFFFFFFF7
U64 = ctypes.c_uint64
PTR = ctypes.c_void_p


def need(value, message):
    if not value:
        raise AssertionError(message)


def qread(address, offset):
    return U64.from_address(address + offset).value


def qwrite(address, offset, value):
    U64.from_address(address + offset).value = value


def jsonline(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"


class Flat:
    def __init__(self, raw):
        self.raw = raw
        self.libc = ctypes.CDLL(None, use_errno=True)
        self.libc.mmap.argtypes = [PTR, U64, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
        self.libc.mmap.restype = PTR
        self.libc.munmap.argtypes = [PTR, U64]
        self.libc.munmap.restype = ctypes.c_int
        fd = os.memfd_create("hia-hub-mechanical-test", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            at = 0
            while at < len(raw):
                at += os.write(fd, raw[at:])
            fcntl.fcntl(fd, 1033, 15)
            need(fcntl.fcntl(fd, 1034) == 15, "Mechanical code was not fully sealed.")
            self.address = self.libc.mmap(None, len(raw), mmap.PROT_READ | mmap.PROT_EXEC, mmap.MAP_PRIVATE, fd, 0)
            need(self.address not in (None, PTR(-1).value), "Cannot map the sealed mechanical boundary.")
        finally:
            os.close(fd)

    def function(self, offset, *arguments):
        return ctypes.CFUNCTYPE(ctypes.c_int64, *arguments)(self.address + offset)

    def close(self):
        need(self.libc.munmap(self.address, len(self.raw)) == 0, "Mechanical mapping release failed.")


def line_read(process, timeout):
    reader = selectors.DefaultSelector()
    reader.register(process.stdout, selectors.EVENT_READ)
    deadline = time.monotonic() + timeout
    raw = bytearray()
    try:
        while time.monotonic() < deadline:
            if not reader.select(max(0, deadline - time.monotonic())):
                break
            byte = os.read(process.stdout.fileno(), 1)
            if not byte:
                break
            raw += byte
            if byte == b"\n":
                return bytes(raw)
    finally:
        reader.close()
    raise AssertionError(("Complete service response was not observed.", process.poll(), bytes(raw)))


def hold_locks(state):
    state.mkdir(mode=0o700, parents=True, exist_ok=False)
    state.chmod(0o700)
    result = []
    for name in ("controller.owner.lock", "controller.lock"):
        fd = os.open(state / name, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result.append(fd)
    return result


def assert_held(state):
    for name in ("controller.owner.lock", "controller.lock"):
        fd = os.open(state / name, os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                continue
            raise AssertionError(("A live parent lock was released.", name))
        finally:
            os.close(fd)


def baseline(service, controller, controller_pin, configuration, output):
    cfg = dict(configuration)
    cfg["state_dir"] = str(output / "baseline-state")
    raw = json.dumps(cfg, sort_keys=True, separators=(",", ":")).encode()
    path = output / "baseline-config.json"
    path.write_bytes(raw)
    path.chmod(0o600)
    stderr_path = output / "baseline.stderr"
    with stderr_path.open("xb") as stderr:
        child = subprocess.Popen([str(service), str(path), SHA(raw), str(controller), controller_pin],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr, env={"PATH": ""})
        lines = []
        try:
            child.stdin.write(jsonline({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                       "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                                                  "clientInfo": {"name": "hepta-runtime", "version": "1"}}}))
            child.stdin.flush()
            lines.append(line_read(child, 20))
            child.stdin.write(jsonline({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            child.stdin.flush()
            answers = {}
            cases = [(name, version) for version in (2, 3) for name in TOOLS]
            for index, (name, version) in enumerate(cases, 2):
                child.stdin.write(jsonline({"jsonrpc": "2.0", "id": index, "method": "tools/call",
                                           "params": {"name": name, "arguments": {"unexpected_fixture_field": []},
                                                      "_meta": {"io.modelcontextprotocol/protocolVersion":
                                                                "2026-07-28" if version == 3 else "2025-11-25",
                                                                "io.modelcontextprotocol/clientCapabilities": CAPABILITIES}}}))
                child.stdin.flush()
                value = line_read(child, 20)
                lines.append(value)
                decoded = json.loads(value)
                need(decoded["id"] == index, "Direct service request id changed.")
                key = "error" if "error" in decoded else "result"
                answers[(name, version)] = (key, decoded[key])
            child.stdin.close()
            child.wait(timeout=20)
            need(child.returncode == 0, "Direct complete service did not exit cleanly.")
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=10)
    (output / "baseline.stdout").write_bytes(b"".join(lines))
    need(stderr_path.read_bytes() == b"", "Direct complete service diagnostics differ.")
    return answers


def run(args):
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    runtime = args.runtime.resolve(strict=True)
    service = args.service.resolve(strict=True)
    controller = args.controller.resolve(strict=True)
    raw_service = service.read_bytes()
    controller_pin = SHA(controller.read_bytes())
    original_config = json.loads(args.configuration.read_bytes())
    evidence = {"service": PIN(raw_service), "controller": PIN(controller.read_bytes()),
                "mechanical_source": PIN((runtime / "asm/public_hia_owner_hub.S").read_bytes())}
    expected = baseline(service, controller, controller_pin, original_config, output)
    sys.path.insert(0, str(runtime / "scripts"))
    from hia_native_loader import NativeModule
    modules = {}
    for name, path in (("policy", args.policy), ("json", args.json), ("sha", args.sha)):
        raw = path.read_bytes()
        modules[name] = NativeModule(path, manifest_sha256=SHA(raw))
        evidence[name] = {"manifest": PIN(raw), "source": PIN(modules[name].source_path.read_bytes()),
                          "image_sha256": modules[name].metadata["image_sha256"]}
    obj, flatpath = output / "hub.o", output / "hub.flat"
    subprocess.run(["as", "--64", str(runtime / "asm/public_hia_owner_hub.S"), "-o", str(obj)], check=True, capture_output=True)
    relocations = subprocess.check_output(["objdump", "-r", str(obj)])
    need(b"R_X86_64" not in relocations, "Hub has unresolved relocations.")
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", str(obj), str(flatpath)], check=True, capture_output=True)
    symbols = {name: int(address, 16) for address, kind, name in
               (line.split() for line in subprocess.check_output(["nm", "-n", str(obj)], text=True).splitlines())}
    machine = Flat(flatpath.read_bytes())
    create = machine.function(symbols["runtime_hia_hub_create"], PTR, U64)
    start = machine.function(symbols["runtime_hia_request_start"], PTR, PTR, PTR, U64)
    poll = machine.function(symbols["runtime_hia_request_poll"], PTR)
    drop = machine.function(symbols["runtime_hia_request_drop"], PTR)
    reset = machine.function(symbols["runtime_hia_request_reset"], PTR)
    shutdown = machine.function(symbols["runtime_hia_hub_shutdown"], PTR)
    destroy = machine.function(symbols["runtime_hia_hub_destroy"], PTR)
    evidence["mechanical_flat"] = PIN(machine.raw)
    state = output / "runtime-state"
    locks = hold_locks(state)
    config = dict(original_config)
    config["state_dir"] = str(state)
    captured = json.dumps(config, sort_keys=True, separators=(",", ":")).encode()
    cfgpath = output / "captured-configuration.json"
    cfgpath.write_bytes(captured)
    cfgpath.chmod(0o600)
    environment_bytes = ctypes.create_string_buffer(b"PATH=")
    env = (PTR * 2)(ctypes.addressof(environment_bytes), None)
    service_bytes = ctypes.create_string_buffer(raw_service)
    manifest_bytes = ctypes.create_string_buffer(str(controller).encode())
    manifest_pin = ctypes.create_string_buffer(controller_pin.encode())
    descriptor = (U64 * 12)(int.from_bytes(b"HHUBCF01", "little"), ctypes.addressof(service_bytes), len(raw_service),
                            modules["policy"]._address, modules["json"]._address, modules["sha"]._address,
                            ctypes.addressof(env), ctypes.addressof(manifest_bytes), len(str(controller).encode()),
                            ctypes.addressof(manifest_pin), 64, 0)
    ctx = create(descriptor, 96)
    need(ctx > 0, ("Cannot create the actual persistent native hub.", ctx))
    policy_state = qread(ctx, 8)
    futures = []
    observations = []
    child_pid = None

    def request(name, arguments, version=2, capabilities=CAPABILITIES):
        args_raw = json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode()
        caps_raw = b"" if capabilities is None else json.dumps(capabilities, sort_keys=True, separators=(",", ":")).encode()
        name_raw = name.encode()
        public = struct.pack("<6Q", int.from_bytes(b"HRLYRQ01", "little"), version, len(args_raw), int(capabilities is not None),
                             len(caps_raw), len(name_raw)) + args_raw + caps_raw + name_raw
        state_raw = str(state).encode()
        wire = struct.pack("<12Q", int.from_bytes(b"HRLYHQ01", "little"), 1, len(public), len(captured), len(state_raw),
                           locks[0], locks[1], 1, 0, 0, 0, 0) + public + captured + state_raw
        source = ctypes.create_string_buffer(wire)
        future = ctypes.create_string_buffer(4096)
        address = ctypes.addressof(future)
        qwrite(address, 456, 0x10201020)
        value = start(address, ctx, source, len(wire))
        need(value == 0, ("Native hub start failed.", name, value,
                          {"phase": qread(policy_state, 0), "result": qread(policy_state, 8),
                           "state": qread(policy_state, 32824), "token": qread(policy_state, 32784)}))
        record = {"name": name, "version": version, "wire": wire, "source": source, "future": future,
                  "address": address, "token": qread(address, 240),
                  "arguments": arguments, "capabilities": capabilities}
        futures.append(record)
        return record

    def settle(record, cancelling=False, timeout=30):
        address = record["address"]
        deadline = time.monotonic() + timeout
        while qread(address, 8) == 1:
            value = (drop if cancelling else poll)(address)
            need(value in (0, 1), ("Mechanical owned future failed.", record["name"], value,
                                   qread(policy_state, 0), qread(policy_state, 8)))
            need(ctypes.string_at(record["source"], len(record["wire"])) == record["wire"],
                 "Immutable request bytes changed.")
            if value == 0:
                break
            need(time.monotonic() < deadline, ("Owned future did not terminate.", record["name"],
                                              qread(policy_state, 0), qread(policy_state, 8)))
            time.sleep(0.001)
        need(qread(address, 8) == 2, "Owned future has no observed terminal.")
        code, size = qread(address, 464), qread(address, 448)
        if cancelling:
            need((code, size) == (CANCELLED, 0), ("Native cancellation differs.", code, size))
            return None
        need(code == 64 and size >= 64, ("Native response is not complete.", code, size,
                                        qread(policy_state, 0), qread(policy_state, 8)))
        packet = ctypes.string_at(qread(address, 224), size)
        header = struct.unpack("<8Q", packet[:64])
        need(header[0] == int.from_bytes(b"HRTCRS01", "little") and header[1] in (0, 1) and header[2] in (0, 1)
             and header[3] == record["version"] - 1 and header[4] == 64 and header[5] == size - 64
             and header[6:] == (0, 0), "Complete constructor header differs.")
        decoded = json.loads(packet[64:])
        # The HIA state still holds the complete last written tools/call line.
        # This directly checks the real request segments, not just rejection text.
        wire_area = ctypes.string_at(policy_state + (34 << 20), 4096)
        line = wire_area[:wire_area.index(b"\n") + 1]
        emitted = json.loads(line)
        need(emitted["id"] == record["token"] and emitted["params"]["name"] == record["name"],
             "The observed service write belongs to a different request.")
        need(emitted["params"]["arguments"] == record["arguments"], "Canonical arguments were replaced by capabilities.")
        if record["capabilities"] is None:
            need("_meta" not in emitted["params"], "Absent capabilities were invented for a legacy call.")
        else:
            meta = emitted["params"]["_meta"]
            need(meta["io.modelcontextprotocol/clientCapabilities"] == record["capabilities"],
                 "Original client capabilities were lost.")
            need(meta["io.modelcontextprotocol/protocolVersion"] ==
                 ("2026-07-28" if record["version"] == 3 else "2025-11-25"), "Constructor policy changed.")
        key = "error" if header[1] else "result"
        if key == "result":
            need(header[2] == int(decoded["isError"]), "CallToolResult isError was not preserved.")
        observations.append({"tool": record["name"], "version": record["version"],
                             "token": record["token"], "raw_return": code, "packet": PIN(packet),
                             "envelope": key, "payload": decoded, "emitted_call": emitted})
        return key, decoded

    try:
        assert_held(state)
        # The first start writes initialize; no tools/call is dispatched yet.
        normal = [request(TOOLS[0], {"unexpected_fixture_field": []})]
        queued = request(TOOLS[0], {"unexpected_fixture_field": []})
        queued_row = next((36864 + i * 128 for i in range(32)
                           if qread(policy_state, 36864 + i * 128) == queued["token"]), None)
        need(queued_row is not None and qread(policy_state, queued_row + 8) == 1,
             "The queued cancellation fixture was already dispatched.")
        settle(queued, cancelling=True)
        # All eleven exact declared names are submitted to the same real owner.
        for name in TOOLS[1:]:
            normal.append(request(name, {"unexpected_fixture_field": []}))
        for name in TOOLS:
            normal.append(request(name, {"unexpected_fixture_field": []}, version=3))
        for record in normal:
            actual = settle(record)
            need(actual == expected[(record["name"], record["version"])],
                 ("Complete native service result changed.", record["name"], record["version"], actual,
                  expected[(record["name"], record["version"])]))
            pid = qread(policy_state, 40)
            need(pid > 0 and qread(policy_state, 48) == 1, "Service lifetime ended between requests.")
            if child_pid is None:
                child_pid = pid
            need(pid == child_pid, "A second service process replaced the original owner.")
            os.kill(pid, 0)
            assert_held(state)
        # The source path is no longer authority once the original bytes were captured.
        cfgpath.write_bytes(b'{"state_dir":"changed-after-capture"}')
        record = request("hia_describe", {"unexpected_fixture_field": []})
        need(settle(record) == expected[("hia_describe", 2)], "The original captured configuration was reread.")
        need(qread(policy_state, 40) == child_pid, "Successor request restarted the service.")
        # Request destructor waits for the same sent id's terminal; the real
        # service may race to a normal result or its reaped-worker -32800 error.
        active = request("hia_describe", {})
        deadline = time.monotonic() + 10
        while True:
            token = qread(active["address"], 240)
            row = next((36864 + i * 128 for i in range(32)
                        if qread(policy_state, 36864 + i * 128) == token), None)
            need(row is not None, "Active cancellation token was lost.")
            if qread(policy_state, row + 8) >= 3:
                break
            need(poll(active["address"]) in (0, 1), "Cannot advance the actual sent request.")
            need(time.monotonic() < deadline, "Request did not reach the real service.")
            time.sleep(0.001)
        settle(active, cancelling=True)
        assert_held(state)
        successor = request("hia_describe", {"unexpected_fixture_field": []})
        need(settle(successor) == expected[("hia_describe", 2)], "A cancelled request damaged its successor.")
        need(qread(policy_state, 40) == child_pid, "Cancellation replaced the live service.")
        absent_caps = request("hia_describe", {"unexpected_fixture_field": []}, capabilities=None)
        need(settle(absent_caps) == expected[("hia_describe", 2)], "Absent legacy capabilities changed tool arguments.")
        for record in futures:
            need(reset(record["address"]) == 0, "A terminal future retained its output mapping.")
        deadline = time.monotonic() + 20
        while True:
            value = shutdown(ctx)
            need(value in (0, 1), ("Owned shutdown failed.", value, qread(policy_state, 0), qread(policy_state, 8)))
            if value == 0:
                break
            need(time.monotonic() < deadline, "Owned service did not reap after EOF.")
        need(qread(policy_state, 48) == 0 and qread(policy_state, 32824) == 6, "Original service reap was not observed.")
        try:
            os.kill(child_pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("The original service pid remains live after its terminal.")
        assert_held(state)
        need(destroy(ctx) == 0, "Owned hub mapping release failed.")
        ctx = 0
        report = {"schema": "hepta.runtime.public-hia-owner.persistent-process-controls.v1",
                  "status": "PASS", "evidence": evidence, "full_service_comparisons": len(observations),
                  "original_child_pid": child_pid, "one_persistent_service": True,
                  "complete_result_objects_preserved": True, "parent_locks_held_after_child_reap": True,
                  "canonical_arguments_and_capabilities_kept_distinct": True,
                  "legacy_and_modern_constructor_policies": True,
                  "cancelled_queued_and_sent_requests": True, "successor_after_cancel": True,
                  "configuration_not_reread": True, "observations": observations,
                  "actual_worker_business_qualified": False,
                  "scope": "real complete native service; unavailable explicit Worker fixture"}
        (output / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
        print(json.dumps({key: report[key] for key in ("status", "full_service_comparisons", "one_persistent_service",
                                                       "actual_worker_business_qualified")}), flush=True)
    finally:
        if ctx:
            # Preserve the actual last buffers on every failed attempt.
            raw_wire = ctypes.string_at(policy_state + (34 << 20), 8192)
            raw_response = ctypes.string_at(policy_state + (68 << 20), min(qread(policy_state, 200), 9 << 20))
            (output / "failure-wire.bin").write_bytes(raw_wire)
            (output / "failure-response.bin").write_bytes(raw_response)
            (output / "failure-state.json").write_text(json.dumps({str(offset): qread(policy_state, offset)
                for offset in (*range(0, 352, 8), *range(32768, 32936, 8))}, sort_keys=True, indent=2) + "\n")
            pid = qread(policy_state, 40)
            if qread(policy_state, 48) == 1 and pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)
                except ProcessLookupError:
                    pass
                except ChildProcessError:
                    pass
        for fd in locks:
            os.close(fd)
        for module in modules.values():
            module.close()
        machine.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "service", "controller", "configuration", "policy", "json", "sha", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    run(parser.parse_args())


if __name__ == "__main__":
    main()
