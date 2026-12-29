#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run the ordinary dispatch typed-output continuation with real HIA owners.

The stateful owners are freshly compiled by an explicit development B3. The
complete recursive/large pure owners use the direct development backend. A HIA
wrapper owns their original large scratch buffers; the borrowed-byte ABI stays
at its original 1 MiB bound. No source function or schema predicate is removed.
This finite fixture does not qualify the current cold or installed worker gates.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import sys
import time
import types

CATALOG = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
MASK = (1 << 64) - 1


def require(value, message):
    if not value:
        raise ValueError(message)


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def wire(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode()


def expected_reply(identifier, payload, kind, modern):
    prefix = b'{"jsonrpc":"2.0","id":' + wire(identifier)
    if kind == 3:
        return prefix + b',"error":' + payload + b'}\n'
    require(kind == 2, "fixture oracle only covers tool or RPC-error responses")
    value = json.loads(payload)
    error = value["status"] in ("rejected", "unknown")
    result = (prefix + b',"result":{"content":[{"type":"text","text":' + wire(payload.decode())
        + b'}],"isError":' + (b"true" if error else b"false") + b',"structuredContent":' + payload)
    if modern:
        result += b',"resultType":"complete","_meta":{"io.modelcontextprotocol/serverInfo":{"name":"hepta-hia","version":"1"}}'
    return result + b'}}\n'


def imported(name, path):
    raw = path.read_bytes()
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)
    require(path.read_bytes() == raw, "fixture source changed during loading")
    return module


def save(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def recheck_build_sources(builds):
    for role, receipt in builds.items():
        expected = receipt.get("original_source", receipt.get("source"))
        require(pin(Path(receipt["source_path"]).read_bytes()) == expected,
                "complete compiled source changed: " + role)


class FlatImage:
    def __init__(self, path):
        self.raw = path.read_bytes()
        self.mapping = mmap.mmap(-1, len(self.raw), prot=mmap.PROT_READ | mmap.PROT_WRITE)
        self.mapping.write(self.raw)
        self.address = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int)
        require(libc.mprotect(self.address, len(self.raw), mmap.PROT_READ | mmap.PROT_EXEC) == 0,
                "native image RX protection failed")
        self.entry = ctypes.CFUNCTYPE(ctypes.c_uint64,
            *([ctypes.c_void_p, ctypes.c_uint64] * 3))(self.address)

    def call(self, source, out, work):
        before = bytes(source)
        incoming = ctypes.create_string_buffer(before)
        result = self.entry(incoming, len(before), out.address, out.size, work.address, work.size)
        require(result <= 0xffffffff and incoming.raw[:len(before)] == before,
                "native return or immutable source differs")
        return result

    def close(self):
        self.entry = None
        self.mapping.close()


def owned_pure_source(raw, output_bytes, workspace_bytes):
    """Append a verified owner wrapper without changing any original function."""
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    original = assemble_program(raw).as_dict()
    name = "f" + str(len(original["functions"]))
    require([fn["name"] for fn in original["functions"]] ==
            ["f" + str(i) for i in range(len(original["functions"]))],
            "pure source function order differs")
    wrapper = f'''fn {name}(v0:readbuf,v1:mutbuf,v2:readbuf) -> (u32) effects(alloc,read,write,trap) entry(b0)
block b0(v0:readbuf,v1:mutbuf,v2:readbuf)
  v3:usize = const() {{"value":{workspace_bytes}}}
  v4:buffer = buffer.new(v3)
  v5:mutbuf = borrow.mut(v4)
  v6:usize = const() {{"value":72}}
  _ = buffer.copy(v5,v2,v6)
  v7:usize = const() {{"value":{output_bytes}}}
  v8:buffer = buffer.new(v7)
  v9:mutbuf = borrow.mut(v8)
  v10:u32 = call(v0,v9,v5) {{"function":"f0"}}
  _ = loan.end(v5)
  _ = owner.drop(v4)
  _ = loan.end(v9)
  v11:readbuf = borrow.read(v8)
  v12:usize = int.cast(v10) {{"mode":"wrap"}}
  v13:usize = buffer.len(v1)
  v14:bool = compare.le(v12,v13)
  v15:bool = compare.le(v12,v7)
  v16:bool = bool.and(v14,v15)
  branch v16 b1(v1,v8,v11,v10,v12) b2(v8,v11,v10)
block b1(v17:mutbuf,v18:buffer,v19:readbuf,v20:u32,v21:usize)
  _ = buffer.copy(v17,v19,v21)
  _ = loan.end(v19)
  _ = owner.drop(v18)
  ret(v20)
block b2(v22:buffer,v23:readbuf,v24:u32)
  _ = loan.end(v23)
  _ = owner.drop(v22)
  ret(v24)
end
'''
    derived = raw.rstrip() + b"\n" + wrapper.encode()
    parsed = assemble_program(derived)
    restored = parsed.as_dict()
    restored["functions"].pop()
    require(render_assembly(restored).encode() == render_assembly(original).encode(),
            "complete pure source inverse differs")
    return derived, parsed, name


class DirectPureImage:
    """Native pure entry; only its scratch allocation is owned by the wrapper."""
    def __init__(self, path, entry, *, owned):
        self.library = ctypes.CDLL(str(path))
        self.entry = getattr(self.library, entry)
        self.entry.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.entry.restype = ctypes.c_uint64
        self.owned = owned

    def call(self, source, out, work):
        incoming = ctypes.create_string_buffer(source)
        if self.owned:
            require(work.size >= 72, "native schema control header is incomplete")
            header = ctypes.create_string_buffer(work.read(72))
            address, extent = ctypes.addressof(header), 72
        else:
            address, extent = work.address, work.size
        require(len(source) <= 1 << 20 and out.size <= 1 << 20 and extent <= 1 << 20,
                "direct development borrowed-byte extent differs")
        result = self.entry(incoming, len(source), out.address, out.size, address, extent)
        require(result <= 0xffffffff and incoming.raw[:len(source)] == source,
                "development native ABI or source custody failed")
        return result

    def close(self):
        self.entry = None


def build_direct(role, source, area, *, owned=False, output_bytes=1 << 20,
                 workspace_bytes=32 << 20):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    area.mkdir(mode=0o700)
    raw = source.read_bytes()
    if owned:
        derived, checked, entry = owned_pure_source(raw, output_bytes, workspace_bytes)
    else:
        derived, checked, entry = raw, assemble_program(raw), "f0"
    (area / "source.hepta").write_bytes(derived)
    machine = emit_program_machine(checked, foreign_buffer_exports=((entry, 1 << 20),))
    target = area / "native.so"
    receipt = compile_program_machine(machine, program=checked, output=target, linker="ld")
    require(source.read_bytes() == raw, "complete pure source changed during compilation")
    receipt.update(original_source=pin(raw), source_path=str(source), complete_original_functions_unchanged=True,
        owned_scratch_wrapper=owned, owned_output_bytes=output_bytes if owned else None,
        owned_workspace_bytes=workspace_bytes if owned else None,
        borrowed_byte_extent=1 << 20, current_cold_qualified=False,
        compiler_profile="explicit-direct-development")
    save(area / "BUILD.json", receipt)
    print("DIRECT_NATIVE_IMAGE", role, flush=True)
    return DirectPureImage(target, entry, owned=owned), receipt


def compile_flat(role, source, area, bootstrap):
    from tools import qualify_hia_selfhost as compiler
    area.mkdir(mode=0o700)
    raw = source.read_bytes()
    image, receipt = compiler.compile_stage(area, "native", bootstrap / "B3.image.bin", raw)
    require(source.read_bytes() == raw, "complete stateful source changed during compilation")
    receipt.update(source=pin(raw), source_path=str(source), current_cold_qualified=False)
    print("B3_NATIVE_IMAGE", role, flush=True)
    return FlatImage(image), receipt


class Fixture:
    def __init__(self, runtime, images, output):
        helper = runtime / "authoring/public_hia_slot_status_v1"
        self.fixture_sources = {str(path): pin(path.read_bytes()) for path in (
            Path(__file__).resolve(), helper / "qualify_service_routing.py", helper / "qualify_output_schema.py",
            runtime / "authoring/public_hia_service_upstream/tools/generate_hia_mcp_service_owner_common.py")}
        self.routing = imported("slot_typed_buffers", helper / "qualify_service_routing.py")
        self.common = imported("slot_typed_constants", runtime /
            "authoring/public_hia_service_upstream/tools/generate_hia_mcp_service_owner_common.py")
        self.examples = imported("slot_typed_examples", helper / "qualify_output_schema.py")
        self.C, self.S = self.common.C, self.common.SLOT
        self.Buffer, self.View = self.routing.Buffer, self.routing.View
        self.images, self.output, self.rows = images, output, []

    def recheck(self):
        for path, expected in self.fixture_sources.items():
            require(pin(Path(path).read_bytes()) == expected, "loaded fixture source changed")

    def call(self, role, source, out, work, label):
        result = self.images[role].call(source, out, work)
        self.rows.append({"case": label, "role": role, "return_word": result,
            "source": pin(source), "output_capacity": out.size, "workspace_bytes": work.size})
        return result

    def bind(self, work, name, at, raw):
        work.write(raw, at)
        work.word(self.S[name], at)
        work.word(self.S[name] + 8, len(raw))

    def pure(self, work, plan, label):
        role, at, size, dst, capacity, scratch, work_size = struct.unpack("<7Q", plan.read(56))
        names = {self.C["P_OUTPUT_SCHEMA"]: "output_schema", self.C["P_REPLY"]: "reply"}
        require(role in names, "unexpected pure continuation")
        source = work.read(size, at)
        if names[role] == "output_schema":
            require(capacity == 1048576 and work_size == 33554432,
                    "ordinary output-schema extents changed")
        result = self.call(names[role], source, self.View(work, dst, capacity),
                           self.View(work, scratch, work_size), label)
        work.word(8, result)
        return result

    def run(self):
        cases = []
        examples = self.examples.fixtures()
        for index, (label, value, accepted) in enumerate((
            ("completed-absent", examples[0], True),
            ("completed-present", examples[1], True),
            ("accepted", examples[3], True),
            ("rejected", examples[4], True),
            ("unknown", examples[5], True),
            ("extra-authority", {**examples[0], "authority": True}, False),
            ("wrong-slot", {**examples[0], "result": {**examples[0]["result"], "target_slot": 3}}, False),
        )):
            work, plan = self.Buffer(self.C["STATE_BYTES"]), self.Buffer(128)
            try:
                source = wire(value)
                work.word(0, 5)
                work.word(8, len(source))
                work.word(264, 16)
                work.word(272, index % 2)
                work.write(source, self.C["PURE_OUTPUT"])
                self.bind(work, "catalog_pin", self.C["CACHE"], CATALOG.encode())
                self.bind(work, "request_id", self.C["CACHE"] + 128, wire("typed-请求-" + str(index)))
                rc = self.call("dispatch", b"", plan, work, label + "-dispatch")
                require(rc == 5 and work.read(8) == struct.pack("<Q", 8),
                        "slot dispatch bypassed native output-schema continuation")
                require(work.read(8, self.C["PURE_WORK"]) == struct.pack("<Q", 12),
                        "slot output-schema ordinal differs")
                schema = self.pure(work, plan, label + "-schema")
                require((schema == 0) == accepted, "complete native output-schema decision differs")
                rc = self.call("dispatch", b"", plan, work, label + "-resume")
                require(rc == 6 and work.read(8, 16) == struct.pack("<Q", 5),
                        "typed dispatch did not enter the ordinary response owner")
                if accepted:
                    require(work.read(len(source), self.C["PURE_OUTPUT"]) == source,
                            "typed dispatch changed complete business response bytes")
                else:
                    at, size = struct.unpack("<2Q", work.read(16, self.S["response"]))
                    failure = json.loads(work.read(size, at))
                    require(failure["code"] == -32603 and work.read(8, 280) == struct.pack("<Q", 3),
                            "invalid typed output became a successful business result")
                at, size = struct.unpack("<2Q", work.read(16, self.S["response"]))
                response_payload = work.read(size, at)
                # This finite boundary test deliberately has no active audit
                # ticket. The separate ordinary audit fixture owns that gate.
                rc = self.call("response", b"", plan, work, label + "-response")
                require(rc == 5, "ordinary response did not request the HIA reply owner")
                reply = self.pure(work, plan, label + "-reply")
                require(0 < reply <= 8389120, "native typed MCP reply failed")
                actual = work.read(reply, self.C["SESSION_OUT"])
                require(actual == expected_reply("typed-请求-" + str(index), response_payload,
                        2 if accepted else 3, bool(index % 2)),
                        "complete native MCP reply bytes differ")
                decoded = json.loads(actual)
                require(decoded["id"] == "typed-请求-" + str(index), "reply identity changed")
                if accepted:
                    require(decoded["result"]["structuredContent"] == value,
                            "complete structured native response differs")
                    require(decoded["result"]["content"][0]["text"] == source.decode(),
                            "native text payload differs from typed payload")
                else:
                    require("error" in decoded and "result" not in decoded,
                            "invalid typed output escaped as a tool result")
                (self.output / (label + ".json")).write_bytes(actual)
                cases.append({"case": label, "schema_accepted": accepted, "reply": pin(actual),
                              "full_RPC_wrapper_bytes_equal": True,
                              "independent_expected_error_code": None if accepted else -32603})
            finally:
                plan.close()
                work.close()
        # Existing service ordinals retain the exact direct response transition.
        for ordinal in range(1, 16):
            work, plan = self.Buffer(self.C["STATE_BYTES"]), self.Buffer(128)
            try:
                work.word(0, 5)
                work.word(8, 2)
                work.word(264, ordinal)
                work.write(b"{}", self.C["PURE_OUTPUT"])
                require(self.call("dispatch", b"", plan, work, "old-ordinal-" + str(ordinal)) == 6,
                        "retained ordinal entered the new slot-only schema path")
                require(struct.unpack("<2Q", work.read(16, 16))[0] == 5,
                        "retained ordinal response owner changed")
            finally:
                plan.close()
                work.close()
        return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize and sys.dont_write_bytecode,
            "native qualification requires nonoptimized execution without bytecode")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ),
            "ambient HIA selections are not part of the development profile")
    runtime, hepta, bootstrap = [getattr(args, name).resolve(strict=True)
                                for name in ("runtime", "hepta", "bootstrap")]
    output = args.output.resolve()
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    sys.path.insert(0, str(hepta))
    images, receipts = {}, {}
    report = {"status": "INCOMPLETE", "current_cold_qualified": False,
        "installed_worker_qualified": False, "ordinary_audit_composed": False,
        "default_route_enabled": False, "old_stack_removed": False}
    started = time.monotonic()
    try:
        for role in ("dispatch", "response"):
            source = runtime / ("native/public_hia_slot_service_" + role + "_v1.hepta")
            images[role], receipts[role] = compile_flat(role, source, output / role, bootstrap)
        images["reply"], receipts["reply"] = compile_flat("reply", runtime /
            "authoring/public_hia_service_upstream/examples/hia_bootstrap/mcp_service_reply.hepta",
            output / "reply", bootstrap)
        images["output_schema"], receipts["output_schema"] = build_direct("output_schema", runtime /
            "native/public_hia_slot_service_output_schema_v1.hepta", output / "output_schema", owned=True)
        fixture = Fixture(runtime, images, output)
        cases = fixture.run()
        recheck_build_sources(receipts)
        fixture.recheck()
        report.update(status="ACTUAL_NATIVE_TYPED_DISPATCH_PASS", cases=cases,
            fixture_sources=fixture.fixture_sources,
            actual_native_calls=len(fixture.rows), observations=fixture.rows,
            previous_service_ordinals_preserved=list(range(1, 16)),
            ordinary_dispatch_output_schema_composed=True, complete_typed_payloads_compared=True,
            compiler_profiles=["explicit-B3-development", "explicit-direct-development"])
    finally:
        report.update(builds=receipts, elapsed_seconds=time.monotonic() - started)
        save(output / "RESULT.json", report)
        for image in images.values():
            image.close()
    print(json.dumps({key: report[key] for key in
        ("status", "actual_native_calls", "ordinary_audit_composed", "current_cold_qualified")}), flush=True)


if __name__ == "__main__":
    main()
