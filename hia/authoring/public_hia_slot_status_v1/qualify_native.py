#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compile and execute additive slot transport HIA with synthetic service captures.

The actual result parser and gateway continuations execute natively. Captured
service responses are controlled transport inputs, not installed-worker or
slot-ledger business evidence. No default route is enabled by this gate.
"""
from __future__ import annotations
import argparse
import ast
import copy
import ctypes
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import sys
import time
import types

INVALID, CALL, DELIVERY = 0xffffffff, 0xfffffff0, 0xffffffcd
COMPILER_SHA = "515c38463d19e40c88f136b70386902d5dfc9b6cc7ca8ddd2f18bee7a702aa3a"
LOADER_PATH = "authoring/public_process_wait_v1/diagnose_native.py"
LOADER_PIN = {"bytes": 28217, "sha256": "c9fdb41614b566f3b99fd832da61ec28c9e87fdb5673223ee9921a7fed14b56f"}
RESULT_PIN = {"bytes": 117108, "sha256": "9e3336a0d668fdd00884fca66099eef940a28c0ed501adff7fed2385d61346c8"}
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt",
         "hia_rollback", "hia_slot_status")
SELECTOR = """def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o)<16 or length(w)<320 or length(s)>64:
        return 4294967295
    fill_range(w,0,320,0)
    copy_range(w,s,256,0,length(s))
    kind=tool_kind(w,256,length(s))
    put(w,112,kind)
    put(o,0,kind)
    put(o,8,binary_request_magic(w))
    return 16
"""
CONTINUATION = """def entry(s:readbuf,o:mutbuf,w:mutbuf) -> u32:
    if length(o)<4096 or length(w)<65536 or length(s)>2048:
        return 4294967295
    fill_range(w,0,65536,0)
    put(w,112,46)
    put(w,384,12288)
    put(w,544,8192)
    put(w,552,4096)
    put(w,560,32+length(s))
    put(w,8192,3616443630972258888)
    put(w,8200,0)
    put(w,8208,length(s))
    put(w,8216,0)
    copy_range(w,s,8224,0,length(s))
    return after_value(s,o,w,32,32+length(s))
"""


def require(ok, message):
    if not ok:
        raise ValueError(message)


def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def words(*values):
    return struct.pack("<" + "Q" * len(values), *values)


def word(raw, offset):
    return struct.unpack_from("<Q", raw, offset)[0]


def imported(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def private_entry(api, support, source, aliases, policy, module):
    before = api[3](source).as_dict()
    raw, _, proof = support.compile_delta(api, source, aliases, policy, {}, module)
    after = api[3](raw).as_dict()
    inverse = copy.deepcopy(after)
    inverse["module"] = before["module"]
    inverse["functions"][0] = before["functions"][0]
    require(inverse == before, "private native entry changed a non-entry function")
    proof.update(only_entry_changed=True, whole_predecessor_source_inverse_exact=True)
    return raw, proof


def admitted_loader(runtime, output):
    raw = (runtime / LOADER_PATH).read_bytes()
    require(identity(raw) == LOADER_PIN, "complete diagnostic loader source differs")
    old = b"COMPILER_SHA = 'cb47c1688d72db1fa8ea6867629125a7a2332ae7af3a3135904175c891c4fc03'"
    new = ("COMPILER_SHA = '" + COMPILER_SHA + "'").encode()
    require(raw.count(old) == 1 and new not in raw, "diagnostic compiler pin anchor differs")
    derived = raw.replace(old, new, 1)
    require(derived.replace(new, old, 1) == raw, "diagnostic loader inverse differs")
    guards = lambda source: [ast.dump(node) for node in ast.walk(ast.parse(source))
                             if isinstance(node, (ast.Assert, ast.Raise))]
    require(guards(derived) == guards(raw), "diagnostic loader guards changed")
    (output / "diagnostic_loader.py").write_bytes(derived)
    proof = {"schema": "hepta.runtime.slot-native-loader-derivation.v1",
             "predecessor": LOADER_PIN, "source": identity(derived),
             "compiler_pin_change_only": True, "all_assert_and_raise_guards_exact": True,
             "whole_predecessor_source_inverse_exact": True,
             "cold_qualified": False, "production_loader_qualified": False}
    (output / "diagnostic_loader_derivation.json").write_text(json.dumps(proof, sort_keys=True, indent=2) + "\n")
    loader = types.ModuleType("slot_transport_diagnostic_loader")
    loader.__file__ = str(output / "diagnostic_loader.py")
    exec(compile(derived, loader.__file__, "exec", dont_inherit=True), loader.__dict__)
    return loader, proof


def admit_bootstrap(inputs, bootstrap, source):
    images = []
    for index, label in enumerate(("B1", "B2", "B3")):
        raw = inputs.read(bootstrap / (label + ".image.bin"))
        receipt = json.loads(inputs.read(bootstrap / (label + ".receipt.json")))
        require(identity(raw) == {"bytes": 627843, "sha256": COMPILER_SHA}, "development compiler differs")
        require(inputs.read(bootstrap / (label + ".input.bin")) == source, "bootstrap source differs")
        full = inputs.read(bootstrap / (label + ".output.bin"))
        require(len(full) == 1 << 20 and full[:len(raw)] == raw
                and identity(full)["sha256"] == receipt["output_sha256"], "bootstrap full output differs")
        require(receipt["status"] == "returned" and type(receipt["abi_status"]) is int
                and receipt["abi_status"] == 0 and receipt["source_unchanged"] is True
                and receipt["forbidden_compiler_modules_loaded"] == []
                and receipt["input_sha256"] == identity(source)["sha256"]
                and receipt["produced_sha256"] == COMPILER_SHA
                and receipt["produced_bytes"] == receipt["core_u32"] == receipt["result_u64"] == len(raw),
                "bootstrap native receipt differs")
        if index:
            require(receipt["artifact_sha256"] == receipt["image_sha256"] == COMPILER_SHA,
                    "bootstrap predecessor identity differs")
        images.append(raw)
    require(images[0] == images[1] == images[2], "bootstrap fixed point differs")
    return {"profile": "development fixed point", "source": identity(source),
            "compiler": identity(images[-1]), "cold_qualified": False}


class Runner:
    def __init__(self, loader, images):
        self.loader, self.images = loader, images
        self.calls = 0
        self.observations = []

    def call(self, name, wire, out, work):
        self.calls += 1
        return self.images[name].call(wire, out, work)

    def once(self, name, wire, out_size=16, work_size=512):
        out, work = self.loader.Buffer(out_size), self.loader.Buffer(work_size)
        try:
            ctypes.memset(out.address, 0xa5, out.size)
            ctypes.memset(work.address, 0, work.size)
            code = self.call(name, wire, out, work)
            result, workspace = out.read(), work.read()
            self.observations.append({"image": name, "input": identity(wire), "return_word": code,
                                      "output": identity(result), "workspace": identity(workspace)})
            return code, result, workspace
        finally:
            out.close()
            work.close()

    def gateway(self, ordinal, arguments, metadata=None, *, stdout, frames=2, failure=0):
        magic = f"HHIQ{ordinal:04}".encode()
        metadata_bytes = b"" if metadata is None else metadata
        wire = magic + words(1, len(arguments), int(metadata is not None), len(metadata_bytes), 0)
        wire += arguments + metadata_bytes
        out, work = self.loader.Buffer(65536), self.loader.Buffer(262144)
        children, deliveries = [], {}
        try:
            ctypes.memset(work.address, 0, work.size)
            for step in range(64):
                ctypes.memset(out.address, 0xa5, out.size)
                code = self.call("gateway", wire, out, work)
                if code != CALL:
                    full = out.read()
                    size = 32 + word(full, 16) if code == 32 else 0
                    require(size <= out.size, "gateway result exceeds output")
                    require(full[size:] == b"\xa5"*(out.size-size), "gateway output tail changed")
                    result = full[:size]
                    self.observations.append({"image": "gateway", "ordinal": ordinal,
                                              "input": identity(wire), "return_word": code,
                                              "result": identity(result), "children": children})
                    return code, result, children
                footer = work.read(112, 256)
                require(footer[:8] == b"HHIWA001" and footer[64:] == bytes(48),
                        "gateway continuation footer differs")
                sequence, slot, again, at, size, destination, capacity = [word(footer, n) for n in range(8, 64, 8)]
                require(again in (0, 1) and at+size <= work.size
                        and destination+capacity <= work.size, "gateway continuation bounds differ")
                child_input = work.read(size, at)
                if again:
                    old_slot, old_input, child_code, response = deliveries[sequence]
                    require((old_slot, old_input) == (slot, child_input), "redelivered request changed")
                else:
                    require(sequence == len(children)+1 and sequence not in deliveries,
                            "gateway continuation generation differs")
                    children.append(slot)
                    if slot == 0:
                        require(child_input[:8] == b"HHIPQ002" and word(child_input, 8) == 1
                                and word(child_input, 16) == len(child_input)-64,
                                "native service request framing differs")
                        initialization_bytes = word(child_input, 24)
                        width = word(child_input, 32)
                        cancellation_bytes = word(child_input, 40)
                        require(child_input[48:64] == bytes(16)
                                and 0 < initialization_bytes < width <= 8388608
                                and 0 < cancellation_bytes <= 256
                                and width + cancellation_bytes == len(child_input)-64,
                                "native service request header differs")
                        body = child_input[64:64+width]
                        lines = body.splitlines()
                        require(len(lines) == 3 and initialization_bytes == len(lines[0])+len(lines[1])+2,
                                "native service initialization boundary differs")
                        initial, notification, request = map(json.loads, lines)
                        require(initial["method"] == "initialize"
                                and notification["method"] == "notifications/initialized"
                                and request["id"] == 2 and request["method"] == "tools/call",
                                "native service protocol differs")
                        require(request["params"]["name"] == TOOLS[ordinal-1]
                                and request["params"]["arguments"] == json.loads(arguments)
                                and b'"arguments":' + arguments in body, "tool arguments were reencoded")
                        if metadata is None:
                            require("_meta" not in request["params"], "unexpected metadata")
                        else:
                            require(request["params"]["_meta"] == json.loads(metadata)
                                    and b',"_meta":' + metadata in body, "metadata was reencoded")
                        cancel = child_input[64+width:]
                        require(json.loads(cancel) == {"jsonrpc": "2.0", "method": "notifications/cancelled",
                                "params": {"requestId": 2, "reason": "Caller cancelled"}},
                                "native cancellation request differs")
                        response = b"HHICP001" + words(int(failure != 0), failure, 0, 0,
                                                       len(stdout), 0, frames, *([0]*8)) + stdout
                        child_code = 128
                    else:
                        require(slot == 1, "gateway requested an unexpected native child")
                        child_code, full, _ = self.once("result", child_input, 65536, 131072)
                        response = full[:32+word(full, 16)] if child_code == 32 else b""
                    deliveries[sequence] = slot, child_input, child_code, response
                reply = child_code if len(response) <= capacity else DELIVERY
                if len(response) <= capacity and response:
                    ctypes.memmove(work.address+destination, response, len(response))
                acknowledgement = bytearray(footer)
                for offset, value in ((64, sequence), (72, reply), (96, len(response))):
                    struct.pack_into("<Q", acknowledgement, offset, value)
                ctypes.memmove(work.address+256, bytes(acknowledgement), len(acknowledgement))
            raise ValueError("native gateway did not settle")
        finally:
            out.close()
            work.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "bootstrap", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize, "native qualification requires enabled assertions")
    runtime, hepta, bootstrap = [getattr(args, name).resolve(strict=True) for name in ("runtime", "hepta", "bootstrap")]
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    started = time.monotonic()
    author = imported("slot_transport_source_author", runtime/"authoring/public_hia_slot_status_v1/author.py")
    generated = author.derive(runtime, hepta)
    for name, raw in generated.items():
        require((runtime/"native"/name).read_bytes() == raw, "tracked generated source differs")
    loader, loader_proof = admitted_loader(runtime, output)
    inputs = loader.Inputs()
    qualifier_source = inputs.read(Path(__file__).resolve())
    compiler_source = inputs.read(hepta/"examples/hia_bootstrap/selfhost.hepta")
    bootstrap_proof = admit_bootstrap(inputs, bootstrap, compiler_source)
    sys.path.insert(0, str(hepta))
    from tools import qualify_hia_selfhost as compiler
    before_manifest = compiler.source_manifest()
    support = types.ModuleType("slot_native_source_support")
    support.__file__ = str(runtime/author.SUPPORT)
    support_raw = inputs.read(runtime/author.SUPPORT)
    exec(compile(support_raw, support.__file__, "exec", dont_inherit=True), support.__dict__)
    api = support.tools(hepta)
    old_front = inputs.read(runtime/author.FRONTEND)
    old_aliases = json.loads(inputs.read(runtime/author.FRONTEND_COMPOSITION))["aliases"]
    new_front = generated["public_hia_slot_frontend_v1.hepta"]
    aliases = json.loads(generated["public_hia_slot_frontend_v1_composition.json"])["aliases"]
    result = inputs.read(runtime/"native/public_hia_worker_result_v1.hepta")
    require(identity(result) == RESULT_PIN, "complete native result owner differs")
    sources = {"frontend": new_front, "gateway": generated["public_hia_slot_gateway_v1.hepta"], "result": result}
    entry_proofs = {}
    for name, source, names, policy in (
        ("old_selector", old_front, old_aliases, SELECTOR),
        ("new_selector", new_front, aliases, SELECTOR),
        ("continuation", new_front, aliases, CONTINUATION),
    ):
        sources[name], entry_proofs[name] = private_entry(api, support, source, names, policy, "slot_native_"+name)
    rows, images = {}, {}
    try:
        for name, source in sources.items():
            folder = output/name
            folder.mkdir()
            source_path = folder/"source.hepta"
            source_path.write_bytes(source)
            image_path, receipt = compiler.compile_stage(folder, "native", bootstrap/"B3.image.bin", source)
            row = {"source": str(source_path), "source_sha256": identity(source)["sha256"],
                   "image": str(image_path), "image_sha256": identity(image_path.read_bytes())["sha256"],
                   "compile_receipt": str(folder/"native.receipt.json")}
            rows[name] = row
            images[name] = loader.Image(row, inputs)
        runner = Runner(loader, images)
        declarations = json.loads(inputs.read(runtime/"tests/hia_native/catalog_policy_ci/source/catalog-input.json"))
        require(len(declarations) == 136, "frozen declaration extent differs")
        registered = 0
        for row in declarations:
            wire = row["name"].encode()
            old = runner.once("old_selector", wire)
            new = runner.once("new_selector", wire)
            require(old == new and old[0] == 16, "existing native selector/workspace changed")
            registered += word(old[1], 0) != 0
        require(registered == 39, "existing native registration differs")
        code, selected, _ = runner.once("new_selector", author.NAME)
        require(code == 16 and (word(selected, 0), word(selected, 8)) == (46, author.MAGIC), "slot native selector differs")
        variants = [author.NAME[:i]+bytes([v])+author.NAME[i+1:]
                    for i, original in enumerate(author.NAME) for v in range(256) if v != original]
        variants += [author.NAME+bytes([v]) for v in range(256)]
        variants += [author.NAME[:size] for size in range(len(author.NAME))]
        require(len(variants) == 4096, "mutation domain differs")
        for wire in variants:
            code, selected, _ = runner.once("new_selector", wire)
            require(code == 16 and word(selected, 0) != 46, "mutated name selected slot owner")
        arguments = b'{ "workspace_id":"workspace-001", "request_key":"key-001", "note":"\\u96ea" }'
        code, _, work = runner.once("continuation", arguments, 4096, 65536)
        footer = work[256:368]
        require(code == CALL and word(footer, 16) == 46, "native slot continuation differs")
        at, size = word(footer, 32), word(footer, 40)
        require(work[at:at+size] == b"HHIQ0012"+words(1,len(arguments),0,0,0)+arguments,
                "native slot argument wire changed")
        initialization = b'{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}}\n'
        answer = b'{"content":[{"type":"text","text":"controlled slot result"}],"isError":false}'
        reply = b'{"jsonrpc":"2.0","id":2,"result":'+answer+b'}\n'
        expected = b',"result":'+answer+b'}'
        for ordinal in range(1, 13):
            for metadata in (None, b'{ "trace":"native-slot", "opaque":[1,true,null] }'):
                code, result, children = runner.gateway(ordinal, arguments, metadata, stdout=initialization+reply)
                require(code == 32 and result == b"HRCATR02"+words(0,len(expected),0)+expected
                        and children == [0,1,1], "native gateway/result chain differs")
        invalid_replies = (
            reply+initialization,
            initialization+reply.replace(b'"id":2', b'"id":3'),
            initialization+b'{"jsonrpc":"2.0","id":2,"result":{},"result":{}}\n',
        )
        for stdout in invalid_replies:
            code, _, _ = runner.gateway(12, arguments, stdout=stdout)
            require(code == INVALID, "native response identity or duplicate key was accepted")
        code, result, children = runner.gateway(12, arguments, stdout=reply, frames=1)
        require(code == 32 and result[32:] == expected and children == [0,1], "same-session continuation differs")
        code, result, children = runner.gateway(12, arguments, stdout=b"", frames=1, failure=10)
        require(code == 32 and result[32:] == b',"error":{"code":-32800,"message":"Request cancelled"}}'
                and children == [0], "native cancellation result differs")
        for ordinal in (0,13,99):
            code, _, children = runner.gateway(ordinal, arguments, stdout=b"")
            require(code == INVALID and not children, "unknown private magic started a service")
        for wire, capacity, workspace in ((author.NAME,15,512),(author.NAME,16,319),(b"x"*65,16,512)):
            code, raw, _ = runner.once("new_selector", wire, capacity, workspace)
            require(code == INVALID and raw == b"\xa5"*capacity, "private selector bounds were accepted")
        inputs.recheck()
        require(compiler.source_manifest() == before_manifest, "compiler manifest changed during native tests")
        for name, raw in generated.items():
            require((runtime/"native"/name).read_bytes() == raw, "generated source changed during native tests")
        report = {
            "schema": "hepta.runtime.public-hia-slot-transport.native-development.v1",
            "status": "PASS", "elapsed_seconds": time.monotonic()-started,
            "fresh_native_images": len(images), "native_calls": runner.calls,
            "qualification_author": identity(qualifier_source),
            "full_frontend_entry_executed": False, "full_gateway_entry_executed": True,
            "result_entry_executed": True,
            "private_entry_roles_executed": ["old_selector", "new_selector", "continuation"],
            "mutated_name_refusals": len(variants), "retained_declarations": len(declarations),
            "retained_registered_routes": registered, "new_public_selector": 46,
            "private_request_magic": "HHIQ0012", "private_owner_slot": 98,
            "compiler": bootstrap_proof, "compiler_source_manifest": before_manifest,
            "compiler_checkout": compiler.checkout_identity(), "loader_derivation": loader_proof,
            "entry_derivations": entry_proofs, "images": rows,
            "observations": runner.observations,
            "native_component_qualified": True, "synthetic_service_captures": True,
            "installed_worker_business_observed": False, "embedded_service_owner_qualified": False,
            "public_route_qualified": False, "default_route_enabled": False,
            "cold_qualified": False, "old_stack_removed": False,
        }
        (output/"REPORT.json").write_text(json.dumps(report, sort_keys=True, indent=2)+"\n")
        print(json.dumps({key: report[key] for key in ("status","elapsed_seconds","fresh_native_images","native_calls",
            "mutated_name_refusals","native_component_qualified","public_route_qualified","cold_qualified")},sort_keys=True))
    finally:
        for image in images.values():
            image.close()

if __name__ == "__main__":
    main()
