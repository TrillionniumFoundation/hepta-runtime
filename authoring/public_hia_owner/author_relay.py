#!/usr/bin/env python3
"""Emit the pure-HIA single-request relay policy and bounded JSON companion."""
from __future__ import annotations
import argparse
import ast
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True
TOOLS = ("hia_describe", "hia_artifact", "hia_read", "hia_context", "hia_inspect",
         "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt", "hia_rollback")
PINS = {
    "tools/generate_hia_mcp_service.py": (7459, "54eec4c690e15723cdc0e5ec692e442e5b9b3eb911e1bdcda026b19ddacc5e55"),
    "tools/generate_hia_mcp_service_owner_common.py": (19174, "1b9a1aeabad4db914fac1630539e4bfe36402af2fc6361b90a644f38db6cae4c"),
    "tools/hia_mcp_service_syscalls.S": (9246, "794187f787dd28b6231f1cc7a16340b6eb6c992aa8b0371238d9ef9494c767a2"),
    "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json": (233965, "bc2f7371ba118e25a99b76f4cd81ac99417e061ab4cf21c75f51ebc13efd7b26"),
}
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
ENCODE = lambda data: (json.dumps(data, sort_keys=True, indent=2) + "\n").encode()
CONSTANTS = {
    "STATE_BYTES": 160 << 20, "IMAGE": 144 << 20, "IMAGE_CAP": 16 << 20,
    "REQUEST": 1 << 20, "REQUEST_CAP": 32 << 20,
    "WIRE": 34 << 20, "RESPONSE": 68 << 20, "RESPONSE_CAP": 9 << 20,
    "ARENA": 80 << 20, "ARENA_BYTES": 32 << 20,
    "SCRATCH": 112 << 20, "SCRATCH_BYTES": 32 << 20,
    "READ_CHUNK": 196608,
    "REQUEST_MAGIC": int.from_bytes(b"HRLYRQ01", "little"),
    "RESULT_MAGIC": int.from_bytes(b"HRTCRS01", "little"),
}
TEXT = {
    "image_name": "hia-owner-service\0",
    "service_name": "hia-mcp-service\0",
    "initialize": '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"hepta-runtime","version":"1"}}}\n',
    "call_prefix": '{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"',
    "arguments": ',"arguments":',
    "modern": ',"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}',
    "call_end": "}}\n",
}


def require(value, message):
    if not value:
        raise ValueError(message)


def comparison(name, values):
    lines = ["def " + name + "(w:mutbuf, at:u64, size:u64) -> u64:"]
    grouped = {}
    for index, value in enumerate(values, 1):
        grouped.setdefault(len(value), []).append((index, value.encode()))
    for size, rows in sorted(grouped.items()):
        lines.append("    if size == " + str(size) + ":")
        for index, value in rows:
            parts = ["(getn(w, at + " + str(at) + ", " + str(len(value[at:at+8]))
                     + ") ^ " + str(int.from_bytes(value[at:at+8], "little")) + ")"
                     for at in range(0, len(value), 8)]
            lines += ["        if (" + " | ".join(parts) + ") == 0:",
                      "            return " + str(index)]
    return "\n".join(lines + ["    return 0", ""])



BYTE_WORD_HELPERS = r'''
def relay_word_read(s:readbuf, at:u64) -> u64:
    if at > length(s) or length(s) - at < 8:
        return byte(s, length(s))
    value = 0
    index = 0
    while index < 8:
        value = value | (byte(s, at + index) << (index * 8))
        index = index + 1
    return value

def relay_word_mut(w:mutbuf, at:u64) -> u64:
    if at > length(w) or length(w) - at < 8:
        return byte(w, length(w))
    value = 0
    index = 0
    while index < 8:
        value = value | (byte(w, at + index) << (index * 8))
        index = index + 1
    return value

def relay_word_store(w:mutbuf, at:u64, value:u64) -> u64:
    if at > length(w) or length(w) - at < 8:
        return byte(w, length(w))
    index = 0
    while index < 8:
        store(w, at + index, (value >> (index * 8)) & 255)
        index = index + 1
    return 0
'''


def byte_word_source(source):
    """Lower explicit u64 memory operations to checked v8 byte primitives.

    The complete eight-byte span is admitted before the first store. The error
    path performs one guaranteed out-of-bounds read, matching a HIA memory trap
    without any partial store. Valid access remains little endian and unaligned.
    """
    tree = ast.parse(source)
    before = ast.dump(tree, include_attributes=False)
    rows = []
    functions = {node.name for node in tree.body}
    helper_names = {node.name for node in ast.parse(BYTE_WORD_HELPERS).body}
    require(not functions & helper_names, "Byte word helper names collide.")
    for function in tree.body:
        require(isinstance(function, ast.FunctionDef), "Unexpected HIA author statement.")
        kinds = {arg.arg: arg.annotation.id for arg in function.args.args}
        for node in ast.walk(function):
            if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Name):
                continue
            name = node.func.id
            if name not in ("word_load", "word_store"):
                continue
            require(not node.keywords and len(node.args) == (2 if name == "word_load" else 3),
                    "Unexpected word primitive arguments.")
            require(isinstance(node.args[0], ast.Name), "Word primitive needs a typed buffer parameter.")
            kind = kinds.get(node.args[0].id)
            require(kind in ("readbuf", "mutbuf"), "Word primitive buffer kind is unknown.")
            require(name != "word_store" or kind == "mutbuf", "Word store buffer is not mutable.")
            replacement = "relay_word_store" if name == "word_store" else (
                "relay_word_read" if kind == "readbuf" else "relay_word_mut")
            node.func.id = replacement
            rows.append({"function": function.name, "line": node.lineno,
                         "primitive": name, "buffer": kind, "replacement": replacement})
    lowered = ast.unparse(tree) + "\n" + BYTE_WORD_HELPERS
    restored = ast.parse(ast.unparse(tree))
    inverse = {"relay_word_read": "word_load", "relay_word_mut": "word_load",
               "relay_word_store": "word_store"}
    for node in ast.walk(restored):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in inverse:
            node.func.id = inverse[node.func.id]
    require(ast.dump(restored, include_attributes=False) == before,
            "Complete source AST word-lowering inverse differs.")
    return lowered, {"schema": "hepta.runtime.word-memory-byte-lowering.v1",
                     "before": PIN(source.encode()), "after": PIN(lowered.encode()),
                     "helpers": PIN(BYTE_WORD_HELPERS.encode()), "operations": rows,
                     "complete_ast_inverse": True, "whole_span_before_store": True,
                     "unaligned_little_endian_preserved": True, "trap_before_partial_store": True}


def byte_document(document, source, module):
    lowered, proof = byte_word_source(source)
    result = document(lowered, module)
    require(result["schema"] == "hepta.hia.program.v9", "Retained author schema differs.")
    word_operations = {"buffer.load.u64.le", "buffer.store.u64.le"}
    require(not any(op["op"] in word_operations for function in result["functions"]
                    for block in function["blocks"] for op in block["ops"]),
            "Word operation remained after explicit byte lowering.")
    result["schema"] = "hepta.hia.program.v8"
    return result, proof


def outputs(runtime, hepta):
    inputs = {}
    for name, expected in PINS.items():
        raw = (hepta / name).read_bytes()
        require((len(raw), SHA(raw)) == expected, "Entire retained HIA author input differs: " + name)
        inputs["hepta/" + name] = PIN(raw)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_mcp_service import document
    from tools.generate_hia_mcp_service_owner_common import authored
    from tools.generate_hia_json_decode import source_program
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    pseudo_path = runtime / "authoring/public_hia_owner/relay.pseudo"
    pseudo = pseudo_path.read_text()
    inputs[str(pseudo_path.relative_to(runtime))] = PIN(pseudo.encode())
    policy = pseudo + "\n" + comparison("tool_id", TOOLS)
    policy += "\n" + comparison("relay_key", ("id", "jsonrpc", "result", "error", "isError", "content", "code", "message"))
    source = authored(policy, text=TEXT, extra=CONSTANTS)
    compiled, relay_lowering = byte_document(document, source, "runtime_public_hia_owner_relay")
    raw = render_assembly(compiled).encode()
    require(assemble_program(raw).as_dict() == compiled, "Relay HIA roundtrip differs.")
    decoder = source_program(wire_spans=True)
    retained = (hepta / "examples/hia_bootstrap/mcp_service_json.hepta").read_bytes()
    rebuilt = render_assembly(document(decoder, "mcp_service_json")).encode()
    require(rebuilt == retained, "Complete retained JSON source is not reproduced.")
    require(decoder.count("length(s) > 8388608") == 2, "Retained JSON input anchors differ.")
    extended = decoder.replace("length(s) > 8388608", "length(s) > 9437184")
    require(extended.replace("length(s) > 9437184", "length(s) > 8388608") == decoder,
            "Complete decoder source inverse differs.")
    json_document, json_lowering = byte_document(document, extended, "runtime_public_hia_owner_relay_json")
    json_raw = render_assembly(json_document).encode()
    require(assemble_program(json_raw).as_dict() == json_document, "Relay JSON roundtrip differs.")
    stats = {}
    for name, doc in [("relay", compiled), ("json", json_document)]:
        functions = doc["functions"]
        row = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
               "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"])}
        require(row["functions"] <= 128 and row["blocks"] <= 1536 and row["operations"] <= 8192,
                "Original compiler module budget differs: " + name + repr(row))
        require(all(len(f["blocks"]) <= 256 and max(len(b["params"]) for b in f["blocks"]) <= 16
                    for f in functions), "Original function compiler budget differs.")
        stats[name] = row
    proof = {"schema": "hepta.runtime.public-hia-owner.relay-author.v1",
             "source": PIN(raw), "json_source": PIN(json_raw), "retained_json_source": PIN(retained),
             "json_whole_predecessor_reproduced": True, "json_whole_author_inverse": True,
             "word_memory_byte_lowering": {"relay": relay_lowering, "json": json_lowering},
             "inputs": inputs, "author": PIN(Path(__file__).read_bytes()), "pseudo": PIN(source.encode()),
             "constants": CONSTANTS, "stats": stats,
             "request": {"magic": "HRLYRQ01", "header_bytes": 48, "versions": [2, 3],
                         "payload": ["context", "arguments", "decoded_tool_name"]},
             "result": {"magic": "HRTCRS01", "header_bytes": 64, "raw_return": 64,
                        "payload": "complete original JSON object", "envelope_kinds": ["result", "error"]},
             "tools": list(TOOLS), "controller_owner": "source-bound complete native HIA MCP service",
             "stdin_held_until_complete_response": True, "service_exit_and_original_reap_required": True,
             "python_or_rust_business_fallback": False, "native_public_route_qualified": False,
             "actual_worker_execution_qualified": False, "old_path_removed": False}
    return {
        "native/public_hia_owner_relay.hepta": raw,
        "native/public_hia_owner_relay_json.hepta": json_raw,
        "native/public_hia_owner_relay_composition.json": ENCODE(proof),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rows = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in rows.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    report = json.loads(rows["native/public_hia_owner_relay_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "json_source", "stats")}, sort_keys=True))


if __name__ == "__main__":
    main()
