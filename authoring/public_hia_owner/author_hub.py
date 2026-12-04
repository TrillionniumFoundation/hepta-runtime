#!/usr/bin/env python3
"""Author the persistent HIA service hub; every service action remains HIA."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
import sys
from pathlib import Path
sys.dont_write_bytecode = True

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda raw: {"bytes": len(raw), "sha256": SHA(raw)}
ENCODE = lambda data: (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()
CONSTANTS = {
    "STATE_BYTES": 192 << 20, "IMAGE": 144 << 20, "IMAGE_CAP": 16 << 20,
    "REQUEST": 1 << 20, "REQUEST_CAP": 32 << 20,
    "WIRE": 34 << 20, "RESPONSE": 68 << 20, "RESPONSE_CAP": 9 << 20,
    "ARENA": 80 << 20, "ARENA_BYTES": 32 << 20,
    "SCRATCH": 112 << 20, "SCRATCH_BYTES": 32 << 20,
    "CONFIG_RAW": 160 << 20, "CONFIG_CAP": 32 << 20,
    "READ_CHUNK": 196608, "STATE_PATH": 17408, "LEASE_ARG": 22016, "CONFIG_SHA": 22272,
    "REQUEST_MAGIC": int.from_bytes(b"HRLYRQ01", "little"),
    "HUB_REQUEST_MAGIC": int.from_bytes(b"HRLYHQ01", "little"),
    "RESULT_MAGIC": int.from_bytes(b"HRTCRS01", "little"),
    "H_OP": 32768, "H_TOKEN": 32776, "H_OUT_TOKEN": 32784, "H_ACTUAL": 32792,
    "H_BUSY": 32800, "H_CURRENT": 32808, "H_NEXT_ID": 32816, "H_STATE": 32824,
    "H_RESPONSE_ID": 32832, "H_RESPONSE_ROW": 32840, "H_WRITER_ID": 32848,
    "H_WRITER_KIND": 32856, "H_NOTIFIED": 32864, "H_LINE_BYTES": 32872,
    "H_RAW_BYTES": 32880, "H_PATH_BYTES": 32888, "H_OWNER_FD": 32896,
    "H_LEGACY_FD": 32904, "H_SHA_AT": 32912, "H_SHA_CHUNK": 32920,
    "H_FAILED": 32928, "H_BORROW_MAGIC": 32936,
    "H_BORROW_OWNER_TOKEN": 32944, "H_BORROW_LEGACY_TOKEN": 32952,
    "H_BORROW_OWNER_FD": 32960, "H_BORROW_LEGACY_FD": 32968,
    "BORROW_MAGIC": int.from_bytes(b"HRCFBR01", "little"),
    "H_NAME": 33024, "ROWS": 36864, "ROW_COUNT": 32, "ROW_BYTES": 128,
    "INVALID": 4294967295, "RESOURCE": 4294967292,
    "CANCELLED": 4294967287, "PENDING": 4294967263,
}
TEXT = {
    "image_name": "hia-owner-service\0",
    "config_name": "hia-held-configuration\0",
    "service_name": "hia-mcp-service\0",
    "lease_prefix": "lease:",
    "initialize_prefix": '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":',
    "initialize_suffix": ',"clientInfo":{"name":"hepta-runtime","version":"1"}}}\n',
    "initialized": '{"jsonrpc":"2.0","method":"notifications/initialized"}\n',
    "call_prefix": '{"jsonrpc":"2.0","id":',
    "call_middle": ',"method":"tools/call","params":{"name":"',
    "arguments": ',"arguments":',
    "inline_modern": ',"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":',
    "inline_legacy": ',"_meta":{"io.modelcontextprotocol/protocolVersion":"2025-11-25","io.modelcontextprotocol/clientCapabilities":',
    "close_object": "}", "empty_object": "{}",
    "call_end": "}}\n",
    "cancel_prefix": '{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":',
    "cancel_end": ',"reason":"Request cancelled"}}\n',
}


def require(value, message):
    if not value:
        raise ValueError(message)


def load(path, name):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


def outputs(runtime, hepta, compiler):
    relay_path = runtime / "authoring/public_hia_owner/author_relay.py"
    relay = load(relay_path, "retained_public_hia_relay_author")
    inputs = {}
    for name, expected in relay.PINS.items():
        raw = (hepta / name).read_bytes()
        require((len(raw), SHA(raw)) == expected, "Complete retained author differs: " + name)
        inputs["hepta/" + name] = PIN(raw)
    sys.path.insert(0, str(hepta))
    from tools.generate_hia_mcp_service import document
    from tools.generate_hia_mcp_service_owner_common import authored
    from hepta.hia_agent_assembly import assemble_program, render_assembly
    path = runtime / "authoring/public_hia_owner/hub.pseudo"
    pseudo = path.read_text()
    policy = pseudo + "\n" + relay.comparison("tool_id", relay.TOOLS)
    policy += "\n" + relay.comparison("relay_key", ("id", "jsonrpc", "result", "error", "isError", "content", "code", "message"))
    source = authored(policy, text=TEXT, extra=CONSTANTS)
    doc, lowering = relay.byte_document(document, source, "runtime_public_hia_owner_hub")
    raw = render_assembly(doc).encode()
    require(assemble_program(raw).as_dict() == doc, "Complete hub HIA roundtrip differs.")
    functions = doc["functions"]
    stats = {"functions": len(functions), "blocks": sum(len(f["blocks"]) for f in functions),
             "operations": sum(len(b["ops"]) for f in functions for b in f["blocks"])}
    require(stats["functions"] <= 128 and stats["blocks"] <= 1536 and stats["operations"] <= 8192,
            "Original compiler module budget exceeded: " + repr(stats))
    require(all(len(f["blocks"]) <= 256 and max(len(b["params"]) for b in f["blocks"]) <= 16
                for f in functions), "Original per-function compiler budget exceeded.")
    sha_source = (compiler / "examples/hia_bootstrap/sha256_stream.hepta").read_bytes()
    require((len(sha_source), SHA(sha_source)) == (
        30747, "5818184f4decbde6a56741238a9d017fda66a3ed41136f9ceb9533a81c552a20"),
        "Complete original v8 SHA stream differs.")
    json_source = (runtime / "native/public_hia_owner_relay_json.hepta").read_bytes()
    require((len(json_source), SHA(json_source)) == (
        96563, "665d0e01b93195f07d931a8a4f4c0b39dea4cad4e6382a5ef36434ef2a0feda4"),
        "Whole native JSON decoder source differs.")
    inputs[str(path.relative_to(runtime))] = PIN(pseudo.encode())
    inputs[str(relay_path.relative_to(runtime))] = PIN(relay_path.read_bytes())
    inputs["compiler/examples/hia_bootstrap/sha256_stream.hepta"] = PIN(sha_source)
    inputs["native/public_hia_owner_relay_json.hepta"] = PIN(json_source)
    proof = {
        "schema": "hepta.runtime.public-hia-owner.persistent-hub-author.v1",
        "source": PIN(raw), "sha_source": PIN(sha_source), "json_source": PIN(json_source),
        "author": PIN(Path(__file__).read_bytes()), "inputs": inputs,
        "word_memory_byte_lowering": lowering, "stats": stats, "constants": CONSTANTS,
        "actions": {"1": "actual Linux syscall", "2": "bounded pointer relocation",
                    "3": "native streaming SHA", "4": "native JSON decode",
                    "6": "HIA continuation", "8": "private output reserve"},
        "request": {"magic": "HRLYHQ01", "header_bytes": 96,
                    "version1": "qualified direct raw-descriptor component profile",
                    "version2": "public opaque tokens with original-registry trusted raw-descriptor metadata",
                    "public_empty_modern_capabilities": "validated empty capability capture is forwarded as explicit inline object",
                    "original_version1_empty_modern_rejection_preserved": True,
                    "payload": ["original HRLYRQ01", "original captured configuration", "canonical state path"]},
        "public_request": {"header_bytes": 48, "arguments_length_offset": 16,
                           "capabilities_present_offset": 24, "capabilities_length_offset": 32,
                           "payload": ["canonical arguments", "canonical clientCapabilities", "decoded tool name"],
                           "absent_arguments": "original Value owner canonical empty object",
                           "producers": ["public_inode_frontend f11 -> Value child3",
                                         "public_inode_frontend f4 -> region4",
                                         "admission f14 after_capabilities -> region3",
                                         "public_inode_frontend f100 copies region4 then region3"]},
        "process": {"count": 1, "held_configuration": True, "same_open_file_description_leases": True,
                    "cancel_completion": "same internal id terminal after original service request worker reap",
                    "shutdown": "stdin EOF, actual stdout/stderr EOF, original child wait4, owned fd closes"},
        "public_route_qualified": False, "actual_worker_business_qualified": False,
        "python_or_rust_business_fallback": False,
    }
    return {
        "native/public_hia_owner_hub.hepta": raw,
        "native/public_hia_owner_sha.hepta": sha_source,
        "native/public_hia_owner_hub_composition.json": ENCODE(proof),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "compiler", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    rows = outputs(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True),
                   args.compiler.resolve(strict=True))
    args.output.mkdir(parents=True, exist_ok=False)
    for name, raw in rows.items():
        path = args.output / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
    report = json.loads(rows["native/public_hia_owner_hub_composition.json"])
    print(json.dumps({key: report[key] for key in ("source", "sha_source", "stats")}, sort_keys=True))


if __name__ == "__main__":
    main()
