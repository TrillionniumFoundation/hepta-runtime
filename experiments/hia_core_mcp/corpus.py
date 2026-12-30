# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Replay the separate 61-input HIA ledger over a fresh offline MCP session."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import ASSEMBLE, BUNDLE, DERIVED, DESCRIBE, HERE, catalog, pins, require, sha, shared
from replay import symbols

PRODUCTS = "f0829d5cbc20382ce5e8597b04e1d25438cfc44092940a5ce4fd6210713f38f1"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("hepta-root", "products", "nominal", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--server-sha256", required=True)
    parser.add_argument("--base", type=Path, default=HERE.parent / "hia_x64_mcp")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    base = args.base.resolve(strict=True)
    helper = shared(base)
    root = args.hepta_root.resolve(strict=True)
    work = args.work.resolve(strict=True)
    frozen = pins(HERE / "files.sha256", BUNDLE)
    ledger = json.loads(helper.read(args.products, PRODUCTS))
    require(ledger["emitter"] == frozen["emit"] and len(ledger["products"]) == 61, "ledger")
    helper.read(root / "tools/hia_agent_native_transport.py", helper.CLIENT)
    server = work / "session/server"
    helper.read(server, args.server_sha256)
    for name, digest in pins(HERE / "derived.sha256", DERIVED).items():
        helper.read(work / "src" / name, digest)
    sys.path.insert(1, str(root))
    from tools.hia_agent_native_transport import MCPStdio

    modes = Counter()
    pages = Counter()
    verified = []
    composite = []
    with MCPStdio([str(server)], env={"PATH": ""}, timeout=140) as client:
        require(client.list_tools() == catalog(base), "catalog")

        def call(name, inputs):
            out = client.rpc("tools/call", {"name": name, "arguments": inputs})
            require(out["isError"] is False, "assembly refusal")
            body = out["structuredContent"]
            text, = out["content"]
            require(json.loads(text["text"]) == body and body["toolchain_sha256"] == BUNDLE,
                    "wire identity")
            require(not any((server.parent / "scratch").iterdir()), "leftover intermediates")
            return body

        require(call(DESCRIBE, {})["admit4_sha256"] == frozen["admit4"], "admission identity")
        for row in ledger["products"]:
            path = root / row["path"]
            raw = helper.read(path, row["source_sha256"])
            # These five payloads are pre-lowered by the separate nominal
            # experiment. The endpoint itself accepts only primitive Core.
            if row["profile"].startswith("hepta.hia.composite."):
                raw = helper.read(args.nominal / (path.stem + ".core.json"), row["payload_sha256"])
                composite.append(row["path"])
            require(sha(raw) == row["payload_sha256"], "different primitive input")
            entry, command, *extra = row["command"]
            mode = ("core-" if entry == "hia-json-core" else "") + command
            request = {"mode": mode, "source": raw.decode()}
            if extra:
                limit, names = extra
                request.update(exports=names.split(","), max_bytes_per_buffer=int(limit))
            obj = bytearray()
            while len(obj) < row["bytes"]:
                start = len(obj)
                end = min(start + 4096, row["bytes"])
                part = call(ASSEMBLE, dict(request, offset=start))
                require(part["entrypoint"] == entry and part["entrypoint_sha256"] == frozen[entry]
                        and part["emitter_sha256"] == ledger["emitter"] and part["mode"] == mode
                        and part["target"] == "x86_64-unknown-linux-gnu"
                        and part["format"] == "elf64-relocatable" and part["status"] == "assembled"
                        and part["source_sha256"] == row["payload_sha256"]
                        and part["sha256"] == row["sha256"] and part["total_bytes"] == row["bytes"]
                        and part["offset"] == start and part["exports"] == request.get("exports")
                        and part["max_bytes_per_buffer"] == request.get("max_bytes_per_buffer")
                        and part["executed"] is False and part["proof_included"] is False
                        and part["next_offset"] == (end if end < row["bytes"] else None), "page")
                obj.extend(bytes.fromhex(part["bytes_hex"]))
                require(len(obj) == end, "extent")
                pages[mode] += 1
            require(sha(obj) == row["sha256"], "wrong object")
            helper.inspect(obj, mode)
            names = symbols(obj)
            require(all(sorted(names[k]) == sorted(row[k]) for k in ("exports", "imports")), "ABI")
            modes[mode] += 1
            verified.append([row["path"], sha(raw), sha(obj), names])
        require(not client.stderr(), "server diagnostics")
        count = len(client.protocol_records)
    require(client.process.returncode == 0, "unclean EOF")
    helper.read(server, args.server_sha256)
    require(len(composite) == 5 and sum(pages.values()) == 97, "coverage differs")
    exports = sum(len(v[-1]["exports"]) for v in verified)
    require(exports == ledger["export_count"], "global export count")
    print(json.dumps({"schema": "hepta.runtime.hia-core-mcp-corpus.v1", "products_sha256": PRODUCTS,
                      "derived_manifest_sha256": DERIVED, "toolchain_sha256": BUNDLE,
                      "requests": count, "pages": pages, "modes": modes, "exports": exports,
                      "matched_objects": len(verified), "separately_lowered_composites": composite,
                      "path_payload_object_symbols_sha256": sha(json.dumps(verified, sort_keys=True).encode()),
                      "artifact_execution": False, "production_registered": False,
                      "proof_generated": False}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
