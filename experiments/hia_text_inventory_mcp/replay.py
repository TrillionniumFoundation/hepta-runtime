# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One live MCP process, one assembly per ledger path, all output pages checked."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from stage import ASSEMBLE, DERIVED, DESCRIBE, HERE, PAGE, READ, build, catalog, require, sha

LEDGER = "271a1cdb2d21929b7ec883e59285c04a31fcaa6445ad9e3e4e2ac4227a848681"
SHARED = "3f137dee15c36a999e1f3815a4a79acb75e882f7265cf393f292d9797e74188f"
LEGACY = "1044e28ea68a18d6a0681cff9cd5f835e26e91c9a669dab01256b9592f64ca51"
LEGACY_OBJECT = "c198dc4206c45c84ef270bd07b50b8a5f7e3b69fbc0d8132cb1680aa290059ee"


def inputs(row, raw):
    mode, *options = row["command"]
    args = {"mode": mode, "source": raw.decode()}
    if options:
        bound, names = options
        require(mode == "exports", "unexpected arguments")
        args.update(max_bytes_per_buffer=int(bound), exports=names.split(","))
    return args


def binding(page, offset):
    return {k: page[k] for k in ("generation", "source_sha256", "sha256")} | {"offset": offset}


class Session:
    def __init__(self, client, home, helper, core, pins, base):
        self.c = client
        self.home = home
        self.helper = helper
        self.bundle = core.BUNDLE
        self.pins = pins
        self.generation = 0
        info = client.initialized
        require(info["protocolVersion"] == "2025-03-26" and info["capabilities"] == {"tools": {}},
                "unexpected protocol")
        listed = client.list_tools()
        require(listed == catalog(core, base), "catalog")
        self.schema = {}
        for tool in listed:
            for key in ("inputSchema", "outputSchema"):
                Draft202012Validator.check_schema(tool[key])
                self.schema[tool["name"], key] = Draft202012Validator(tool[key])
        self.desc = self.call(DESCRIBE, {})
        require(self.desc["max_page_bytes"] == PAGE and self.desc["max_source_bytes"] == 1048576
                and self.desc["toolchain_sha256"] == self.bundle
                and self.desc["emitter_sha256"] == pins["emit"], "wrong assembler")

    def call(self, name, args, reject=False):
        self.schema[name, "inputSchema"].validate(args)
        result = self.c.rpc("tools/call", {"name": name, "arguments": args})
        record = self.c.protocol_records[-1]
        require(record["request"]["id"] == record["response"]["id"], "correlation")
        # The client normally keeps the complete wire history. Release it
        # here to bound memory independently of the number of source files.
        self.c.protocol_records.clear()
        page = result["structuredContent"]
        self.schema[name, "outputSchema"].validate(page)
        content, = result["content"]
        require(result["isError"] is reject and content["type"] == "text"
                and json.loads(content["text"]) == page, "wire result")
        if name != READ:
            require(not any((self.home / "scratch").iterdir()), "temporary files remain")
        return page

    def fetch(self, args, size, expected, compare=None):
        source = args["source"].encode()
        mode = args["mode"]
        entry = "hia-json-core" if mode.startswith("core-") else "hia-x64"
        first = self.call(ASSEMBLE, args)
        self.generation += 1
        require(first["generation"] == self.generation and first["source_sha256"] == sha(source)
                and first["mode"] == mode and first["entrypoint"] == entry
                and first["entrypoint_sha256"] == self.pins[entry] and first["toolchain_sha256"] == self.bundle
                and first["emitter_sha256"] == self.pins["emit"] and first["sha256"] == expected
                and first["exports"] == args.get("exports")
                and first["max_bytes_per_buffer"] == args.get("max_bytes_per_buffer")
                and first["total_bytes"] == size and first["executed"] is False
                and first["proof_included"] is False, "wrong assembly binding")
        obj = bytearray()
        count = 0
        page = first
        while True:
            start = len(obj)
            end = min(start + args.get("length", PAGE), size)
            require(all(page[k] == v for k, v in first.items()
                        if k not in ("offset", "bytes_hex", "next_offset")), "generation changed")
            require(page["offset"] == start and page["next_offset"] == (end if end < size else None),
                    "wrong page boundary")
            obj.extend(bytes.fromhex(page["bytes_hex"]))
            count += 1
            require(len(obj) == end and end > start, "wrong page extent")
            if end == size:
                break
            request = binding(first, end)
            if "length" in args:
                request["length"] = args["length"]
            page = self.call(READ, request)
        require(sha(obj) == expected and self.helper.inspect(obj, mode) == first["format"], "object mismatch")
        if compare is not None:
            require(obj == compare, "reassembled bytes differ")
        return {"bytes": len(obj), "sha256": sha(obj), "pages": count, "source_bytes": len(source),
                "source_sha256": sha(source), "mode": mode}, first


def inventory(session, root, rows, work):
    require(len(rows) == len({r["path"] for r in rows}) == 441, "ledger cardinality")
    start = session.c.counter
    sizes, modes, counts, paths = [], Counter(), Counter(), set()
    receipt = work / "receipts.jsonl"
    with receipt.open("xb") as out:
        for index, row in enumerate(rows, 1):
            raw = session.helper.read(root / row["path"], row["v1_sha256"])
            require(raw.startswith(b"hia-asm.v1 "), "wrong source spelling")
            try:
                meta, _ = session.fetch(inputs(row, raw), row["bytes"], row["sha256"])
            except Exception as exc:
                raise ValueError(row["path"]) from exc
            modes[meta["mode"]] += 1
            counts[meta["mode"]] += meta["pages"]
            paths.add(meta["source_sha256"])
            sizes.append((len(raw), meta["bytes"]))
            result = {"path": row["path"], "command": row["command"], **meta}
            out.write(json.dumps(result, sort_keys=True, separators=(",", ":")).encode()+b"\n")
            if index % 25 == 0:
                out.flush()
                print(f"Checked {index}/{len(rows)} sources", file=sys.stderr, flush=True)
    require(session.c.counter-start == sum(counts.values()), "unexpected RPC count")
    return {"paths": len(rows), "distinct_sources": len(paths), "assemblies_by_mode": modes,
            "pages_by_mode": counts, "total_pages": sum(counts.values()),
            "read_calls": sum(counts.values())-len(rows),
            "source_bytes": sum(s for s, _ in sizes), "max_source_bytes": max(s for s, _ in sizes),
            "artifact_bytes": sum(b for _, b in sizes), "max_artifact_bytes": max(b for _, b in sizes),
            "receipts_sha256": sha(receipt.read_bytes())}


PRODUCTS = "f0829d5cbc20382ce5e8597b04e1d25438cfc44092940a5ce4fd6210713f38f1"


def additional(session, root, rows, products, nominal, work):
    previous = {r["path"] for r in rows}
    require(len(products) == 61 and len(previous.union(r["path"] for r in products)) == 502,
            "source groups overlap")
    receipt = work / "additional.jsonl"
    modes, pages = Counter(), Counter()
    source_hashes, lowered = set(), []
    legacy = None
    start = session.c.counter
    total = 0
    with receipt.open("xb") as out:
        for row in products:
            raw = session.helper.read(root / row["path"], row["source_sha256"])
            source_hashes.add(sha(raw))
            if row["profile"].startswith("hepta.hia.composite."):
                # Input bytes from a separately checked HIA lowering stage.
                name = Path(row["path"]).stem + ".core.json"
                raw = session.helper.read(nominal / name, row["payload_sha256"])
                lowered.append(row["path"])
            require(sha(raw) == row["payload_sha256"], "payload identity")
            entry, *cmd = row["command"]
            args = inputs({"command": cmd}, raw)
            if entry == "hia-json-core":
                args["mode"] = "core-" + args["mode"]
            meta, first = session.fetch(args, row["bytes"], row["sha256"])
            require(first["entrypoint"] == entry, "wrong route")
            if sha(raw) == LEGACY:
                legacy = meta
            modes[meta["mode"]] += 1
            pages[meta["mode"]] += meta["pages"]
            total += meta["bytes"]
            record = {"path": row["path"], "original_sha256": row["source_sha256"],
                      "command": row["command"], **meta}
            out.write(json.dumps(record, sort_keys=True, separators=(",", ":")).encode()+b"\n")
    require(len(lowered) == 5 and session.c.counter-start == sum(pages.values()), "supplement coverage")
    require(legacy and legacy["sha256"] == LEGACY_OBJECT, "legacy Core")
    return {"paths": len(products), "distinct_original_sources": len(source_hashes),
            "assemblies_by_mode": modes, "pages_by_mode": pages, "total_pages": sum(pages.values()),
            "read_calls": sum(pages.values())-len(products), "artifact_bytes": total,
            "receipts_sha256": sha(receipt.read_bytes()), "separately_lowered": lowered,
            "legacy_core": legacy, "ledger_sha256": PRODUCTS}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime-root", "hepta-root", "deps", "work", "bin", "ledger", "shared"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--base", type=Path, default=HERE.parent / "hia_x64_mcp")
    parser.add_argument("--core", type=Path, default=HERE.parent / "hia_core_mcp")
    parser.add_argument("--products", type=Path)
    parser.add_argument("--nominal", type=Path)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selectors")
    require(bool(args.products) == bool(args.nominal), "supply both additional arguments or neither")
    roots = [p.resolve(strict=True) for p in
             (args.runtime_root, args.hepta_root, args.deps, args.bin, args.base, args.core)]
    runtime, root, deps, commands, base, core_dir = roots
    work = args.work.resolve()
    require(not any(p in work.parents for p in [HERE, *roots]), "private work directory required")
    os.umask(0o077)
    work.mkdir(mode=0o700)
    home, helper, core, frozen, rust = build(runtime, deps, commands, work, base, core_dir)
    helper.read(root / "tools/hia_agent_native_transport.py", helper.CLIENT)
    rows = [json.loads(line) for line in helper.read(args.ledger, LEDGER).splitlines()]
    raw = helper.read(args.shared, SHARED)
    extra = json.loads(helper.read(args.products, PRODUCTS))["products"] if args.products else None
    sys.path.insert(1, str(root))
    from tools.hia_agent_native_transport import MCPStdio
    from controls import exercise
    with MCPStdio([str(home / "server")], cwd=work, env={"PATH": ""}, timeout=140) as client:
        session = Session(client, home, helper, core, frozen, base)
        report = {"schema": "hepta.runtime.hia-inventory-mcp.v1",
                  "rustc": rust, "rmcp": "3.9.0", "tools": [DESCRIBE, ASSEMBLE, READ],
                  "protocol": client.initialized["protocolVersion"],
                  "derived_manifest_sha256": DERIVED, "toolchain_sha256": core.BUNDLE,
                  "emitter_sha256": frozen["emit"], "ledger_sha256": LEDGER,
                  "artifact_execution": False, "proof_generated": False,
                  "production_registered": False, "sessions": 1, "page_limit": PAGE}
        report["controls"] = exercise(session, root, rows[0], base, binding)
        report["shared"], _ = session.fetch({"mode": "exec-wide", "source": raw.decode()},
            674002, frozen["emit"], compare=helper.read(home / "bin/emit", frozen["emit"]))
        report["inventory"] = inventory(session, root, rows, work)
        if extra:
            report["additional"] = additional(session, root, rows, extra, args.nominal, work)
        report["requests"] = client.counter
        report["successful_assemblies"] = session.generation
        require(not client.stderr(), "server diagnostics")
    require(client.process.returncode == 0 and not any((home / "scratch").iterdir()), "unclean EOF")
    for name, digest in frozen.items():
        helper.read(home / "bin" / name, digest)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
