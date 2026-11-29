#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author health value rendering with exact original HIA arithmetic imports."""
from pathlib import Path
import argparse
import ast
import copy
import hashlib
import importlib.util
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
SHA = lambda raw: hashlib.sha256(raw).hexdigest()
STATUSES = [b"healthy", b"timeout", b"ssh_failed", b"transport_error", b"invalid_response"]
LITERALS = {
    "literal_prefix": b'{\n  "authenticated": ',
    "literal_host": b',\n  "diagnostics_redacted": true,\n  "host": "',
    "literal_measurement": b'",\n  "measurement": "SSH invocation roundtrip including connection setup or reuse, authentication, remote shell startup and fixed response; not ICMP RTT.",\n  "platform": "',
    "literal_reachable": b'",\n  "reachable": ',
    "literal_number": b',\n  "schema": "hepta-host-health-v1",\n  "ssh_roundtrip_ms": ',
    "literal_status": b',\n  "status": "',
    "literal_end": b'",\n  "timeout_ms": 10000,\n  "transport": "ssh"\n}',
}


def literal_body(raw, indent="    "):
    lines = []
    full = len(raw) // 8 * 8
    for at in range(0, full, 8):
        lines.append(f"{indent}put(o,at+{at},{int.from_bytes(raw[at:at+8], 'little')})")
    for at in range(full, len(raw)):
        lines.append(f"{indent}store(o,at+{at},{raw[at]})")
    return "\n".join(lines + [f"{indent}return at+{len(raw)}"])


def generated():
    source = ""
    for name, raw in LITERALS.items():
        source += f"\ndef {name}(o:mutbuf,at:u64) -> u64:\n" + literal_body(raw) + "\n"
    for name, choices in [("status_text", STATUSES), ("platform_text", [b"linux", b"macos"])]:
        source += f"\ndef {name}(o:mutbuf,at:u64,which:u64) -> u64:\n"
        for index, raw in enumerate(choices):
            source += f"    if which == {index}:\n" + literal_body(raw, "        ") + "\n"
        source += "    return at\n"
    source += "\ndef status_size(which:u64) -> u64:\n"
    for index, raw in enumerate(STATUSES):
        source += f"    if which == {index}:\n        return {len(raw)}\n"
    return source + "    return 0\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    support_path = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("health_source_support", support_path)
    support = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(support)
    api = support.tools(args.hepta)
    Builder, compact, total_functions, assemble, render = api
    constants = dict(REQUEST=support.WORD("HHVQ0001"), MESSAGE=support.WORD("HRCFGM01"),
        INVALID=0xffffffff, SHORT=0xfffffffe, FAULT=0xfffffff9,
        FIXED_BYTES=sum(map(len, LITERALS.values()))+5,
        NANOS_PER_SEC_BITS=struct.unpack("<Q",struct.pack("<d",1e9))[0],
        MILLIS_PER_SEC_BITS=struct.unpack("<Q",struct.pack("<d",1000.0))[0])
    nodes = support.parsed_nodes((HERE/"value.pseudo").read_text()+generated(), constants)
    names = {node.name: "f"+str(i) for i,node in enumerate(nodes)}
    signatures = {node.name:([a.annotation.id for a in node.args.args],node.returns.id) for node in nodes}
    event = json.loads((runtime/"native/jobs_audit_event_composition.json").read_bytes())["names"]
    specs = [
        ("native/finite_binary64.hepta", {"binary_add":"f8", "binary_multiply":"f13", "binary_divide":"f14"}),
        ("native/serde_json.hepta", {"format_bits":"f16"}),
        ("native/jobs_audit_event.hepta", {name:event[name] for name in ("utf8","escape_size","escaped")}),
    ]
    imports, proofs = [], []
    for relative, roots in specs:
        raw = (runtime/relative).read_bytes()
        old = {f["name"]:f for f in assemble(raw).as_dict()["functions"]}
        selected, todo = set(), list(roots.values())
        while todo:
            name = todo.pop()
            if name in selected:
                continue
            selected.add(name)
            todo += [op["attrs"]["function"] for b in old[name]["blocks"] for op in b["ops"] if op["op"]=="call"]
        ordered = sorted(selected,key=lambda n:int(n[1:]))
        mapping = {n:"f"+str(len(nodes)+len(imports)+i) for i,n in enumerate(ordered)}
        inverse = {v:k for k,v in mapping.items()}
        for alias,name in roots.items():
            assert alias not in names
            names[alias] = mapping[name]
            signatures[alias] = support.signature(old[name])
        rows = {}
        for name in ordered:
            f = copy.deepcopy(old[name]);f["name"] = mapping[name]
            for b in f["blocks"]:
                for op in b["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = mapping[op["attrs"]["function"]]
            restored = copy.deepcopy(f);restored["name"] = inverse[f["name"]]
            for b in restored["blocks"]:
                for op in b["ops"]:
                    if op["op"] == "call":
                        op["attrs"]["function"] = inverse[op["attrs"]["function"]]
            assert restored == old[name]
            rows[name] = dict(destination=mapping[name],ast_sha256=SHA(support.CANON(restored)))
            imports.append(f)
        proofs.append(dict(path=relative,source=support.identity(raw),roots=roots,inverse_ast_exact=rows))
    new = []
    total = total_functions(nodes)
    for node in nodes:
        b = Builder(node,names,signatures,total);b.statements(node.body)
        new.append(dict(name=names[node.name],params=[b.param(p) for p in b.params],returns=[b.returns],effects=["read","write","trap"],entry="b0",blocks=b.blocks))
    document = compact(dict(schema="hepta.hia.program.v8",module="runtime_host_health_value",functions=new+imports))
    document["functions"] = document["functions"][:len(new)] + imports
    raw,stats = support.checked_program(api,document)
    output = args.output.absolute();output.mkdir(parents=True,exist_ok=False)
    proof = dict(schema="hepta.runtime.host-health-value.author.v1",source=support.identity(raw),**stats,
        names=names,constants=constants,imports=proofs,original=support.identity((runtime/"src/mcp/runtime/health.rs").read_bytes()),
        author=support.identity(Path(__file__).read_bytes()),pseudo=support.identity((HERE/"value.pseudo").read_bytes()),
        runtime_executed=False,original_compared=False,probe_qualified=False,public_route_qualified=False)
    (output/"host_health_value.hepta").write_bytes(raw)
    (output/"host_health_value_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({"source":proof["source"],**stats,"imports":len(imports)}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
