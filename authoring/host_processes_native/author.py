#!/usr/bin/env python3
# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Author the Linux process-list owner; this file is never executed by the helper."""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
CONSTANTS = {
    "REQUEST": int.from_bytes(b"HPNQ0001", "little"),
    "STATE": int.from_bytes(b"HPNW0001", "little"),
    "ACK": int.from_bytes(b"HPNA0001", "little"),
    "EFFECT": int.from_bytes(b"HPNE0001", "little"),
    "INVALID": 0xFFFFFFFF, "SHORT": 0xFFFFFFFE, "WAIT": 0xFFFFFFDF,
    "ERRBASE": (1 << 64) - 4095, "EINTR": (1 << 64) - 4,
    "AT_FDCWD": (1 << 64) - 100, "BAD_UTF8": (1 << 64) - 1,
    "BOOT": 256, "STAT1": 512, "COMM": 4608, "STAT2": 8704,
    "PIDS": 65536,
}
LITERALS = {
    "proc_path": b"/proc\0",
    "boot_path": b"sys/kernel/random/boot_id\0",
    "stat_path": b"stat\0",
    "comm_path": b"comm\0",
    "array": b'{"processes": [',
    "separator": b", ",
    "pid": b'{"pid": ',
    "uid": b', "uid": ',
    "name": b', "name": "',
    "identity": b'", "identity": "linux:',
    "record_end": b'"}',
    "more": b'], "has_more": ',
    "true": b"true",
    "false": b"false",
    "next": b', "next_after_pid": ',
    "sample": b', "snapshot_atomic": false, "sampled_at_unix_ms": ',
    "end": b"}\n",
}


def generated_literals():
    chunks = []
    for name, raw in LITERALS.items():
        lines = [f"def literal_{name}(o:mutbuf,at:u64) -> u64:"]
        for index, value in enumerate(raw):
            lines.append(f"    store(o,at+{index},{value})")
        lines.append(f"    return at+{len(raw)}")
        chunks.append("\n".join(lines))
    return "\n\n".join(chunks) + "\n"


def author(runtime: Path, hepta: Path):
    source = runtime / "authoring/public_publication_v1/source_support.py"
    spec = importlib.util.spec_from_file_location("host_processes_source_support", source)
    support = importlib.util.module_from_spec(spec)
    support_bytes = source.read_bytes()
    exec(compile(support_bytes, str(source), "exec"), support.__dict__)
    api = support.tools(hepta)
    Builder, compact, total_functions, _, _ = api
    pseudo = (HERE / "list.pseudo").read_text()
    nodes = support.parsed_nodes(pseudo + "\n" + generated_literals(), CONSTANTS)
    names = {node.name: "f" + str(index) for index, node in enumerate(nodes)}
    signatures = {
        node.name: ([a.annotation.id for a in node.args.args], node.returns.id)
        for node in nodes
    }
    total = total_functions(nodes)
    functions = []
    for node in nodes:
        builder = Builder(node, names, signatures, total)
        builder.statements(node.body)
        functions.append(dict(name=names[node.name],
            params=[builder.param(value) for value in builder.params],
            returns=[builder.returns], effects=["read", "write", "trap"],
            entry="b0", blocks=builder.blocks))
    document = compact(dict(schema="hepta.hia.program.v9",
                            module="runtime_host_processes_linux", functions=functions))
    raw, stats = support.checked_program(api, document)
    metadata = dict(schema="hepta.runtime.host-processes-linux.author.v1",
        source=support.identity(raw), **stats, names=names, constants=CONSTANTS,
        author=support.identity(Path(__file__).read_bytes()),
        source_support=support.identity(support_bytes),
        pseudo=support.identity(pseudo.encode()),
        original=support.identity((runtime / "src/mcp/runtime/process_ops.py").read_bytes()),
        input=dict(bytes=32, magic="HPNQ0001", words=["magic", "after_pid", "limit", "reserved_zero"]),
        effects=["openat", "read", "close", "getdents64", "fstat", "clock_gettime"],
        platform="linux-x86_64", public_registered=False, darwin_implemented=False,
        runtime_python_required=False, runtime_rust_required=False,
        source_author_only=True, native_executed=False)
    if source.read_bytes() != support_bytes:
        raise ValueError("source authoring support changed during generation")
    return raw, support.ENCODE(metadata)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raw, metadata = author(args.runtime.resolve(strict=True), args.hepta.resolve(strict=True))
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_linux.hepta").write_bytes(raw)
    (output / "host_processes_linux_composition.json").write_bytes(metadata)
    print(json.dumps({"source_sha256": hashlib.sha256(raw).hexdigest(),
                      **{k: json.loads(metadata)[k] for k in ("functions", "blocks", "operations")}}))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
