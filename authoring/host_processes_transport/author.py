#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the private host-process capture command in HIA; no runtime Python."""
from __future__ import annotations

import argparse
import ast
import hashlib
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    runtime = args.runtime.resolve(strict=True)
    paths = dict(support=runtime / "authoring/public_publication_v1/source_support.py",
                 primitives=runtime / "native/binary_call_plan.hepta",
                 literals=runtime / "authoring/public_read/wire.pseudo",
                 original_ssh=runtime / "src/mcp/runtime/ssh.rs",
                 original_operator=runtime / "src/mcp/runtime/operator.rs",
                 author=Path(__file__), pseudo=HERE / "wire.pseudo")
    captured = {name: path.read_bytes() for name, path in paths.items()}
    spec = importlib.util.spec_from_file_location("processes_transport_support", paths["support"])
    support = importlib.util.module_from_spec(spec)
    exec(compile(captured["support"], str(paths["support"]), "exec"), support.__dict__)
    api = support.tools(args.hepta.resolve(strict=True))
    literal_text = captured["literals"].decode()
    nodes = ast.parse(literal_text).body
    retained = {node.name: ast.get_source_segment(literal_text, node)
                for node in nodes if isinstance(node, ast.FunctionDef)
                and node.name in ("literal_size", "literal_argument")}
    if set(retained) != {"literal_size", "literal_argument"}:
        raise ValueError("fixed original SSH arguments disappeared")
    pseudo = captured["pseudo"].decode() + "\n\n" + "\n\n".join(retained.values()) + "\n"
    constants = {"INVALID": 0xFFFFFFFF, **{name: int.from_bytes(value.encode(), "little")
        for name, value in dict(WIRE_REQUEST="HPWCQ001", WIRE_RESULT="HPWCR001",
        CAPTURE_REQUEST="HPCPQ001", HELPER_REQUEST="HPNQ0001",
        BOOTSTRAP_RESULT="HSSBR001", COMMAND_MAGIC="HSDCMD01").items()}}
    raw, names, proof = support.compile_new(api, captured["primitives"],
        {"load": "f1", "get": "f2", "put": "f3", "grow": "f4", "utf8": "f34"},
        pseudo, constants, "runtime_host_processes_capture_wire")
    proof.update(schema="hepta.runtime.host-processes-transport.author.v1",
        source=identity(raw), names=names, constants=constants,
        input_pins={name: identity(value) for name, value in captured.items()},
        fixed_original_ssh_arguments_retained=True, ssh_argv_count=12,
        ssh_executable="ssh", native_path_search=True, inherited_environment_bytes=True,
        helper_stdin_bytes=32, timeout_nanoseconds=20_000_000_000,
        platform="linux-x86_64", darwin_implemented=False, public_registered=False,
        runtime_python_required=False, runtime_rust_required=False,
        support_executed_from_captured_bytes=True, native_executed=False)
    if any(path.read_bytes() != captured[name] for name, path in paths.items()):
        raise ValueError("wire author source changed during compilation")
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    (output / "host_processes_wire.hepta").write_bytes(raw)
    (output / "host_processes_wire_composition.json").write_bytes(support.ENCODE(proof))
    print(json.dumps({"source": identity(raw), "functions": len(names)}, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
