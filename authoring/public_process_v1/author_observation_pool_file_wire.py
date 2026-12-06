#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Author the original file-only observation wire and its fixed command bytes."""
import argparse
import hashlib
import json
from pathlib import Path
from types import ModuleType

HERE = Path(__file__).resolve().parent
PINS = {
    "authoring/public_publication_v1/source_support.py":
        "2587e4a96e56ca33fb92c719fbb11a9a294e3f10c69dea24c679615fb66deda8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1.hepta":
        "1a99f414092fff90a938a4f8b8a436ae7be5367ddd1bb0c96603b011392f57a8",
    "authoring/public_process_v1/staged/public_process_observation_completion_v1_composition.json":
        "8a49eb13211f8aa3df449bb046270a17581c58a0c03d02fd1d015d9c76e45a2d",
    "src/mcp/runtime/file_metadata.py":
        "24b9df89816536db16dd35a74d6460b1a215981a00798393a00853da6077f5d3",
    "src/mcp/runtime/binary_file.py":
        "c15e8900b0ab867b221ff08d5a10401c8b656c87676f57b478b9a21219f7fe12",
    "src/mcp/runtime/ssh.rs":
        "4967d444813acebf1b716713528df63a55e34907041662dfd13e7743b7cea063",
    "src/mcp/runtime/binary.rs":
        "648d724a2bf3fbab5a08d66b80af170728d46459eb0c9f5b0a323c5fd366595a",
    "Cargo.toml": "9d95c6f534a0a5cd1b21dde659ebe2ed02c0ba7d52d5bc792118ec32d615ff14",
}
LITERALS = ('"expected_version":', 'null', ',"limit":', ',"offset":',
            ',"op":"read"', '"op":"info"', ',"path":', ',"root":')
ERRORS = (
    "observation_pool_payload_unsupported: original file fields exceed64KiB; no fallback",
    "observation_pool_payload_unsupported: queued command and stdin exceed64KiB; no fallback",
)


def writer(name, values, first=0):
    nodes = [f"def {name}(o:mutbuf,at:u64,field:u64,write:u64) -> u64:"]
    emitters = []
    for index, value in enumerate(values, first):
        label = f"{name}_{index}"
        raw = value.encode()
        nodes.extend((f"    if field=={index}:", f"        return {label}(o,at,write)"))
        emitters.append("\n".join((f"def {label}(o:mutbuf,at:u64,write:u64) -> u64:",
            "    if write==1:", *(f"        store(o,at+{i},{x})" for i, x in enumerate(raw)),
            f"    return at+{len(raw)}")))
    return ["\n".join((*nodes, "    return at")), *emitters]


def fixed_command(originals):
    # Exact Rust shell_quote/concat!/python_json_command, on the fixed two inputs.
    # Public request bytes are absent from this construction.
    raw = originals["src/mcp/runtime/file_metadata.py"] + b"\n" + originals["src/mcp/runtime/binary_file.py"]
    raw.decode("utf-8", errors="strict")
    quote = lambda value: b"'" + value.replace(b"'", b"'\"'\"'") + b"'"
    return quote(b"python3") + b" -c " + quote(raw)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    originals = {path: (args.runtime / path).read_bytes() for path in PINS}
    for path, raw in originals.items():
        if hashlib.sha256(raw).hexdigest() != PINS[path]:
            raise ValueError("Original file observation input differs: " + path)
    support_path = next(iter(PINS))
    support = ModuleType("file_observation_source_support")
    exec(compile(originals[support_path], str(args.runtime / support_path), "exec"), support.__dict__)
    hia_path = "authoring/public_process_v1/staged/public_process_observation_completion_v1.hepta"
    record = json.loads(originals[hia_path.replace(".hepta", "_composition.json")])
    source = originals[hia_path]
    support.require(record["source"] == support.identity(source), "Completion full source pin differs")
    command = fixed_command(originals)
    support.require(len(command) == 20497 and hashlib.sha256(command).hexdigest() ==
        "1533d5613abed805bf04aa7503de4c0e43f8771168d5b909946f33ecdc781f0e",
        "Original fixed file command differs")
    imports = {name: record["aliases"][name] for name in ("load", "put", "utf8", "escape_size", "escaped")}
    imports["get"] = imports["load"]
    pseudo = (HERE / "observation_pool_file_wire.pseudo").read_bytes()
    sizes = ["def error_size(code:u64) -> u64:"]
    for index, text in enumerate(ERRORS, 1):
        sizes.extend((f"    if code=={index}:", f"        return {len(text.encode())}"))
    functions = [pseudo.decode(), *writer("literal", LITERALS), *writer("error_text", ERRORS, 1),
                 "\n".join((*sizes, "    return 0"))]
    constants = dict(INVALID=0xffffffff, SHORT=0xfffffffe, COMMAND_BYTES=len(command),
                     REQUEST=support.WORD("HFOWQ001"), RESPONSE=support.WORD("HFOWR001"))
    raw, aliases, composition = support.compile_new(support.tools(args.hepta), source, imports,
        "\n\n".join(functions), constants, "runtime_public_process_observation_pool_file_wire_v1")
    support.require(all((args.runtime / path).read_bytes() == value for path, value in originals.items()),
                    "Original file observation source changed during authoring")
    composition.update(schema="hepta.runtime.public-process.observation-pool-file-wire-author.v1",
        aliases=aliases, author=support.identity(Path(__file__).read_bytes()), pseudo=support.identity(pseudo),
        original_references={path: support.identity(value) for path, value in originals.items()},
        command=support.identity(command), command_is_fixed=True,
        input={"magic":"HFOWQ001", "header_bytes":96, "fields":["magic", "version1", "kind1_info_2_read",
            "root_bytes", "path_bytes", "offset_present", "offset", "limit", "expected_present",
            "expected_bytes", "reserved0", "reserved0"], "body":["root", "path", "expected"]},
        output={"magic":"HFOWR001", "header_bytes":48, "fields":["magic", "status", "body_bytes",
            "timeout_seconds", "fixed_command_bytes", "error_code"], "body":"JSON or exact original error"},
        workspace_bytes=48, minimum_output_bytes=48, maximum_raw_fields=65536,
        maximum_command_plus_json=65536, public_route_qualified=False, whole_pool_qualified=False)
    args.output.mkdir(parents=True, exist_ok=False)
    prefix = args.output / "public_process_observation_pool_file_wire_v1"
    prefix.with_suffix(".hepta").write_bytes(raw)
    prefix.with_name(prefix.name + "_composition.json").write_bytes(support.ENCODE(composition))
    prefix.with_name(prefix.name + "_command.bin").write_bytes(command)
    print(json.dumps({"source":support.identity(raw), "command":support.identity(command),
                      "functions":composition["functions"], "blocks":composition["blocks"],
                      "operations":composition["operations"], "applications_executed":0}, sort_keys=True))


if __name__ == "__main__":
    main()
