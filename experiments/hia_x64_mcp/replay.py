# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Compile the offline Rust server and test through an external stdio MCP client."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tomllib

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
DESCRIBE = "hia_x64_describe"
ASSEMBLE = "hia_x64_assemble"
BUNDLE = "d76c15e6456c5d2ce1b2551c8728034dcc6d35ca53bade589124936ee15390c4"
LOCK = "d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050"
CLIENT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
SCAN = "6191419655042ffb0ac685edd7c9d288801389373b4e8b0dcb5d2602c10941c6"
SCAN_OBJECT = "241d8db4531011e2f9324993312720c4e855fcb5058449e28b4f5a466850da9e"


def require(value, reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return sha256(raw).hexdigest()


def read(path, expected):
    require(path.is_file() and not path.is_symlink(), "missing regular file: " + path.name)
    raw = path.read_bytes()
    require(sha(raw) == expected, "identity changed: " + path.name)
    return raw


def dependencies(runtime, deps):
    # Reuse the default build's locked artifacts. Cargo also builds a host
    # serde_json for proc macros without Runtime's float/raw features.
    packages = tomllib.loads(read(runtime / "Cargo.lock", LOCK).decode())["package"]
    for name in ("anyhow", "serde", "rmcp", "serde_json", "sha2", "tokio"):
        version, = [entry["version"] for entry in packages if entry["name"] == name]
        found = []
        for path in deps.glob(f"lib{name}-*.rlib"):
            unit = path.stem[3:]
            if f"/{name}-{version}/src/lib.rs" not in (deps / (unit + ".d")).read_text():
                continue
            record = deps.parent / ".fingerprint" / unit / f"lib-{name}.json"
            features = json.loads(json.loads(record.read_text())["features"])
            if name == "serde_json" and not {"raw_value", "float_roundtrip"} <= set(features):
                continue
            found.append(path)
        require(len(found) == 1, f"need one locked {name} rlib from a clean Runtime build")
        yield "--extern"
        yield f"{name}={found[0]}"


def build(runtime, deps, commands, work):
    manifest = read(HERE / "files.sha256", BUNDLE)
    pins = {name: digest for digest, name in (line.split() for line in manifest.decode().splitlines())}
    home = work / "session"
    tools = home / "bin"
    tools.mkdir(parents=True)
    (home / "scratch").mkdir()
    for name, digest in pins.items():
        target = tools / name
        target.write_bytes(read(commands / name, digest))
        target.chmod(0o400 if name == "commands.sha256" else 0o500)
    tools.chmod(0o500)
    rustc = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(rustc.startswith("rustc 1.95.0 "), "use Runtime's Rust compiler")
    subprocess.run([
        "rustc", "--edition=2021", "-Dwarnings", "-Cstrip=symbols", "-L", f"dependency={deps}",
        *dependencies(runtime, deps), "-o", home / "server", HERE / "server.rs",
    ], cwd=work, env={"PATH": os.environ["PATH"]}, timeout=180, check=True)
    (home / "server").chmod(0o500)
    home.chmod(0o500)
    return home, pins, rustc


def direct(home, args=None):
    """Fixed known-good examples only. Treat every product as opaque data."""
    command = [home / "bin/hia-x64"]
    raw = b""
    if args is None:
        command.append("--describe")
    else:
        raw = args["source"].encode()
        command.append(args["mode"])
        if args["mode"] == "exports":
            command += [str(args["max_bytes_per_buffer"]), ",".join(args["exports"])]
    result = subprocess.run(command, input=raw, cwd=home, capture_output=True, timeout=45,
                            env={"LC_ALL": "C", "TMPDIR": str(home / "scratch")})
    require(result.returncode == 0 and result.stdout and not result.stderr, "reference CLI failed")
    return result.stdout


def inspect(data, mode):
    if mode in ("flat", "bounded-flat"):
        require(data[:4] == bytes.fromhex("554889e5"), "flat prologue")
        return "x86_64-flat"
    require(data[:7] == bytes.fromhex("7f454c46020101"), "ELF64 identity")
    kind, machine, version = struct.unpack_from("<HHI", data, 16)
    require(machine == 62 and version == 1, "wrong machine or version")
    if mode == "exec-wide":
        require(kind == 2 and struct.unpack_from("<Q", data, 32)[0] == 64, "expected ET_EXEC")
        return "elf64-executable"
    require(kind == 1 and 64 <= struct.unpack_from("<Q", data, 40)[0] < len(data), "expected ET_REL")
    return "elf64-relocatable"


def observe(home, pins, scan):
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure

    expected = json.loads((HERE / "tools.json").read_bytes())
    refused, errors, products = {}, {}, {}
    with MCPStdio([str(home / "server")], cwd=home.parent, env={"PATH": ""}, timeout=55) as client:
        info = client.initialized
        require(info["protocolVersion"] == "2025-03-26" and info["capabilities"] == {"tools": {}},
                "wrong protocol negotiation")
        listed = client.list_tools()
        require(listed == expected and [t["name"] for t in listed] == [DESCRIBE, ASSEMBLE],
                "advertised catalog differs")
        schemas = {}
        for tool in listed:
            for field in ("inputSchema", "outputSchema"):
                Draft202012Validator.check_schema(tool[field])
                schemas[tool["name"], field] = Draft202012Validator(tool[field])

        def call(name, args, reject=False):
            schemas[name, "inputSchema"].validate(args)
            reply = client.rpc("tools/call", {"name": name, "arguments": args})
            value = reply["structuredContent"]
            schemas[name, "outputSchema"].validate(value)
            text, = reply["content"]
            require(text["type"] == "text" and json.loads(text["text"]) == value
                    and reply["isError"] is reject, "text, structured result or error flag differs")
            require(not list((home / "scratch").iterdir()), "scratch not empty after call")
            return value

        description = call(DESCRIBE, {})
        require(description["cli"] == json.loads(direct(home)) and description["toolchain_sha256"] == BUNDLE
                and description["emitter_sha256"] == pins["emit"], "CLI description changed")
        examples = {row["mode"]: row for row in description["examples"]}
        require(set(examples) == {"elf", "flat", "bounded-flat", "exec-wide", "exports", "v6-elf"},
                "missing mode example")

        def compare(label, args, pin=None):
            reference = direct(home, args)
            fmt = inspect(reference, args["mode"])
            digest = sha(reference)
            require(pin is None or pin == digest, "corpus digest changed")
            joined, pages = bytearray(), 0
            while len(joined) < len(reference):
                offset = len(joined)
                page = call(ASSEMBLE, args if not offset else dict(args, offset=offset))
                require(page["status"] == "assembled" and page["mode"] == args["mode"]
                        and page["format"] == fmt and page["total_bytes"] == len(reference)
                        and page["toolchain_sha256"] == BUNDLE and page["emitter_sha256"] == pins["emit"]
                        and page["source_sha256"] == sha(args["source"].encode()) and page["sha256"] == digest
                        and page["offset"] == offset and not page["executed"] and not page["proof_included"],
                        "wrong artifact binding")
                chunk = bytes.fromhex(page["bytes_hex"])
                end = min(offset + args.get("length", 4096), len(reference))
                require(chunk == reference[offset:end] and page["next_offset"] ==
                        (end if end < len(reference) else None), "incorrect page or cursor")
                joined.extend(chunk)
                pages += 1
            require(joined == reference and sha(joined) == digest, "assembled bytes differ")
            products[label] = {"format": fmt, "bytes": len(reference), "pages": pages, "sha256": digest,
                               "source_sha256": sha(args["source"].encode())}

        for name, args in examples.items():
            compare(name, args)
        scan_args = {"mode": "exports", "exports": ["count_lf", "count_starts"],
                     "max_bytes_per_buffer": 1048576, "source": scan}
        compare("scan128_v1", scan_args, SCAN_OBJECT)
        padded = scan + " " * (131072 - len(scan.encode()))
        last_byte = call(ASSEMBLE, dict(scan_args, source=padded, offset=10415, length=1))
        require(last_byte["sha256"] == SCAN_OBJECT and last_byte["next_offset"] is None
                and last_byte["source_sha256"] == sha(padded.encode())
                and last_byte["bytes_hex"] == direct(home, scan_args)[-1:].hex(), "input limit")
        # The client supplies the edit. This comparison makes no speed or proof claim.
        elf = examples["elf"]
        split = elf["source"].replace("delta:u8 = const 51", "delta:u8 = const 50").replace(
            "ret(result)", "one:u8 = const 1\n  final:u8 = int.add.wrap(result,one)\n  ret(final)")
        compare("split_add_v2", dict(elf, source=split, length=277))
        require(products["elf"]["sha256"] != products["split_add_v2"]["sha256"], "edit had no effect")

        def bad_rpc(label, name, args, code=-32602):
            try:
                client.rpc("tools/call", {"name": name, "arguments": args})
            except QualificationFailure:
                reply = client.protocol_records[-1]["response"]
                require(reply["error"]["code"] == code and "result" not in reply, "bad RPC refusal")
                errors[label] = code
            else:
                raise ValueError("unexpected RPC admission: " + label)

        for name in ("hia_slot_status", "shell", "hia_adopt", "hia_x64_run"):
            bad_rpc(name, name, {}, -32601)
        bad_rpc("describe_parameters", DESCRIBE, {"path": "unused"})
        loans = examples["exports"]
        for label, args in {
            "no_mode": {"source": elf["source"]},
            "unspecified_target": dict(elf, mode="auto"),
            "extra_argument": dict(elf, path="unused"),
            "empty_source": dict(elf, source=""),
            "too_many_bytes": dict(elf, source="é" * 65537),
            "nul": dict(elf, source=elf["source"] + chr(0)),
            "empty_exports": dict(loans, exports=[]),
            "duplicate_name": dict(loans, exports=["count", "count"]),
            "invalid_name": dict(loans, exports=["not a name"]),
            "missing_extent": {k: v for k, v in loans.items() if k != "max_bytes_per_buffer"},
            "wrong_extent_type": dict(loans, max_bytes_per_buffer=True),
            "large_extent": dict(loans, max_bytes_per_buffer=1048577),
            "unexpected_exports": dict(elf, exports=["shift"]),
            "negative_offset": dict(elf, offset=-1),
            "large_page": dict(elf, length=4097),
            "zero_page": dict(elf, length=0),
        }.items():
            bad_rpc(label, ASSEMBLE, args)
        for label, args in {
            "syntax": dict(elf, source="hia-asm.v2 incomplete\n"),
            "bad_ssa": dict(elf, source=elf["source"].replace("ret(result)", "ret(missing)")),
            "wrong_mode": dict(elf, mode="flat"),
            "wrong_version": dict(elf, mode="v6-elf"),
            "unknown_export": dict(loans, exports=["absent"]),
            "two_manifests": dict(loans, source=elf["source"], exports=["shift"]),
            "offset_at_end": dict(elf, offset=products["elf"]["bytes"]),
        }.items():
            refused[label] = call(ASSEMBLE, args, True)["reason"]
            expected = "offset_out_of_range" if label == "offset_at_end" else "source_or_mode_rejected"
            require(refused[label] == expected, "incorrect assembly refusal")
        require(call(ASSEMBLE, elf)["sha256"] == products["elf"]["sha256"], "recovery changed output")
        require(not client.stderr(), "unexpected server diagnostics")
        count = len(client.protocol_records)
    require(client.process.returncode == 0, "unclean EOF")
    return {"tools": [DESCRIBE, ASSEMBLE], "protocol": info["protocolVersion"],
            "requests": count, "at_source_limit_bytes": len(padded.encode()),
            "matches_direct_cli": products, "rpc_errors": errors,
            "rejected_without_artifact": refused, "clean_eof": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime-root", "hepta-root", "bin", "deps", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    roots = [p.resolve(strict=True) for p in (args.runtime_root, args.hepta_root, args.bin, args.deps)]
    runtime, hepta, commands, deps = roots
    work = args.work.resolve()
    require(not any(p in work.parents for p in [HERE, *roots]), "use private scratch space")
    os.umask(0o077)
    work.mkdir(mode=0o700)
    read(hepta / "tools/hia_agent_native_transport.py", CLIENT)
    scan = read(hepta / "benchmarks/hia_source_scan_plan/scan128.hepta", SCAN)
    sys.path.insert(0, str(hepta))
    home, pins, rustc = build(runtime, deps, commands, work)
    results = observe(home, pins, scan.decode())
    for name, digest in pins.items():
        read(home / "bin" / name, digest)
    require(not list((home / "scratch").iterdir()), "leftover session files")
    print(json.dumps({"schema": "hepta.runtime.hia-x64-mcp.v1", "scope": "offline_assembly_only",
        "rustc": rustc, "rmcp": "3.9.0", "toolchain_sha256": BUNDLE, "emitter_sha256": pins["emit"],
        "product_execution": False, "proof_generated": False, "production_registered": False,
        "server_inputs_sha256": {p.name: sha(p.read_bytes()) for p in sorted(HERE.iterdir())
                                 if p.suffix in (".rs", ".json") and p.name != "observed.json"},
        "empty_scratch_after_calls": True, **results}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
