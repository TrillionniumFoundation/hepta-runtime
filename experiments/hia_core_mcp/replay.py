# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Live MCP, per-stage HIA and full CLI comparisons. No generated object is executed."""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parent))
from build import ASSEMBLE, BASE, BUNDLE, CORE, DERIVED, DESCRIBE, HERE, build, catalog, require, sha

LEGACY = "1044e28ea68a18d6a0681cff9cd5f835e26e91c9a669dab01256b9592f64ca51"
OBJECT = "c198dc4206c45c84ef270bd07b50b8a5f7e3b69fbc0d8132cb1680aa290059ee"


def stage(home, tool, source, *args):
    p = subprocess.run([home / "bin" / tool, *args], input=source, cwd=home,
                       env={"PATH": "", "LC_ALL": "C", "TMPDIR": str(home / "scratch")},
                       timeout=130, check=True, capture_output=True)
    require(not p.stderr, "unexpected HIA diagnostic")
    return p.stdout


def symbols(raw):
    table = struct.unpack_from("<Q", raw, 40)[0]
    sections = [struct.unpack_from("<IIQQQQIIQQ", raw, table + 64*i)
                for i in range(struct.unpack_from("<H", raw, 60)[0])]
    sym, = [s for s in sections if s[1] == 2]
    strings = sections[sym[6]]
    names = raw[strings[4]:strings[4]+strings[5]]
    result = {"exports": [], "imports": []}
    require(sym[9] == 24 and sym[5] % 24 == 0, "unexpected ELF symbols")
    for i in range(sym[4], sym[4]+sym[5], 24):
        index, kind, _, section, _, _ = struct.unpack_from("<IBBHQQ", raw, i)
        if kind == 18:
            require(section in (0, 1), "unexpected function section")
            symbol = names[index:names.index(0, index)].decode("ascii")
            result["exports" if section else "imports"].append(symbol)
    return result


def check_stages(helper, home, args):
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program import verify_program

    raw = args["source"].encode()
    mode = args["mode"].removeprefix("core-")
    extra = [str(args["max_bytes_per_buffer"]), ",".join(args["exports"])] if mode == "exports" else []
    obj = stage(home, "hia-json-core", raw, mode, *extra)
    require(stage(home, "admit4", raw) == b"", "original admission")
    promoted = stage(home, "version", raw)
    require(stage(home, "admit4", promoted) == b"", "promoted admission")
    original = verify_program(json.loads(raw)).as_dict()
    version = original["schema"]
    target = version if version.endswith(".v9") else "hepta.hia.program.v8"
    require(promoted == raw.replace(version.encode(), target.encode()), "version changed payload")
    expected = verify_program(dict(original, schema=target))
    renderer = "render-flat" if mode == "exports" else "render"
    text = stage(home, renderer, promoted)
    require(assemble_program(text).canonical_bytes == expected.canonical_bytes, "different rendered Core")
    rendered = dict(args, mode=mode, source=text.decode())
    require(obj == helper.direct(home, rendered), "rendered text and Core routes differ")
    helper.inspect(obj, "elf")
    names = symbols(obj)
    require(sorted(names["exports"]) == sorted(args.get("exports") or original["exports"]),
            "wrong exported symbol list")
    return obj, {"input_schema": version, "output_schema": target, "admissions": 2,
                 "version_output_sha256": sha(promoted), "canonical_sha256": expected.sha256,
                 "renderer": renderer, "text_sha256": sha(text), "text_bytes": len(text), **names}


def observe(helper, home, frozen, base, legacy, scan):
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure

    original = json.loads((base / "observed.json").read_bytes())["matches_direct_cli"]
    require(len(legacy) == 143935, "legacy size")
    products, errors, refused = {}, {}, {}
    with MCPStdio([str(home / "server")], cwd=home.parent, env={"PATH": ""}, timeout=140) as client:
        info = client.initialized
        require(info["protocolVersion"] == "2025-03-26" and info["capabilities"] == {"tools": {}},
                "protocol negotiation")
        listed = client.list_tools()
        require(listed == catalog(base), "catalog")
        schema = {}
        for tool in listed:
            for key in ("inputSchema", "outputSchema"):
                Draft202012Validator.check_schema(tool[key])
                schema[tool["name"], key] = Draft202012Validator(tool[key])

        def call(name, args, reject=False):
            schema[name, "inputSchema"].validate(args)
            reply = client.rpc("tools/call", {"name": name, "arguments": args})
            result = reply["structuredContent"]
            schema[name, "outputSchema"].validate(result)
            content, = reply["content"]
            require(reply["isError"] is reject and content["type"] == "text"
                    and json.loads(content["text"]) == result, "wire contents")
            require(not any((home / "scratch").iterdir()), "nested scratch not cleared")
            return result

        description = call(DESCRIBE, {})
        require(description["cli"] == json.loads(helper.direct(home))
                and description["toolchain_sha256"] == BUNDLE
                and description["emitter_sha256"] == frozen["emit"]
                and description["core_cli_sha256"] == frozen["hia-json-core"]
                and description["admit4_sha256"] == frozen["admit4"]
                and description["version_sha256"] == frozen["version"], "discovery")
        examples = {e["mode"]: e for e in description["examples"]}
        require(set(examples) == {"flat", "elf", "exports", "bounded-flat", "exec-wide", "v6-elf",
                                  *CORE}, "modes")
        for key, renderer in zip(CORE, ["render", "render-flat"], strict=True):
            require(description["core_routes"][key] == ["admit4", "version", "admit4", renderer,
                    "hia-x64 " + key.removeprefix("core-")], "Core route declaration")

        def compare(label, args, expected):
            core = args["mode"] in CORE
            entry = "hia-json-core" if core else "hia-x64"
            if core:
                obj, evidence = check_stages(helper, home, args)
            else:
                obj, evidence = helper.direct(home, args), {}
            fmt = helper.inspect(obj, args["mode"])
            require(sha(obj) == expected, "unexpected direct output")
            source = args["source"].encode()
            joined = bytearray()
            pages = []
            while len(joined) < len(obj):
                start = len(joined)
                end = min(start + args.get("length", 4096), len(obj))
                page = call(ASSEMBLE, dict(args, offset=start))
                require(page["status"] == "assembled" and page["entrypoint"] == entry
                        and page["entrypoint_sha256"] == frozen[entry]
                        and page["target"] == "x86_64-unknown-linux-gnu" and page["format"] == fmt
                        and page["mode"] == args["mode"] and page["exports"] == args.get("exports")
                        and page["max_bytes_per_buffer"] == args.get("max_bytes_per_buffer")
                        and page["toolchain_sha256"] == BUNDLE and page["emitter_sha256"] == frozen["emit"]
                        and page["sha256"] == expected and page["source_sha256"] == sha(source)
                        and page["executed"] is False and page["proof_included"] is False
                        and page["total_bytes"] == len(obj) and page["offset"] == start
                        and page["next_offset"] == (end if end < len(obj) else None), "page identity")
                chunk = bytes.fromhex(page["bytes_hex"])
                require(chunk == obj[start:end], "page bytes")
                joined.extend(chunk)
                pages.append(sha(chunk))
            require(joined == obj and sha(joined) == expected, "reassembly")
            products[label] = {
                "mode": args["mode"], "entrypoint": entry, "format": fmt, "source_sha256": sha(source),
                "source_bytes": len(source), "object_bytes": len(obj), "object_sha256": expected,
                "page_count": len(pages), "page_sha256": pages, **evidence,
            }

        for mode, args in examples.items():
            compare(mode, args, original[mode.removeprefix("core-")]["sha256"])
        elf, exports = (examples[mode] for mode in CORE)
        # Hold the same byte function fixed as the primitive schema changes.
        version_checks = {}
        for n in range(1, 10):
            args = dict(elf, source=elf["source"].replace(".v1\"", f'.v{n}"'))
            obj, facts = check_stages(helper, home, args)
            page = call(ASSEMBLE, args)
            require(page["source_sha256"] == sha(args["source"].encode()) and page["next_offset"] is None
                    and bytes.fromhex(page["bytes_hex"]) == obj and page["sha256"] == sha(obj)
                    and sha(obj) == products["elf"]["object_sha256"], "schema comparison")
            version_checks[facts["input_schema"]] = facts["output_schema"]
        require(len(version_checks) == 9, "schema sweep")

        # The transport limit is independent of each native frontend's
        # internal bounds. Use the original v1 boundary fixture for text.
        scan_args = {"mode": "exports", "exports": ["count_lf", "count_starts"],
                     "max_bytes_per_buffer": 1048576, "source": scan.decode()}
        for sample, maximum, digest in ((scan_args, 131072, helper.SCAN_OBJECT),
                                        (elf, 262144, products["elf"]["object_sha256"])):
            source = sample["source"]
            padded = source + " " * (maximum - len(source.encode()))
            expected = helper.direct(home, scan_args if sample == scan_args else examples["elf"])
            page = call(ASSEMBLE, dict(sample, source=padded, offset=len(expected)-1, length=1))
            require(page["source_sha256"] == sha(padded.encode()) and page["next_offset"] is None
                    and page["sha256"] == digest == sha(expected) and page["bytes_hex"] == expected[-1:].hex(),
                    "source or page boundary")

        def bad_rpc(label, name, args, code=-32602):
            try:
                client.rpc("tools/call", {"name": name, "arguments": args})
            except QualificationFailure:
                reply = client.protocol_records[-1]["response"]
                require(reply["error"]["code"] == code and "result" not in reply, "RPC refusal")
                errors[label] = code
            else:
                raise ValueError("unexpected admission: " + label)

        for name in ("hia_x64_assemble", "hia_slot_status", "hia_run", "hia_deploy"):
            bad_rpc(name, name, {}, -32601)
        bad_rpc("describe_with_source", DESCRIBE, elf)
        for label, args in {
            "core_oversize": dict(elf, source=" " * 262145),
            "core_multibyte_oversize": dict(elf, source="é" * 131073),
            "text_oversize": dict(examples["elf"], source=" " * 131073),
            "nul": dict(elf, source=elf["source"] + chr(0)),
            "empty": dict(elf, source=""),
            "source_as_object": dict(elf, source=json.loads(elf["source"])),
            "path": dict(elf, path="unused"),
            "command": dict(elf, command="unused"),
            "missing_mode": {"source": elf["source"]},
            "no_core_flat": dict(elf, mode="core-flat"),
            "no_core_exec": dict(elf, mode="core-exec-wide"),
            "unexpected_exports": dict(elf, exports=["shift"]),
            "missing_names": dict(elf, mode="core-exports", max_bytes_per_buffer=32),
            "missing_limit": dict(elf, mode="core-exports", exports=["shift"]),
            "duplicate_names": dict(exports, exports=["count", "count"]),
            "invalid_name": dict(exports, exports=["bad name"]),
            "large_limit": dict(exports, max_bytes_per_buffer=1048577),
            "negative_offset": dict(elf, offset=-1),
            "oversize_page": dict(elf, length=4097),
            "empty_page": dict(elf, length=0),
        }.items():
            bad_rpc(label, ASSEMBLE, args)

        for label, args in {
            "text_as_core": dict(elf, source=examples["elf"]["source"]),
            "core_as_text": dict(elf, mode="elf"),
            "invalid_json": dict(elf, source="{"),
            "wrong_version": dict(elf, source=elf["source"].replace(".v1\"", '.v0"')),
            "escaped_name": dict(elf, source=elf["source"].replace("agent_choice", r"agent\u005fchoice")),
            "bad_operation": dict(elf, source=elf["source"].replace("int.add.wrap", "int.no.op")),
            "embedded_and_external_exports": dict(exports, source=elf["source"], exports=["shift"]),
            "no_exports": dict(elf, source=exports["source"]),
            "absent_export": dict(exports, exports=["missing"]),
            "offset_at_end": dict(elf, offset=808),
        }.items():
            got = call(ASSEMBLE, args, True)
            reason = {"offset_at_end": "offset_out_of_range", "core_as_text": "source_or_mode_rejected"
                      }.get(label, "core_admission_or_assembly_refused")
            require(got == {"status": "rejected", "reason": reason}, "unexpected refusal or output")
            refused[label] = reason
        require(call(ASSEMBLE, exports)["sha256"] == products["exports"]["object_sha256"],
                "failed to recover")
        padded_v2 = dict(examples["elf"], source=examples["elf"]["source"].ljust(131072))
        capacity = call(ASSEMBLE, padded_v2, True)
        require(capacity == {"status": "rejected", "reason": "assembler_capacity_exceeded"},
                "padded v2 refusal")
        refused["padded_v2_at_transport_limit"] = capacity["reason"]
        compare("legacy_core", {"mode": "core-elf", "source": legacy.decode()}, OBJECT)
        require(not client.stderr(), "server diagnostics")
        count = len(client.protocol_records)
    require(client.process.returncode == 0, "server EOF")
    return {"protocol": info["protocolVersion"], "requests": count, "tools": [DESCRIBE, ASSEMBLE],
            "core_routes": description["core_routes"], "same_function_schema_sweep": version_checks,
            "accepted_source_boundaries": {"text": 131072, "core": 262144},
            "matches_cli": products, "rpc_errors": errors, "rejected_without_artifact": refused,
            "empty_scratch_after_calls": True, "clean_eof": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime-root", "hepta-root", "bin", "deps", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    parser.add_argument("--base", type=Path, default=HERE.parent / "hia_x64_mcp")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selectors")
    roots = [p.resolve(strict=True) for p in
             (args.runtime_root, args.hepta_root, args.bin, args.deps, args.base)]
    runtime, hepta, commands, deps, base = roots
    work = args.work.resolve()
    require(not any(p in work.parents for p in [HERE, *roots]), "use separate private workspace")
    os.umask(0o077)
    work.mkdir(mode=0o700)
    helper, home, frozen, version = build(runtime, deps, commands, work, base)
    helper.read(hepta / "tools/hia_agent_native_transport.py", helper.CLIENT)
    legacy = helper.read(hepta / "tests/fixtures/hia_payload_bound/legacy_core.core.hepta", LEGACY)
    sys.path.insert(1, str(hepta))
    scan = helper.read(hepta / "benchmarks/hia_source_scan_plan/scan128.hepta", helper.SCAN)
    result = observe(helper, home, frozen, base, legacy, scan)
    for name, digest in frozen.items():
        helper.read(home / "bin" / name, digest)
    require(not any((home / "scratch").iterdir()), "scratch remains")
    print(json.dumps({"schema": "hepta.runtime.hia-core-mcp.v1", "rustc": version, "rmcp": "3.9.0",
                      "base_manifest_sha256": BASE, "derived_manifest_sha256": DERIVED,
                      "toolchain_sha256": BUNDLE, "emitter_sha256": frozen["emit"],
                      "admit4_sha256": frozen["admit4"], "version_sha256": frozen["version"],
                      "artifact_execution": False, "proof_generated": False,
                      "production_registered": False, **result}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
