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
DESCRIBE = "hia_portable_describe"
ASSEMBLE = "hia_portable_assemble"
BUNDLE = "7519440507ff8a4968fec7da693f26c9aedf5a65b298f757c64a5e41acffcbb5"
LOCK = "d3cda2ac15280c6c5dc864dee1a2eb8481ccbca790d71c54d7ed698c12e79050"
CLIENT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"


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
        target.chmod(0o500)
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


CORPUS = "073811e19b64c9a845969a13b726f26fd9bd66293ba897dff322e212a47873e9"
MIX = "aa4d272cd6c706499fc27c41197ccc333cbd0444c6b61abbbe2da9b7eba55612"
MIX_OBJECTS = "66479e3033fd4d7fd8f2703e2d0c101acea5033095d7b00627416898d09aeb2c"
TARGETS = {
    "x86_64-unknown-linux-gnu": ("x86_64", "linux-gnu", "ELF64", None),
    "aarch64-unknown-linux-gnu": ("aarch64", "linux-gnu", "ELF64", None),
    "aarch64-linux-android": ("aarch64", "android", "ELF64", None),
    "arm64-apple-macos13": ("aarch64", "macos", "Mach-O", 13),
    "arm64-apple-ios16.0": ("aarch64", "iphoneos", "Mach-O", 16),
}
X64, LINUX, ANDROID, MAC, IOS = TARGETS


def direct(home, target="--describe", source=b""):
    result = subprocess.run([home / "bin/hia-assemble", target], input=source, cwd=home,
                            capture_output=True, timeout=45,
                            env={"LC_ALL": "C", "TMPDIR": str(home / "scratch")})
    require(result.returncode == 0 and result.stdout and not result.stderr, "reference CLI failed")
    return result.stdout


def text(obj, symbol, target):
    if target != X64:
        from experiments.hia_arm64_scalar_command.audit import bind
        return bind(obj, symbol, target)
    header = struct.unpack_from("<16sHHIQQQIHHHHHH", obj)
    require(header[0][:7] == b"\x7fELF\x02\x01\x01" and header[1:4] == (1, 62, 1)
            and header[-3:] == (64, 7, 4), "x64 ELF identity")
    sections = [struct.unpack_from("<IIQQQQIIQQ", obj, header[6]+i*64) for i in range(7)]
    names = sections[4][4]
    start, size = sections[1][4:6]
    require(obj[names+1:].startswith(b".text\x00") and sections[1][:3] == (1, 1, 6)
            and start == 64 and size > 0, "x64 text")
    name, kind, vis, idx, address, length = struct.unpack_from("<IBBHQQ", obj, sections[2][4]+48)
    require((kind, vis, idx) == (18, 0, 1) and 0 < address < size and address+length == size
            and obj[sections[3][4]+name:].startswith(symbol.encode()+b"\0"), "x64 export")
    return obj[start:start+size]


def observe(home, pins, corpus):
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure
    from experiments.hia_arm64_scalar_assembly.audit import spellings, fixtures

    expected = json.loads((HERE / "tools.json").read_bytes())
    refused, errors, programs, records = {}, {}, [], []
    mix = read(HERE / "mix.hepta", MIX).decode()
    mix_pins = {name.removesuffix(".o"): digest for digest, name in (
        line.split() for line in read(HERE / "mix.sha256", MIX_OBJECTS).decode().splitlines())}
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
            message, = reply["content"]
            require(message["type"] == "text" and json.loads(message["text"]) == value
                    and reply["isError"] is reject, "wire content or error flag differs")
            require(not list((home / "scratch").iterdir()), "scratch not empty after call")
            return value

        description = call(DESCRIBE, {})
        profiles = [{"target": t, "architecture": arch, "platform": system, "object_format": fmt,
                     "minimum_os_major": major} for t, (arch, system, fmt, major) in TARGETS.items()]
        require(description["cli"] == json.loads(direct(home))
                and description["toolchain_sha256"] == BUNDLE
                and description["profiles"] == profiles, "discovery disagreement")
        example = description["example"]
        targets = [{"target": t} for t in TARGETS]
        require(example == {"source": mix, "targets": targets}, "wrong example")
        claims = {}
        for p in profiles:
            claim = {k: p[k] for k in ("architecture", "platform", "object_format")}
            if p["minimum_os_major"]:
                claim["os_major"] = p["minimum_os_major"]
            claims[p["target"]] = claim

        def compare(args, symbol, expected_digests=None):
            result = call(ASSEMBLE, args)
            source = args["source"].encode()
            require(result["status"] == "assembled" and result["export"] == symbol
                    and result["source_sha256"] == sha(source) and result["toolchain_sha256"] == BUNDLE,
                    "wrong object binding")
            require(result["deployability"] == "unknown" and not any(result[k] for k in
                    ("device_verified", "executed", "execution_authorized", "linked", "proof_included")),
                    "unexpected claim about product")
            objects = {}
            for selection, row in zip(args["targets"], result["objects"], strict=True):
                target = selection["target"]
                emitter = pins["elf"] if target == X64 else pins["command"]
                device = selection.get("device")
                kind = "matched_claim_only" if device else "unspecified"
                require(row["target"] == target and row["device"] == device and row["declaration"] == kind
                        and row["object_format"] == TARGETS[target][2] and row["emitter_sha256"] == emitter,
                        "profile mismatch")
                obj = bytes.fromhex(row["bytes_hex"])
                require(len(obj) == row["size"] and sha(obj) == row["sha256"]
                        and obj == direct(home, target, source), "different direct object")
                if expected_digests:
                    require(sha(obj) == expected_digests[target], "different pinned object")
                body = text(obj, symbol, target)
                require(row["text_bytes"] == len(body) and row["text_sha256"] == sha(body), "text range")
                objects[target] = {k: row[k] for k in ("size", "sha256", "text_bytes", "text_sha256")}
                records.append([sha(source), target, sha(obj), sha(body)])
            if len(objects) == 5:
                require(objects[LINUX] == objects[ANDROID]
                        and objects[IOS]["sha256"] != objects[MAC]["sha256"]
                        and len({objects[t]["text_sha256"] for t in TARGETS if t != X64}) == 1,
                        "ARM64 identity")
            return objects

        demo = compare(example, "mix_byte", mix_pins)
        declarations = [{"target": t, "device": claims[t]} for t in reversed(TARGETS)]
        require(compare(dict(example, targets=declarations), "mix_byte", mix_pins) == demo,
                "claims changed output")
        newer = {"target": IOS, "device": dict(claims[IOS], os_major=17)}
        compare(dict(example, targets=[newer]), "mix_byte", mix_pins)
        edited = mix.replace("const 7", "const 8")
        edit = compare(dict(example, source=edited), "mix_byte")
        require(all(edit[t]["sha256"] != demo[t]["sha256"] for t in TARGETS), "edit ignored")

        # Exercise the actual upper operation count with a dependent chain.
        more = []
        last = "result"
        for i in range(60):
            more.append(f"  n{i}:u8 = int.add.wrap({last},offset)\n")
            last = f"n{i}"
        chain = mix.replace("  ret(result)", "".join(more) + f"  ret({last})")
        limit = compare(dict(example, source=chain), "mix_byte")
        require(all(limit[t]["text_bytes"] > demo[t]["text_bytes"] for t in TARGETS),
                "missing operations")

        rows = fixtures()
        require(len(rows) == len(corpus["programs"]) == 11, "unexpected fixture count")
        for fixture, reference in zip(rows, corpus["programs"], strict=True):
            symbol = fixture["name"]
            doc = fixture["document"]
            doc["exports"] = [symbol]
            first, second = spellings(doc)
            require(reference["name"] == symbol and sha(first) == reference["v1"]
                    and sha(second) == reference["v2"], "source corpus")
            before = compare(dict(example, source=first.decode()), symbol, reference["objects"])
            after = compare(dict(example, source=second.decode()), symbol, reference["objects"])
            require(before == after, "spelling disagreement")
            programs.append(symbol)

        def bad_rpc(label, name, args, code=-32602):
            try:
                client.rpc("tools/call", {"name": name, "arguments": args})
            except QualificationFailure:
                reply = client.protocol_records[-1]["response"]
                require(reply["error"]["code"] == code and "result" not in reply, "protocol refusal")
                errors[label] = code
            else:
                raise ValueError("unexpected admission: " + label)

        for name in ("hia_slot_status", "hia_discover_devices", "hia_deploy", "hia_run"):
            bad_rpc(name, name, {}, -32601)
        bad_rpc("describe_arguments", DESCRIBE, {"target": X64})
        for label, args in {
            "no_source": {"targets": targets},
            "empty_source": dict(example, source=""),
            "oversize": dict(example, source="a" * 4097),
            "nul": dict(example, source=mix + chr(0)),
            "unexpected_path": dict(example, path="unused"),
            "no_target": {"source": mix},
            "empty_targets": dict(example, targets=[]),
            "auto_target": dict(example, targets=[{"target": "auto"}]),
            "simulator_target": dict(example, targets=[{"target": IOS + "-simulator"}]),
            "six_entries": dict(example, targets=targets + [newer]),
            "same_target_other_device": dict(example, targets=[targets[-1], newer]),
            "device_null": dict(example, targets=[{"target": IOS, "device": None}]),
            "unknown_device_field": dict(example, targets=[{"target": IOS, "device":
                                                            dict(claims[IOS], verified=True)}]),
        }.items():
            bad_rpc(label, ASSEMBLE, args)

        def reject(label, args, reason, failed=None):
            value = call(ASSEMBLE, args, True)
            require(value == {"status": "rejected", "reason": reason, "target": failed}, "partial output")
            refused[label] = reason

        # The x64 emitter accepts this export. The ARM64 scalar profile
        # reserves it. A later refusal must suppress the earlier good object.
        reserved = dict(example, source=mix.replace("mix_byte", "main"))
        single = compare(dict(reserved, targets=targets[:1]), "main")
        reject("later_target_refused_main", reserved, "assembler_refusal", LINUX)

        pairs = 0
        for target in TARGETS:
            for other, device in claims.items():
                if target != other:
                    wrong = dict(example, targets=[{"target": target, "device": device}])
                    value = call(ASSEMBLE, wrong, True)
                    require(value == {"status": "rejected", "reason": "declared_profile_mismatch",
                                      "target": target}, "mismatched target/device declaration")
                    pairs += 1
        require(pairs == 20, "declaration matrix")
        for label, target, bad in (
            ("ios_simulator", IOS, dict(claims[IOS], platform="iphonesimulator")),
            ("ios_too_old", IOS, dict(claims[IOS], os_major=15)),
            ("unknown_ios_version", IOS, {k: v for k, v in claims[IOS].items() if k != "os_major"}),
            ("macos_too_old", MAC, dict(claims[MAC], os_major=12)),
            ("wrong_architecture", ANDROID, dict(claims[ANDROID], architecture="x86_64")),
            ("wrong_container", ANDROID, dict(claims[ANDROID], object_format="Mach-O")),
            ("linux_elf_for_android", ANDROID, claims[LINUX]),
            ("unknown_android_version_gate", ANDROID, dict(claims[ANDROID], os_major=15)),
        ):
            selection = [targets[0], {"target": target, "device": bad}]
            reject(label, dict(example, targets=selection), "declared_profile_mismatch", target)

        for label, source in {
            "truncated": mix[:-4],
            "wrong_symbol": mix.replace("exports(mix_byte)", "exports(other)"),
            "checked_arithmetic": mix.replace("int.mul.wrap", "int.mul.checked"),
            "wrong_effects": mix.replace("effects()", "effects(trap)"),
            "out_of_range": mix.replace("const 7", "const 256"),
            "unknown_value": mix.replace("ret(result)", "ret(unknown)"),
            "type_mismatch": mix.replace("offset:u8", "offset:u32"),
            "too_many_args": mix.replace("x:u8", "x:u8,a:u8,b:u8,c:u8,d:u8,e:u8,f:u8"),
            "too_many_ops": chain.replace("  ret(n59)", "  n60:u8 = const 1\n  ret(n59)"),
        }.items():
            reject(label, dict(example, source=source), "outside_portable_subset")
        require(compare(example, "mix_byte", mix_pins) == demo, "recovery changed output")
        require(not client.stderr(), "unexpected server diagnostics")
        count = len(client.protocol_records)
    require(client.process.returncode == 0, "unclean EOF")
    return {"tools": [DESCRIBE, ASSEMBLE], "protocol": info["protocolVersion"],
            "requests": count, "profiles": profiles, "mix": demo, "mix_source_sha256": MIX,
            "edited_mix_source_sha256": sha(edited.encode()), "edited_mix": edit,
            "later_refusal_control": {"x64_main_only": single[X64], "first_refusal": LINUX,
                                      "objects_released_on_multi_target_failure": 0},
            "at_64_ops_object_sizes": {k: v["size"] for k, v in limit.items()},
            "mismatched_device_target_pairs_refused": pairs, "matching_claims_checked": len(claims),
            "matching_cli_objects": len(records), "source_target_object_text_ledger_sha256":
                sha(json.dumps(records, separators=(",", ":")).encode()),
            "corpus_report_sha256": CORPUS, "matched_both_spellings_all_five_targets": programs,
            "matched_corpus_objects": len(programs) * 2 * len(TARGETS), "rpc_errors": errors,
            "rejected_without_artifact": refused, "clean_eof": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("runtime-root", "hepta-root", "bin", "deps", "work"):
        parser.add_argument("--" + key, type=Path, required=True)
    args = parser.parse_args()
    require(sys.flags.isolated and sys.dont_write_bytecode and not sys.flags.optimize, "use python -IB")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ), "clear HIA selectors")
    roots = [p.resolve(strict=True) for p in (args.runtime_root, args.hepta_root, args.bin, args.deps)]
    runtime, hepta, commands, deps = roots
    work = args.work.resolve()
    require(not any(p in work.parents for p in [HERE, *roots]), "use private scratch space")
    os.umask(0o077)
    work.mkdir(mode=0o700)
    read(hepta / "tools/hia_agent_native_transport.py", CLIENT)
    corpus = json.loads(read(hepta / "experiments/hia_portable_assembly/result.json", CORPUS))
    sys.path.insert(0, str(hepta))
    home, pins, rustc = build(runtime, deps, commands, work)
    results = observe(home, pins, corpus)
    for name, digest in pins.items():
        read(home / "bin" / name, digest)
    require(not list((home / "scratch").iterdir()), "leftover session files")
    print(json.dumps({"schema": "hepta.runtime.hia-portable-mcp.v1", "scope": "offline_assembly_only",
        "rustc": rustc, "rmcp": "3.9.0", "toolchain_sha256": BUNDLE, "assembler_pins": pins,
        "artifact_execution": False, "device_probe": False, "deployability": "unknown",
        "proof_generated": False, "production_registered": False,
        "server_inputs_sha256": {p.name: sha(p.read_bytes()) for p in sorted(HERE.iterdir())
                                 if p.suffix in (".rs", ".json", ".hepta") and p.name != "observed.json"},
        "empty_scratch_after_calls": True, **results}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
