# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build and exercise the two-tool standalone stdio endpoint. No artifact execution."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import sys

from jsonschema import Draft202012Validator

HERE = Path(__file__).resolve().parent
DESCRIBE, ASSEMBLE = "hia_mobile_describe", "hia_mobile_assemble"
FALLBACK = "ordinary-x86-64"
BUNDLE = "7edc39175d5fbc9b20e714a599842970735c0a3ff88160199ddf172ed76d36e5"
BASE = {
    "server.rs": "c0d207a7d0fdec446738c99a68a56bddb5d81d3ecfa02894c9a1bd5ce4ae730c",
    "backend.rs": "09e8654042a199d57d97edf79f2dd8fb1711fe3081908b6a43b3400c5c942e43",
    "tools.json": "71c7753c9a3d718b3075b3f8c1b7e6fe5a8ff1933391c79a2b7bc0363f146020",
    "replay.py": "1e5b2d1584f9d21679212c5f6eb504a38dc164bde31effa1c921f4e8abf0a613",
}
SRC = {
    "server.rs": "123f582bf807ce7b0a2ee1b789ff0ec3215f7a05f1aad5d8188fe55fe65a8681",
    "backend.rs": "b7af870409ffb163cd9f307a59d4020534022f8343b0591084261577de2ed359",
    "tools.json": "22886c55bc6d355d068d378093faedf84dcf3e6757a3d24ae1bfcc2d1177f764",
    "object.rs": "b6892e49c2086e66adafb274746969d42bc04de7fec6e0a753ea3821a98474e3",
    "subset.rs": "188749d73c6c7c1a752a63954b034d519583d9097915f1c2613901b38a5aa193",
    "scan.hepta": "00226eacc72933da08b0562669e3b70e6ee5fa152f9d5cb659b9fc8bc801a4b4",
    "files.sha256": BUNDLE,
}
EMITTER_SOURCE = "847ba6b7db7f5e7376e8ed9db1b2a67bccbdfe11a55aae792d64016688f4750b"
CLIENT = "86c100d949c1740f040e2aa3759b2709a0e5fb153a6c9860931fc67720e06dc4"
X86, ARM, ANDROID, MAC, IOS = TARGETS = (
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu", "aarch64-linux-android",
    "arm64-apple-macos13", "arm64-apple-ios16.0")
TAGS = dict(zip(TARGETS, ("x86_64g", "linux64", "android", "macos13", "ios16.0")))


def require(ok, why):
    if not ok:
        raise ValueError(why)


def sha(raw):
    return sha256(raw).hexdigest()


def read(path, pin):
    require(path.is_file() and not path.is_symlink(), path.name)
    raw = path.read_bytes()
    require(sha(raw) == pin, "identity changed for "+path.name)
    return raw


def native(path, data, code=0):
    result = subprocess.run([path], input=data, capture_output=True, env={}, timeout=30)
    require(result.returncode == code and bool(result.stdout) == (code == 0)
            and not result.stderr, (path.name, result.returncode))
    return result.stdout


def build(a):
    src = a.work / "src"
    src.mkdir()
    for name, pin in BASE.items():
        read(a.base / name, pin)
        if name == "replay.py":
            continue
        delta = HERE / (Path(name).stem + ".patch")
        subprocess.run(["/usr/bin/patch", "--batch", "--silent", "--fuzz=0", "-o", src/name,
                        a.base/name], input=delta.read_bytes(), check=True, cwd=a.work, timeout=10)
    for name, pin in SRC.items():
        if name not in BASE:
            origin = a.mobile if name == "scan.hepta" else HERE
            (src / name).write_bytes(read(origin / name, pin))
        read(src / name, pin)
    dependencies = runpy.run_path(str(a.base / "replay.py"))["dependencies"]
    pins = {name: pin for pin, name in (s.split() for s in (src / "files.sha256").read_text().splitlines())}
    home = a.work / "session"
    tools = home / "bin"
    tools.mkdir(parents=True)
    (home / "scratch").mkdir(mode=0o700)
    seed = tools / "hia-all"
    seed.write_bytes(read(a.seed, pins["hia-all"]))
    seed.chmod(0o500)
    emitter = tools / "native"
    emitter.write_bytes(native(seed, read(a.mobile / "native.hepta", EMITTER_SOURCE)))
    read(emitter, pins["native"])
    emitter.chmod(0o500)
    tools.chmod(0o500)
    rustc = subprocess.check_output(["rustc", "-V"], text=True).strip()
    require(rustc.startswith("rustc 1.95.0 "), "Runtime rustc 1.95.0 required")
    subprocess.run(["rustc", "--edition=2021", "-Dwarnings", "-Cstrip=symbols", "-L",
                    f"dependency={a.deps}", *dependencies(a.runtime_root, a.deps),
                    "-o", home/"server", "server.rs"], cwd=src, env={"PATH": os.environ["PATH"]},
                   timeout=180, check=True)
    (home / "server").chmod(0o500)
    home.chmod(0o500)
    return home, pins, rustc


def cli():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--base", type=Path, default=HERE.parent / "hia_multi_target_mcp")
    p.add_argument("--mobile", type=Path, help="Hepta experiments/hia_mobile_native")
    for key in ("runtime-root", "hepta-root", "deps", "seed", "work"):
        p.add_argument("--"+key, type=Path, required=True)
    a = p.parse_args()
    a.mobile = a.mobile or a.hepta_root / "experiments/hia_mobile_native"
    for k, path in vars(a).items():
        setattr(a, k, path.resolve())
    os.umask(0o077)
    a.work.mkdir()
    read(a.hepta_root / "tools/hia_agent_native_transport.py", CLIENT)
    sys.path.insert(0, str(a.hepta_root))
    return a


def text_range(raw, t, ordinary):
    from hepta.hia_arm64_object_format import _elf, bind_standalone_arm64_scalar_object
    from hepta.hia_safe_core_elf import _ELF

    if t == X86:
        elf = _ELF(raw, 1)
        body = elf.section(".text", 1)
        symbol = elf.symbols(".symtab")[-1]
        start = symbol["value"]
        require(symbol["name"] == "both" and symbol["info"] == 18 and symbol["shndx"] == 1
                and body["flags"] == 6 and start + symbol["size"] == len(body["data"])
                and (start > 0 if ordinary else start == 0), "x64 export")
        return body["data"]
    if t == ARM:
        return _elf(raw, "both")[0]
    return bind_standalone_arm64_scalar_object(raw, "both", t).text


def observe(a, home, pins):
    from tools.hia_agent_native_transport import MCPStdio, QualificationFailure

    src = a.work / "src"
    catalog = json.loads(read(src / "tools.json", SRC["tools.json"]))
    base = read(src / "scan.hepta", SRC["scan.hepta"]).decode()
    targets = [{"target": t} for t in TARGETS]
    failures, errors, rows = {}, {}, []
    successes = 0
    with MCPStdio([str(home / "server")], cwd=a.work, env={"PATH": ""}, timeout=55) as client:
        info = client.initialized
        require(info["protocolVersion"] == "2025-03-26" and info["capabilities"] == {"tools": {}}
                and info["serverInfo"]["name"] == "hia-mobile-offline", "negotiation")
        listed = client.list_tools()
        require(listed == catalog and [tool["name"] for tool in listed] == [DESCRIBE, ASSEMBLE],
                "tool discovery")
        schemas = {}
        for tool in listed:
            for key in ("inputSchema", "outputSchema"):
                Draft202012Validator.check_schema(tool[key])
                schemas[tool["name"], key] = Draft202012Validator(tool[key])

        def call(name, args, error=False):
            schemas[name, "inputSchema"].validate(args)
            reply = client.rpc("tools/call", {"name": name, "arguments": args})
            content, = reply["content"]
            result = reply["structuredContent"]
            require(content["type"] == "text" and json.loads(content["text"]) == result
                    and reply["isError"] is error, "inconsistent MCP reply")
            schemas[name, "outputSchema"].validate(result)
            require(not list((home / "scratch").iterdir()), "scratch not empty")
            return result

        desc = call(DESCRIBE, {})
        require(desc["toolchain_sha256"] == BUNDLE and desc["host"] == X86, "discovery")
        example = desc["example"]
        require(example == {"source": base, "mode": "simd", "targets": targets}, "executable example")
        fallback = desc["fallback"]
        require(fallback["mode"] == FALLBACK and fallback["targets"] == targets[:1]
                and fallback["automatic"] is False, "fallback policy")
        ordinary = dict(example, mode=fallback["mode"], targets=fallback["targets"])
        claims = {}
        for t, p in zip(TARGETS, desc["profiles"], strict=True):
            require(p["target"] == t, "target set")
            claim = {k: p[k] for k in ("architecture", "platform", "object_format")}
            if p["minimum_os_major"]:
                claim["os_major"] = p["minimum_os_major"]
            claims[t] = claim

        def compare(args, k):
            nonlocal successes
            result = call(ASSEMBLE, args)
            raw = args["source"].encode()
            require(result["status"] == "assembled" and result["export"] == "both"
                    and result["mode"] == args["mode"] and result["needle"] == k
                    and result["source_sha256"] == sha(raw) and result["toolchain_sha256"] == BUNDLE,
                    "wrong request binding")
            is_fallback = args["mode"] == FALLBACK
            emitter = "hia-all" if is_fallback else "native"
            output = {}
            for selection, item in zip(args["targets"], result["objects"], strict=True):
                t = selection["target"]
                device = selection.get("device")
                binding = "matched_claim_only" if device else "unspecified"
                require(item["target"] == t and item["object_format"] == claims[t]["object_format"]
                        and item["emitter_sha256"] == pins[emitter] and item["device"] == device
                        and item["declaration"] == binding, "wrong target binding")
                prefix = (b"HBE1" + struct.pack("<I", 65535) + b"exports(both)\n" if is_fallback
                          else (TAGS[t] + "\n").encode())
                require(item["frame_sha256"] == sha(prefix+raw), "changed wire source")
                obj = bytes.fromhex(item["bytes_hex"])
                require(sha(obj) == item["sha256"] and len(obj) == item["size"]
                        and obj == native(home/"bin"/emitter, prefix+raw), "different direct output")
                text = text_range(obj, t, is_fallback)
                require(item["text_bytes"] == len(text) and item["text_sha256"] == sha(text),
                        "MCP text range")
                rows.append([k, args["mode"], t, sha(raw), sha(prefix+raw), sha(obj), sha(text)])
                output[t] = {key: item[key] for key in ("size", "sha256", "text_bytes", "text_sha256")}
            if len(output) == 5:
                require(output[ARM] == output[ANDROID] and output[MAC] != output[IOS]
                        and len({output[t]["text_sha256"] for t in TARGETS[1:]}) == 1, "ARM identity")
            successes += 1
            return output

        def invalid(label, args, code=-32602, name=ASSEMBLE):
            try:
                client.rpc("tools/call", {"name": name, "arguments": args})
            except QualificationFailure:
                response = client.protocol_records[-1]["response"]
                require(response["error"]["code"] == code and "result" not in response, label)
                errors[label] = code
            else:
                raise ValueError("protocol accepted "+label)

        def reject(label, args, reason, target=None):
            result = call(ASSEMBLE, args, error=True)
            require(result == {"status": "rejected", "reason": reason, "target": target},
                    "refusal or artifact leak")
            failures[label] = reason

        demo = compare(example, 10)
        reject("mixed_fallback", dict(example, mode=FALLBACK), "unsupported_fallback_target", ARM)
        baseline = compare(ordinary, 10)
        require(baseline[X86]["sha256"] ==
                "dad17aa3aa2c06b28ca89d37a70436404fbf0306754be66f9ff571c2e8e2aed7"
                and baseline[X86] != demo[X86], "ordinary fallback identity")
        claimed = [{"target": t, "device": claims[t]} for t in reversed(TARGETS)]
        require(compare(dict(example, targets=claimed), 10) == demo, "declaration changed code")
        for t in TARGETS:
            single = [{"target": t}]
            require(compare(dict(example, targets=single), 10) == {t: demo[t]}, "single target")
            if t != X86:
                reject("fallback_"+t, dict(ordinary, targets=single), "unsupported_fallback_target", t)
        for wrong in (X86, ARM, ANDROID, MAC):
            reject("ios_claim_"+wrong, dict(example, targets=[targets[0], {"target": IOS,
                   "device": claims[wrong]}]), "declared_profile_mismatch", IOS)
        reject("ios15", dict(example, targets=[{"target": IOS, "device": dict(claims[IOS], os_major=15)}]),
               "declared_profile_mismatch", IOS)

        for name in ("hia_portable_describe", "hia_slot_status", "hia_discover_devices", "hia_deploy",
                     "hia_link", "hia_run", "hia_read"):
            invalid(name, {}, -32601, name)
        invalid("describe_with_args", {"target": IOS}, name=DESCRIBE)
        for label, args in {
            "no_targets": {"mode": "simd", "source": base}, "no_mode": {"targets": targets, "source": base},
            "no_source": {"targets": targets, "mode": "simd"},
            "auto": dict(example, mode="auto"), "empty_targets": dict(example, targets=[]),
            "duplicate": dict(example, targets=[targets[0], targets[0]]),
            "implicit": dict(example, targets=[{"device": claims[ANDROID]}]),
            "unknown_target": dict(example, targets=[{"target": "arm64-apple-ios16.0-simulator"}]),
            "empty": dict(example, source=""), "too_large": dict(example, source="x"*4097),
            "nul": dict(example, source=base+"\0"), "option": dict(example, execute=True),
            "path": dict(example, path="scan.hepta"), "additional": dict(example, exports=["both"]),
            "cap": dict(example, max_bytes_per_buffer=65536),
            "null_device": dict(example, targets=[{"target": ARM, "device": None}]),
            "deploy": dict(example, targets=[{"target": IOS, "install": True}]),
        }.items():
            invalid(label, args)

        for label, other in {
            "no_newline": base[:-1], "crlf": base.replace("\n", "\r\n"),
            "header": "android\n"+base, "path_string": "scan.hepta", "trailing": base+" ",
            "v8": base.replace("program.v9", "program.v8"), "write": base.replace("readbuf", "mutbuf"),
            "semantic_edit": base.replace("compare.ne", "compare.eq"),
            "renamed": base.replace("fn both", "fn other"), "endian": base.replace(".u64.le", ".u64.be"),
            "packed_mismatch": base.replace("723401728380766730", "723401728380766731"),
            "packed_overflow": base.replace("723401728380766730", "18446744073709551616"),
            "leading_zero": base.replace("newline:u8 = const 10", "newline:u8 = const 010"),
            "out_of_range": base.replace("newline:u8 = const 10", "newline:u8 = const 256"),
            "byte_limit": base.ljust(4096), "wrong_return": base.replace("ret(answer)", "ret(total)"),
        }.items():
            require(other != base, "bad negative control")
            for req in (example, ordinary):
                reject(req["mode"]+"_"+label, dict(req, source=other), "outside_paired_subset")

        # The service checks the complete private pair before every action. A
        # missing executable bit withholds the result on both routes.
        staged = home/"bin/native"
        staged.chmod(0o400)
        try:
            invalid("simd_unavailable", example, -32603)
            invalid("ordinary_unavailable", ordinary, -32603)
        finally:
            staged.chmod(0o500)
        require(compare(example, 10) == demo and compare(ordinary, 10) == baseline, "failure recovery")
        start = len(rows)
        for k in range(256):
            source = base.replace("723401728380766730", str(72340172838076673*k))
            source = source.replace("newline:u8 = const 10", "newline:u8 = const "+str(k))
            compare(dict(example, source=source), k)
            compare(dict(ordinary, source=source), k)
        corpus = rows[start:]
        require(len(corpus) == 1536 and len({r[3] for r in corpus}) == 256
                and len({r[5] for r in corpus}) == 1280, "incomplete route inventory")
        require(not client.stderr(), "unexpected server diagnostics")
        count = len(client.protocol_records)
    require(client.process.returncode == 0, "unclean EOF")
    return {"protocol": info["protocolVersion"], "tools": [DESCRIBE, ASSEMBLE],
            "requests": count, "profiles": desc["profiles"], "successful_assemblies": successes,
            "objects_matching_direct_commands": len(rows), "simd_lf": demo, "ordinary_lf": baseline,
            "rejected_without_artifact": failures, "protocol_errors": errors,
            "recovered_after_refusal_and_unavailability": True, "clean_eof": True,
            "corpus": {"sources": 256, "explicit_simd_targets": 5, "simd_objects": 1280,
                       "ordinary_x86_64_objects": 256, "source_frame_object_text_sha256":
                       sha(json.dumps(corpus, separators=(",", ":")).encode())}}


def main():
    a = cli()
    home, pins, rustc = build(a)
    observed = observe(a, home, pins)
    for name, pin in pins.items():
        read(home/"bin"/name, pin)
    print(json.dumps(dict(schema="hepta.runtime.hia-mobile-mcp.v1", scope="offline_assembly_only",
                          rustc=rustc, rmcp="3.9.0", assembler_pins=pins, toolchain_sha256=BUNDLE,
                          inputs=SRC, emitter_source_sha256=EMITTER_SOURCE, artifact_execution=False,
                          device_probe=False, proof_generated=False, production_registered=False,
                          **observed), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
