#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build a native hardware collector against an admitted existing cold compiler.

This is a component build, not a replacement cold qualification or public route
claim. Runtime parsing and acquisition execute only the resulting HIA image.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import types

HERE = Path(__file__).resolve().parent
PROFILE_SHA = "a0ababc671a60ff3780a2168b86b81bd40b05f21f8eef17c0cc3a2b6921ea915"
ADAPTER_SHA = "9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576"
COLD_SHA = "fa0693069450a627c253d4277ddd914e98fb7fcf682b21fdecb5c53e5b11ca9a"
SOURCE_HEAD = "2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7"
SOURCE_TREE = "8f854cd421a2159e9a73a0b6938bbedeaa67712c"

def pin(path):
    raw = Path(path).read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-root", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--cold-receipt", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    os.umask(0o077)
    output = args.output.absolute()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    cache = output / "import-cache"
    cache.mkdir(mode=0o700)
    sys.pycache_prefix = str(cache)
    sys.dont_write_bytecode = True
    profile_root = args.profile_root.resolve(strict=True)
    profile_path = profile_root / "reader-input/native/public_hia_service_compiler.json"
    adapter = profile_root / "public_hia_service_compiler.py"
    cold = args.cold_receipt.resolve(strict=True)
    hepta = args.hepta.resolve(strict=True)
    fixed = {str(profile_path): pin(profile_path), str(adapter): pin(adapter), str(cold): pin(cold)}
    if fixed[str(profile_path)]["sha256"] != PROFILE_SHA or fixed[str(adapter)]["sha256"] != ADAPTER_SHA or fixed[str(cold)]["sha256"] != COLD_SHA:
        raise ValueError("actual D2c source/cold/profile reader inputs differ")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=hepta, text=True).strip() != SOURCE_HEAD:
        raise ValueError("Hepta source commit differs from the actual admitted D2c tuple")
    if subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"], cwd=hepta, text=True).strip() != SOURCE_TREE:
        raise ValueError("Hepta source tree differs")
    python = Path(sys.executable).resolve(strict=True)
    source_inputs = {str(p): pin(p) for p in (
        Path(__file__), HERE / "author.py", HERE / "collector.pseudo", HERE / "kernel.S",
        HERE.parents[1] / "native/host_processes_linux.hepta",
        HERE.parents[1] / "authoring/public_publication_v1/source_support.py")}
    tools = {}
    for name in ("as", "ld", "readelf"):
        path = Path(shutil.which(name) or "").resolve(strict=True)
        tools[name] = {"path": str(path), **pin(path)}
    env = {"PATH": "/usr/bin:/bin", "LANG": "C", "LC_ALL": "C"}
    commands = []
    def run(label, argv, timeout=180):
        command = [str(item) for item in argv]
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=env, timeout=timeout)
        (output / (label + ".stdout")).write_bytes(result.stdout)
        (output / (label + ".stderr")).write_bytes(result.stderr)
        commands.append({"label": label, "argv": command, "env": env, "returncode": result.returncode,
                         "stdout": pin(output / (label + ".stdout")),
                         "stderr": pin(output / (label + ".stderr"))})
        (output / "commands.json").write_text(json.dumps(commands, indent=2, sort_keys=True) + "\n")
        result.check_returncode()
        return result
    (output / "BUILD_INTENT.json").write_text(json.dumps({
        "schema": "hepta.runtime.host-hardware-linux.build-intent.v1", "source_inputs": source_inputs,
        "existing_compiler": fixed, "source_head": SOURCE_HEAD, "source_tree": SOURCE_TREE,
        "python": {"path": str(python), "version": sys.version, **pin(python)}, "tools": tools,
        "new_cold_requested": False, "public_route_qualified": False, "whole_qualified": False,
    }, indent=2, sort_keys=True) + "\n")
    authored = output / "authored"
    run("author", [python, "-I", "-S", "-B", "-X", "pycache_prefix=" + str(output / "author-cache"),
                   HERE / "author.py", "--hepta", hepta, "--output", authored])
    source = authored / "host_hardware_linux_collect.hepta"
    author = json.loads((authored / "AUTHOR.json").read_bytes())
    if author["source"] != pin(source):
        raise ValueError("author report does not bind the whole HIA source")
    raw = adapter.read_bytes()
    module = types.ModuleType("host_hardware_original_current_compiler")
    module.__file__ = str(adapter)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(adapter), "exec", dont_inherit=True), module.__dict__)
    build = output / "compiler"
    build.mkdir(mode=0o700)
    compiler = module.CurrentServiceCompiler(profile_root / "reader-input", hepta, cold, build)
    manifest_path = Path(compiler.compile("host-hardware-linux-collect", source,
                                        standalone=None, buffer_profile="history.v1"))
    manifest_raw = manifest_path.read_bytes()
    manifest = json.loads(manifest_raw)
    image = manifest_path.parent / manifest["image"]
    if pin(source)["sha256"] != manifest["source_sha256"] or (manifest_path.parent / manifest["source"]).read_bytes() != source.read_bytes():
        raise ValueError("compiled source is not the complete authored HIA input")
    if pin(image)["sha256"] != manifest["image_sha256"]:
        raise ValueError("native image bytes disagree with the original producer")
    kernel = (HERE / "kernel.S").read_bytes()
    if any(char in str(image) for char in ('"', "\n", "\r", "\\")) or kernel.count(b"__HIA_IMAGE__") != 1:
        raise ValueError("unsupported image location or mechanical transport source")
    assembly = output / "kernel.S"
    assembly.write_bytes(kernel.replace(b"__HIA_IMAGE__", str(image).encode()))
    binary = output / "host-hardware-linux-collect.elf"
    run("assemble", [tools["as"]["path"], "--64", "-o", output / "kernel.o", assembly], 30)
    run("link", [tools["ld"]["path"], "-static", "--build-id=none", "-z", "noexecstack", "-e", "_start",
                 "-o", binary, output / "kernel.o"], 30)
    binary.chmod(0o500)
    header = run("elf-program-headers", [tools["readelf"]["path"], "-lW", binary], 10).stdout
    if any(item in header for item in (b"INTERP", b"DYNAMIC", b"RWE")):
        raise ValueError("component unexpectedly requires a loader or writable executable mapping")
    compiler._recheck()
    for path, expected in {**source_inputs, **fixed}.items():
        if pin(path) != expected:
            raise ValueError("source/compiler input changed during native build: " + path)
    for item in tools.values():
        if pin(item["path"]) != {k: item[k] for k in ("bytes", "sha256")}:
            raise ValueError("mechanical encoder changed during build")
    report = {
        "schema": "hepta.runtime.host-hardware-linux.component-build.v1",
        "source_inputs": source_inputs, "existing_compiler": fixed,
        "source_head": SOURCE_HEAD, "source_tree": SOURCE_TREE,
        "author": pin(authored / "AUTHOR.json"), "source": pin(source),
        "compiler_manifest": {"path": str(manifest_path), **pin(manifest_path)},
        "compiler_admission": pin(build / "COMPILER_ADMISSION.json"),
        "image": {"path": str(image), **pin(image)},
        "binary": {"path": str(binary), **pin(binary)}, "commands": commands,
        "source_before_after_equal": True, "new_cold_executed": False,
        "runtime_python_required": False, "runtime_rust_required": False,
        "runtime_libc_required": False, "native_component_executed": False,
        "public_route_qualified": False, "whole_qualified": False,
    }
    (output / "build.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"binary": report["binary"], "source": report["source"],
                      "new_cold_executed": False, "public_route_qualified": False}, sort_keys=True))

if __name__ == "__main__":
    main()
