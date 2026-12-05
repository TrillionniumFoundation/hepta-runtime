#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the Linux hardware renderer with the admitted native HIA number image.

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
import stat
import subprocess
import sys
import types

HERE = Path(__file__).resolve().parent
PROFILE_SHA = "a0ababc671a60ff3780a2168b86b81bd40b05f21f8eef17c0cc3a2b6921ea915"
ADAPTER_SHA = "9855d8deb83301fd6486addfd21469c30e7af268048ad5610a69c9c6c8910576"
COLD_SHA = "fa0693069450a627c253d4277ddd914e98fb7fcf682b21fdecb5c53e5b11ca9a"
SOURCE_HEAD = "2c5b3f5dce7a574dfe31ee892c8f4cf87fb205b7"
SOURCE_TREE = "8f854cd421a2159e9a73a0b6938bbedeaa67712c"

def ordinary(path):
    """Read one stable, single-link input without following any path symlink."""
    path = Path(path).absolute()
    before = path.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1
            or path.resolve(strict=True) != path):
        raise ValueError("ordinary single-link input required: " + str(path))
    def stamp(value):
        return tuple(getattr(value, key) for key in
                     ("st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns"))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise ValueError("input changed before descriptor read: " + str(path))
        raw = stream.read()
        if stamp(os.fstat(stream.fileno())) != stamp(before):
            raise ValueError("input changed during descriptor read: " + str(path))
    if stamp(path.lstat()) != stamp(before):
        raise ValueError("input name changed after descriptor read: " + str(path))
    return raw


def pin(path):
    raw = ordinary(path)
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def admit_number(args):
    inventory = {}
    def read(path, expected):
        path = Path(path).absolute()
        raw = ordinary(path)
        actual = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if actual != expected:
            raise ValueError("number producer input differs: " + str(path))
        if str(path) in inventory and inventory[str(path)] != expected:
            raise ValueError("conflicting number producer identity")
        inventory[str(path)] = expected
        return raw
    receipt = args.number_build.resolve(strict=True)
    fixed = pin(receipt)
    if fixed["sha256"] != args.number_build_sha256:
        raise ValueError("original number build receipt differs")
    build = json.loads(read(receipt, fixed))
    if (build["schema"] != "hepta.runtime.host-binary64.component-build.v1"
            or build["source_head"] != SOURCE_HEAD or build["source_tree"] != SOURCE_TREE
            or build["new_cold_executed"] is not False or build["source_before_after_equal"] is not True):
        raise ValueError("number dependency does not have the original D2c producer")
    for path, expected in {**build["source_inputs"], **build["existing_compiler"]}.items():
        read(path, expected)
    area = receipt.parent
    author = json.loads(read(area / "authored/AUTHOR.json", build["author"]))
    if author["schema"] != "hepta.runtime.host-binary64.number-author.v1":
        raise ValueError("number author schema differs")
    if author["source"] != build["source"]:
        raise ValueError("number author source identity differs")
    source = read(area / "authored/host_binary64_number.hepta", build["source"])
    info = build["compiler_manifest"]
    manifest_path = Path(info["path"])
    manifest = json.loads(read(manifest_path, {k: info[k] for k in ("bytes", "sha256")}))
    expected = ("hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
                "history.v1", "original_native_cold_admission", "linux-x86_64", "module.image.bin", None)
    if tuple(manifest.get(k) for k in ("schema", "abi", "buffer_profile", "qualification", "target", "image", "standalone")) != expected:
        raise ValueError("number native source admission differs")
    source_name = manifest["source"]
    if not isinstance(source_name, str) or Path(source_name).name != source_name:
        raise ValueError("number source must be an ordinary sibling")
    if read(manifest_path.parent / source_name, build["source"]) != source or manifest["source_sha256"] != build["source"]["sha256"]:
        raise ValueError("number compiled source differs")
    image = build["image"]
    if Path(image["path"]) != manifest_path.parent / manifest["image"] or image["sha256"] != manifest["image_sha256"]:
        raise ValueError("number original native image location or bytes differ")
    read(image["path"], {k: image[k] for k in ("bytes", "sha256")})
    read(area / "compiler/COMPILER_ADMISSION.json", build["compiler_admission"])
    binary = build["binary"]
    read(binary["path"], {k: binary[k] for k in ("bytes", "sha256")})
    qualification = args.number_qualification.resolve(strict=True)
    qual_pin = pin(qualification)
    if qual_pin["sha256"] != args.number_qualification_sha256:
        raise ValueError("original actual number qualification differs")
    report = json.loads(read(qualification, qual_pin))
    if (report["schema"] != "hepta.runtime.host-binary64.actual-native-controls.v1"
            or report["total"] != 1426 or report["expected_total"] != 1426 or report["passed"] != 1426
            or not isinstance(report["controls"], list) or len(report["controls"]) != 1426
            or report["actual_native_execution"] is not True or report["source_terminal_readback"] is not True
            or report["source_interpreter_qualification"] is not False):
        raise ValueError("original complete actual number controls required")
    original_elf = {k: binary[k] for k in ("bytes", "sha256")}
    if report["inventory"].get(str(receipt)) != fixed or report["inventory"].get(binary["path"]) != original_elf:
        raise ValueError("actual number controls do not bind this producer")
    for row in report["controls"]:
        executed = row.get("actual_executed_elf", {})
        if (row.get("passed") is not True or row.get("native_executed") is not True
                or {k: executed.get(k) for k in ("bytes", "sha256")} != original_elf
                or executed.get("matches_producer") is not True):
            raise ValueError("number control lacks complete executed-image binding")
    for path, expected in report["inventory"].items():
        read(path, expected)
    return {"build_receipt": {"path": str(receipt), **fixed}, "source": build["source"],
            "image": image, "binary": binary, "actual_native_qualification": {"path": str(qualification), **qual_pin},
            "qualified_cases": 1426}, inventory

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile-root", type=Path, required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--cold-receipt", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--number-build", type=Path, required=True)
    parser.add_argument("--number-build-sha256", required=True)
    parser.add_argument("--number-qualification", type=Path, required=True)
    parser.add_argument("--number-qualification-sha256", required=True)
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
    number, number_inventory = admit_number(args)
    python = Path(sys.executable).resolve(strict=True)
    source_inputs = {str(p): pin(p) for p in (
        Path(__file__), HERE / "author.py", HERE / "render.pseudo", HERE / "text.pseudo", HERE / "time.pseudo", HERE / "kernel.S",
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
        "schema": "hepta.runtime.host-hardware-linux.renderer-build-intent.v1", "source_inputs": source_inputs,
        "existing_compiler": fixed, "source_head": SOURCE_HEAD, "source_tree": SOURCE_TREE,
        "python": {"path": str(python), "version": sys.version, **pin(python)}, "tools": tools,
        "number_dependency": number,
        "new_cold_requested": False, "public_route_qualified": False, "whole_qualified": False,
    }, indent=2, sort_keys=True) + "\n")
    authored = output / "authored"
    run("author", [python, "-I", "-S", "-B", "-X", "pycache_prefix=" + str(output / "author-cache"),
                   HERE / "author.py", "--hepta", hepta, "--output", authored])
    source = authored / "host_hardware_linux_render.hepta"
    author = json.loads(ordinary(authored / "AUTHOR.json"))
    if author["source"] != pin(source):
        raise ValueError("author report does not bind the whole HIA source")
    raw = ordinary(adapter)
    module = types.ModuleType("host_render_original_current_compiler")
    module.__file__ = str(adapter)
    sys.modules[module.__name__] = module
    exec(compile(raw, str(adapter), "exec", dont_inherit=True), module.__dict__)
    build = output / "compiler"
    build.mkdir(mode=0o700)
    compiler = module.CurrentServiceCompiler(profile_root / "reader-input", hepta, cold, build)
    manifest_path = Path(compiler.compile("host-hardware-linux-render", source,
                                        standalone=None, buffer_profile="history.v1"))
    manifest_raw = ordinary(manifest_path)
    manifest = json.loads(manifest_raw)
    image = manifest_path.parent / manifest["image"]
    if pin(source)["sha256"] != manifest["source_sha256"] or ordinary(manifest_path.parent / manifest["source"]) != ordinary(source):
        raise ValueError("compiled source is not the complete authored HIA input")
    if pin(image)["sha256"] != manifest["image_sha256"]:
        raise ValueError("native image bytes disagree with the original producer")
    kernel = ordinary(HERE / "kernel.S")
    images = {b"__RENDER_IMAGE__": image, b"__NUMBER_IMAGE__": Path(number["image"]["path"])}
    for token, path in images.items():
        if any(char in str(path) for char in ('"', "\n", "\r", "\\")) or kernel.count(token) != 1:
            raise ValueError("unsupported image location or mechanical transport source")
        kernel = kernel.replace(token, str(path).encode())
    assembly = output / "kernel.S"
    assembly.write_bytes(kernel)
    binary = output / "host-hardware-linux-render.elf"
    run("assemble", [tools["as"]["path"], "--64", "-o", output / "kernel.o", assembly], 30)
    run("link", [tools["ld"]["path"], "-static", "--build-id=none", "-z", "noexecstack", "-e", "_start",
                 "-o", binary, output / "kernel.o"], 30)
    binary.chmod(0o500)
    header = run("elf-program-headers", [tools["readelf"]["path"], "-lW", binary], 10).stdout
    if any(item in header for item in (b"INTERP", b"DYNAMIC", b"RWE")):
        raise ValueError("component unexpectedly requires a loader or writable executable mapping")
    compiler._recheck()
    for path, expected in {**source_inputs, **fixed, **number_inventory}.items():
        if pin(path) != expected:
            raise ValueError("source/compiler input changed during native build: " + path)
    for item in tools.values():
        if pin(item["path"]) != {k: item[k] for k in ("bytes", "sha256")}:
            raise ValueError("mechanical encoder changed during build")
    report = {
        "schema": "hepta.runtime.host-hardware-linux.renderer-build.v1",
        "source_inputs": source_inputs, "existing_compiler": fixed,
        "source_head": SOURCE_HEAD, "source_tree": SOURCE_TREE,
        "author": pin(authored / "AUTHOR.json"), "source": pin(source),
        "compiler_manifest": {"path": str(manifest_path), **pin(manifest_path)},
        "compiler_admission": pin(build / "COMPILER_ADMISSION.json"),
        "image": {"path": str(image), **pin(image)},
        "binary": {"path": str(binary), **pin(binary)}, "commands": commands,
        "number_dependency": number, "number_inventory": number_inventory,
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
