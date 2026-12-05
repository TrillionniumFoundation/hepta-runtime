#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Build the HIA-owned helper using an already qualified current compiler tuple.

The current service compiler performs full source/cold admission. This driver
does not change the retained NativeBuild compiler gate or create a new seed.
GNU tools encode only the reviewed syscall transport, never the HIA program.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--compiler-adapter", type=Path, required=True)
    parser.add_argument("--compiler-adapter-sha256", required=True)
    parser.add_argument("--hepta", type=Path, required=True)
    parser.add_argument("--cold-receipt", type=Path, required=True)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    adapter = args.compiler_adapter.resolve(strict=True)
    adapter_bytes = adapter.read_bytes()
    if sha(adapter_bytes) != args.compiler_adapter_sha256:
        raise ValueError("current compiler adapter identity differs")
    source_path = args.source.resolve(strict=True)
    source_bytes = source_path.read_bytes()
    transport_path = HERE / "linux_adapter.S"
    transport_bytes = transport_path.read_bytes()
    output = args.output.absolute()
    output.mkdir(parents=True, exist_ok=False)
    sys.path.insert(0, str(adapter.parent))
    spec = importlib.util.spec_from_file_location("current_host_processes_compiler", adapter)
    module = importlib.util.module_from_spec(spec)
    exec(compile(adapter_bytes, str(adapter), "exec"), module.__dict__)
    compiler = module.CurrentServiceCompiler(args.runtime.resolve(strict=True),
        args.hepta.resolve(strict=True), args.cold_receipt.resolve(strict=True), output)
    manifest_path = compiler.compile("host-processes-linux", source_path,
                                    standalone=None, buffer_profile="history.v1")
    manifest_path = Path(manifest_path)
    manifest = json.loads(manifest_path.read_bytes())
    if (manifest["source_sha256"] != sha(source_bytes)
            or (manifest_path.parent / manifest["source"]).read_bytes() != source_bytes):
        raise ValueError("compiled HIA source differs from the captured input")
    image = manifest_path.parent / manifest["image"]
    if sha(image.read_bytes()) != manifest["image_sha256"]:
        raise ValueError("compiled HIA image identity differs")
    assembly = transport_bytes.decode().replace("__HIA_IMAGE__", str(image))
    if "__HIA_IMAGE__" in assembly or '"' in str(image) or "\n" in str(image):
        raise ValueError("unsupported image pathname")
    (output / "linux_adapter.S").write_text(assembly)
    commands = [
        ["as", "--64", "-o", str(output / "linux_adapter.o"), str(output / "linux_adapter.S")],
        ["ld", "-static", "--build-id=none", "-z", "noexecstack", "-e", "_start",
         "-o", str(output / "host-processes.elf"), str(output / "linux_adapter.o")],
    ]
    for index, command in enumerate(commands):
        result = subprocess.run(command, capture_output=True, timeout=30)
        (output / f"transport-{index}.stdout").write_bytes(result.stdout)
        (output / f"transport-{index}.stderr").write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError(f"mechanical transport exited {result.returncode}")
    binary = output / "host-processes.elf"
    binary.chmod(0o500)
    header = subprocess.run(["readelf", "-lW", str(binary)], check=True,
                            capture_output=True, timeout=10).stdout
    if b"INTERP" in header or b"DYNAMIC" in header or b"RWE" in header:
        raise ValueError("helper unexpectedly requires a loader or writable executable mapping")
    (output / "elf-program-headers.txt").write_bytes(header)
    compiler._recheck()
    if (source_path.read_bytes() != source_bytes or transport_path.read_bytes() != transport_bytes
            or adapter.read_bytes() != adapter_bytes):
        raise ValueError("helper build input changed during compilation or transport encoding")
    report = dict(schema="hepta.runtime.host-processes-linux.build.v1",
        source_sha256=sha(source_bytes), manifest=str(manifest_path),
        manifest_sha256=sha(manifest_path.read_bytes()), image_sha256=sha(image.read_bytes()),
        executable=str(binary), executable_sha256=sha(binary.read_bytes()),
        executable_bytes=binary.stat().st_size, compiler_adapter_sha256=sha(adapter_bytes),
        transport_source_sha256=sha(transport_bytes),
        source_before_after_equal=True, transport_before_after_equal=True,
        commands=commands, runtime_python_required=False, runtime_rust_required=False,
        runtime_libc_required=False, public_registered=False, darwin_implemented=False)
    (output / "build.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    main()
