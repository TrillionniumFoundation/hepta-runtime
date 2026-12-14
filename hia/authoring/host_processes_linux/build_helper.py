#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build a static process-list executable around the actual HIA owner image."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

SHA = lambda raw: hashlib.sha256(raw).hexdigest()
PIN = lambda path: dict(bytes=path.stat().st_size, sha256=SHA(path.read_bytes()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "compiler", "bootstrap", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    source = args.runtime.resolve(strict=True)
    out = args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    paths = ("native/host_processes_linux.hepta", "scripts/hia_native_build.py",
             "authoring/host_processes_linux/helper.S", "authoring/host_processes_linux/build_helper.py")
    before = {path: PIN(source / path) for path in paths}
    (out / "build").mkdir()
    shutil.copytree(args.bootstrap, out / "build/bootstrap")
    sys.path.insert(0, str(source / "scripts"))
    from hia_native_build import NativeBuild
    builder = NativeBuild(args.compiler, out / "build")
    manifest = builder.compile("host-processes-linux", source / paths[0], standalone=None)
    metadata = json.loads(manifest.read_bytes())
    image = manifest.parent / metadata["image"]
    assert PIN(image)["sha256"] == metadata["image_sha256"]
    shutil.copyfile(image, out / "owner.bin")
    (out / "owner.S").write_text('.intel_syntax noprefix\n.section .text\n.balign 16\n'
        '.global hp_hia_owner\nhp_hia_owner:\n.incbin "owner.bin"\n'
        '.section .note.GNU-stack,"",@progbits\n')
    shutil.copyfile(source / paths[2], out / "helper.S")
    commands = [["as", "--64", "-o", "owner.o", "owner.S"],
                ["as", "--64", "-o", "helper.o", "helper.S"],
                ["ld", "-static", "--no-dynamic-linker", "--no-undefined", "--fatal-warnings",
                 "--build-id=none", "-z", "noexecstack", "-e", "_start", "-o",
                 "host-processes-helper", "helper.o", "owner.o"]]
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        (out / f"{index}.stdout").write_bytes(result.stdout)
        (out / f"{index}.stderr").write_bytes(result.stderr)
        if result.returncode:
            raise RuntimeError((command, result.returncode, result.stderr))
    details = subprocess.run(["readelf", "-ldr", "host-processes-helper"], cwd=out,
                             capture_output=True, check=True).stdout
    assert b"NEEDED" not in details and b"INTERP" not in details and b"There are no relocations" in details
    (out / "readelf.txt").write_bytes(details)
    builder._recheck()
    assert before == {path: PIN(source / path) for path in paths}, "helper input changed during build"
    report = dict(schema="hepta.runtime.host-processes-linux.helper-build.v1",
        inputs=before, manifest=PIN(manifest), native_image=PIN(image),
        compiler_commit=metadata["compiler_commit"], compiler_sha256=metadata["compiler_sha256"],
        executable=PIN(out / "host-processes-helper"), carrier=PIN(out / "helper.S"),
        runtime_dependencies=[], semantic_python_fallback=False, semantic_rust_fallback=False,
        public_route_qualified=False, production_activated=False, actual_execution_qualified=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
