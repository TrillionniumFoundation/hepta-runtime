#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind the unchanged D3 HIA group image to a per-request syscall boundary.

The C executable is a private qualification observer. The separately produced
shared object consists only of the original HIA image and the assembly bridge.
This builder does not compile a new HIA image or imply D5 qualification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

PIN = lambda path: dict(bytes=path.stat().st_size, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
SOURCE = dict(bytes=40433, sha256="bccd50475b549c292b3df8b64933c0094a6d727cc3813937b3faa40c1f20809a")
IMAGE = dict(bytes=64167, sha256="a6d07c86919a814a1eea340f5f376e605e15ff649fb2957c304160cf88d5d48f")
COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
GENERATION = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "master", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    root, master, out = args.runtime.resolve(strict=True), args.master.resolve(strict=True), args.output.absolute()
    out.mkdir(parents=True, exist_ok=False)
    selected = ["authoring/ssh_group_async/" + name for name in ("bridge.S", "bridge.h", "fixture.c", "build.py")]
    selected += ["native/ssh_original_group.hepta", "native/ssh_original_group_composition.json"]
    before = {name: PIN(root / name) for name in selected}
    assert before[selected[-2]] == SOURCE
    assert json.loads((root / selected[-1]).read_bytes())["source"] == SOURCE
    old = json.loads((master / "BUILD.json").read_bytes())["members"]["group"]
    manifest = Path(old["manifest_path"])
    assert PIN(manifest) == old["manifest"]
    metadata = json.loads(manifest.read_bytes())
    image, source = manifest.parent / metadata["image"], manifest.parent / metadata["source"]
    assert PIN(image) == old["image"] == IMAGE and PIN(source) == SOURCE
    assert metadata["compiler_commit"] == COMPILER and metadata["compiler_sha256"] == GENERATION
    assert metadata["source_sha256"] == SOURCE["sha256"] and metadata["image_sha256"] == IMAGE["sha256"]
    for path in (manifest, image, source):
        shutil.copyfile(path, out / path.name)
    for name in ("bridge.S", "bridge.h", "fixture.c"):
        shutil.copyfile(root / "authoring/ssh_group_async" / name, out / name)
    (out / "image.S").write_text('.intel_syntax noprefix\n.section .text\n.balign 16\n.global ssh_group_hia\nssh_group_hia:\n.incbin "' + image.name + '"\n.section .note.GNU-stack,"",@progbits\n')
    commands = [["as", "--64", "-o", name + ".o", name + ".S"] for name in ("bridge", "image")]
    commands += [["ld", "-shared", "--no-undefined", "--fatal-warnings", "--build-id=none", "-z", "noexecstack",
                  "-o", "group-async.so", "bridge.o", "image.o"],
                 ["cc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-stack-protector", "-no-pie",
                  "-Wl,--build-id=none", "-Wl,-z,noexecstack", "-o", "group-async-fixture", "fixture.c", "bridge.o", "image.o"],
                 ["nm", "--undefined-only", "group-async.so"],
                 ["readelf", "--wide", "--dynamic", "--sections", "--program-headers", "group-async.so"],
                 ["objdump", "-dr", "-Mintel", "bridge.o"]]
    logs = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=out, capture_output=True, timeout=60)
        stdout, stderr = out / f"{index}.stdout", out / f"{index}.stderr"
        stdout.write_bytes(result.stdout); stderr.write_bytes(result.stderr)
        logs.append(dict(argv=command, exit_code=result.returncode, stdout=PIN(stdout), stderr=PIN(stderr)))
        assert result.returncode == 0, (command, result.stderr)
    assert (out / "4.stdout").read_bytes() == b""
    elf = (out / "5.stdout").read_text()
    assert "(NEEDED)" not in elf and "INTERP" not in elf
    assert before == {name: PIN(root / name) for name in selected}
    report = dict(schema="hepta.runtime.ssh-group-async.build.v1", status="PASS", inputs=before,
        earlier_master_build=PIN(master / "BUILD.json"), original_manifest_path=str(manifest),
        local_manifest=manifest.name, manifest=PIN(manifest), source=SOURCE, image=IMAGE,
        compiler_commit=COMPILER, compiler_generation_sha256=GENERATION, reused_exact_original_image=True,
        bridge=PIN(out / "bridge.o"), runtime_object=PIN(out / "group-async.so"),
        private_fixture=PIN(out / "group-async-fixture"), commands=logs,
        bridge_state_bytes=2048, physical_child_bytes=96, view_bytes=224,
        runtime_python_required=False, runtime_rust_required=False, runtime_libc_required=False,
        private_observer_requires_libc=True, actual_native_qualified=False,
        master_public_async_integrated=False, current_d5_qualified=False, public_route_qualified=False,
        production_activated=False)
    (out / "BUILD.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(dict(status="PASS", build=PIN(out / "BUILD.json"), runtime_object=report["runtime_object"])))


if __name__ == "__main__":
    main()
