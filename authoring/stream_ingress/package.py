#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Bind native ingress flat images to a freestanding x86-64 descriptor adapter."""

import argparse
import importlib.util
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
spec = importlib.util.spec_from_file_location("stream_package_custody", HERE.parent / "stream_final_status/package.py")
custody = importlib.util.module_from_spec(spec)
spec.loader.exec_module(custody)


def bundle(args):
    author = json.loads(custody.pinned(args.authored / "AUTHOR.json", args.author_sha256))
    if author["schema"] != "hepta.runtime.stream-ingress.author.v1" or author["handoff_commit"] is not False:
        raise ValueError("Invalid ingress author receipt")
    for name, row in author["source_inputs"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Unexpected source path")
        custody.pinned(ROOT / path, row["sha256"])

    source = author["source"]["sha256"]
    custody.pinned(args.authored / "stream_ingress.hepta", source)
    ingress, manifest = custody.load_image(args.ingress_manifest, args.ingress_sha256, source)
    json_image, json_manifest = custody.load_image(args.json_manifest, args.json_sha256,
                                                  author["source_inputs"]["native/serde_json_span.hepta"]["sha256"])
    if manifest["qualification"] != "original_native_cold_admission":
        raise ValueError("Ingress requires original native cold admission")

    files = {"ingress.bin": ingress, "json.bin": json_image}
    for name in ("layout.h", "kernel.c"):
        relative = "authoring/stream_ingress/" + name
        files[name] = custody.pinned(ROOT / relative, author["source_inputs"][relative]["sha256"])
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    for name, data in files.items():
        (output / name).write_bytes(data)

    executable = output / "hia-stream-ingress"
    processes = []
    try:
        custody.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                     "-ffreestanding", "-fno-builtin", "-fno-pie", "-fno-stack-protector",
                     "-fno-strict-aliasing", "-c", "-o", "kernel.o", "kernel.c"], output, processes)
        custody.run(["ld", "-nostdlib", "--build-id=none", "-z", "noexecstack", "-o",
                     executable.name, "kernel.o"], output, processes)
        custody.run(["readelf", "-lW", executable.name], output, processes)
    finally:
        (output / "BUILD-PROCESSES.json").write_text(json.dumps(processes, indent=2) + "\n")
    segments = (output / "readelf.stdout").read_bytes()
    if b"INTERP" in segments or b"RWE" in segments:
        raise ValueError("Expected static non-WX ingress ELF")
    executable.chmod(0o500)
    result = {
        "schema": "hepta.runtime.stream-ingress.executable.v1",
        "author_sha256": args.author_sha256, "source_sha256": source,
        "ingress_compiler": manifest["compiler_commit"], "json_compiler": json_manifest["compiler_commit"],
        "elf_sha256": custody.digest(executable.read_bytes()), "elf_bytes": executable.stat().st_size,
        "handoff_commit": False, "images": {name: custody.digest(content) for name, content in files.items()},
    }
    raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
    (output / "PACKAGE.json").write_text(raw)
    print(raw, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("authored", "ingress-manifest", "json-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("author-sha256", "ingress-sha256", "json-sha256"):
        parser.add_argument("--" + name, required=True)
    bundle(parser.parse_args())
