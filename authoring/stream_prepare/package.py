#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link original-cold HIA prepare policy and its two retained byte owners."""
import argparse
import importlib.util
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
original = HERE.parent / "stream_final_status/package.py"
spec = importlib.util.spec_from_file_location("retained_stream_packager", original)
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("authored", "prepare-manifest", "json-manifest", "sha-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("author-sha256", "prepare-sha256", "json-sha256", "sha-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    authored = json.loads(package.pinned(args.authored / "AUTHOR.json", args.author_sha256))
    if authored["schema"] != "hepta.runtime.stream-prepare.author.v1" or authored["launch_authority"]:
        raise ValueError("Unexpected prepare author receipt")
    if authored["launch_reservation"] != "one-shot-on-request-publication":
        raise ValueError("Unexpected prepare launch reservation contract")
    bindings = authored["source_inputs"]
    for name, info in bindings.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Expected a relative source binding")
        package.pinned(ROOT / path, info["sha256"])

    source = authored["source"]["sha256"]
    package.pinned(args.authored / "stream_prepare.hepta", source)
    prepare, manifest = package.load_image(args.prepare_manifest, args.prepare_sha256, source)
    value, json_manifest = package.load_image(args.json_manifest, args.json_sha256,
                                               bindings["native/serde_json_span.hepta"]["sha256"])
    sha, sha_manifest = package.load_image(args.sha_manifest, args.sha_sha256, authored["sha_source"]["sha256"])
    for row in (manifest, sha_manifest):
        if (row.get("qualification") != "original_native_cold_admission"
                or row["compiler_commit"] != manifest["compiler_commit"]):
            raise ValueError("Prepare or SHA-256 image not bound to the admitted compiler")
    kernel_path = "authoring/stream_prepare/kernel.S"
    proc_path = "authoring/stream_final_status/kernel.S"
    kernel = package.pinned(ROOT / kernel_path, bindings[kernel_path]["sha256"])
    old_assembly = package.pinned(ROOT / proc_path, bindings[proc_path]["sha256"])
    start = old_assembly.index(b"\nproc_read:\n")
    end = old_assembly.index(b"\nsocket_link:\n", start)
    proc = old_assembly[start:end]
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    for name, data in (("kernel.S", kernel), ("proc-read.inc", proc), ("prepare.bin", prepare),
                       ("json.bin", value), ("sha.bin", sha)):
        (output / name).write_bytes(data)
    executable = output / "hia-stream-prepare"
    processes = []
    try:
        package.run(["as", "--64", "-o", "boundary.o", "kernel.S"], output, processes)
        package.run(["ld", "-nostdlib", "-z", "noexecstack", "--build-id=none", "-o", executable.name,
                     "boundary.o"], output, processes)
        package.run(["readelf", "-lW", executable.name], output, processes)
    finally:
        (output / "BUILD-PROCESSES.json").write_text(json.dumps(processes, indent=2) + "\n")
    segments = (output / "readelf.stdout").read_bytes()
    if b"INTERP" in segments or b"RWE" in segments:
        raise ValueError("Expected a static, non-WX executable")
    executable.chmod(0o500)
    result = {"schema": "hepta.runtime.stream-prepare.executable.v1", "prepare_source_sha256": source,
              "author_sha256": args.author_sha256, "prepare_compiler": manifest["compiler_commit"],
              "json_compiler": json_manifest["compiler_commit"], "elf_bytes": executable.stat().st_size,
              "elf_sha256": package.digest(executable.read_bytes()), "activity": "prepare-observation-or-durable-request-publication",
              "launch_authority": False, "launch_reservation": authored["launch_reservation"],
              "images": {name: package.digest(data) for name, data in (
                  ("prepare.bin", prepare), ("json.bin", value), ("sha.bin", sha), ("proc-read.inc", proc))}}
    raw = json.dumps(result, indent=2, sort_keys=True) + "\n"
    (output / "PACKAGE.json").write_text(raw)
    print(raw, end="")


if __name__ == "__main__":
    main()
