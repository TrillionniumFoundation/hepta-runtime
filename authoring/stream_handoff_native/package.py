#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link admitted HIA descriptor, JSON, and original SHA images into one ELF."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from types import ModuleType

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
JSON_IMAGE_PIN = "6d86d4d2184b415ae7284dcebab9261ded1886a1e7fe71b9f11aeb426184edbd"


def digest(raw):
    return sha256(raw).hexdigest()


def pinned(path, expected):
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"Expected ordinary source or image: {path}")
    raw = path.read_bytes()
    if digest(raw) != expected:
        raise ValueError(f"Source or image identity differs: {path}")
    return raw


def load_image(manifest, pin, source_hash):
    data = json.loads(pinned(manifest, pin))
    if (data["schema"], data["abi"], data["target"], data["standalone"], data["buffer_profile"],
            data["image"], data["source_sha256"]) != (
            "hepta.runtime.native-module.v1", "hepta.runtime.borrowed-bytes.linux-x86_64.v1",
            "linux-x86_64", None, "history.v1", "module.image.bin", source_hash):
        raise ValueError(f"Manifest is not an admitted Linux callable image: {manifest}")
    source = data["source"]
    if Path(source).name != source or not source.endswith(".hepta"):
        raise ValueError("Expected a native source basename")
    pinned(manifest.parent / source, source_hash)
    return pinned(manifest.parent / data["image"], data["image_sha256"]), data


def run(command, output, receipts):
    with (output / (command[0] + ".stdout")).open("wb") as stdout, \
         (output / (command[0] + ".stderr")).open("wb") as stderr:
        with subprocess.Popen(command, cwd=output, stdout=stdout, stderr=stderr) as child:
            try:
                child.wait(timeout=30)
            finally:
                if child.returncode is None:
                    child.kill()
                    child.wait()
                receipts.append({"argv": command, "exit": child.returncode, "pid": child.pid})
    if child.returncode:
        raise subprocess.CalledProcessError(child.returncode, command)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("authored", "owner-manifest", "json-manifest", "sha-manifest", "stream-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("author-sha256", "owner-sha256", "json-sha256", "sha-sha256", "stream-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    authored = json.loads(pinned(args.authored / "AUTHOR.json", args.author_sha256))
    if authored["schema"] != "hepta.runtime.stream-handoff-native.author.v1" or authored["scope"] != "handoff_receiver_only":
        raise ValueError("Unexpected authoring scope or schema")
    bindings = authored["source_inputs"]
    for name, binding in bindings.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Expected a relative source binding")
        pinned(ROOT / path, binding["sha256"])
    source = authored["source"]["sha256"]
    pinned(args.authored / "stream_handoff_native.hepta", source)
    owner, owner_manifest = load_image(args.owner_manifest, args.owner_sha256, source)
    value, value_manifest = load_image(args.json_manifest, args.json_sha256,
                                       bindings["native/serde_json_span.hepta"]["sha256"])
    hasher, hash_manifest = load_image(args.sha_manifest, args.sha_sha256,
                                       authored["hash_sources"]["sha256"]["sha256"])
    stream, stream_manifest = load_image(args.stream_manifest, args.stream_sha256,
                                         authored["hash_sources"]["sha256_stream"]["sha256"])
    for image_manifest in (owner_manifest, hash_manifest, stream_manifest):
        if (image_manifest.get("qualification") != "original_native_cold_admission"
                or image_manifest["compiler_commit"] != owner_manifest["compiler_commit"]):
            raise ValueError("Native owner or hash image lacks the same admitted compiler")
    if digest(value) != JSON_IMAGE_PIN:
        raise ValueError("Retained canonical JSON helper image differs")
    kernel = pinned(HERE / "kernel.S", bindings["authoring/stream_handoff_native/kernel.S"]["sha256"])
    raw_layout = pinned(HERE / "layout.py", bindings["authoring/stream_handoff_native/layout.py"]["sha256"])
    layout = ModuleType("bound_handoff_layout")
    layout.__file__ = str(HERE / "layout.py")
    exec(compile(raw_layout, layout.__file__, "exec"), layout.__dict__)
    output = args.output.absolute()
    output.mkdir(mode=0o700)
    for name, raw in (("owner.bin", owner), ("json.bin", value), ("sha.bin", hasher), ("stream.bin", stream),
                      ("kernel.S", kernel), ("layout.inc", layout.assembly_layout().encode())):
        (output / name).write_bytes(raw)
    executable = output / "hia-stream-handoff-owner"
    receipts = []
    try:
        run(["as", "--64", "-o", "boundary.o", "kernel.S"], output, receipts)
        run(["ld", "-nostdlib", "-z", "noexecstack", "--build-id=none", "-o", executable.name, "boundary.o"], output, receipts)
        run(["readelf", "-lW", executable.name], output, receipts)
    finally:
        (output / "BUILD-PROCESSES.json").write_text(json.dumps(receipts, indent=2) + "\n")
    segments = (output / "readelf.stdout").read_bytes()
    if b"INTERP" in segments or b"RWE" in segments:
        raise ValueError("Unexpected interpreter or writable executable segment")
    executable.chmod(0o500)
    report = {"schema": "hepta.runtime.stream-handoff-native.executable.v1",
              "elf_bytes": executable.stat().st_size, "elf_sha256": digest(executable.read_bytes()),
              "owner_image_sha256": digest(owner), "json_image_sha256": digest(value),
              "sha_image_sha256": digest(hasher), "stream_image_sha256": digest(stream),
              "owner_compiler": owner_manifest["compiler_commit"], "json_compiler": value_manifest["compiler_commit"],
              "owner_source_sha256": source, "kernel_sha256": digest(kernel), "author_sha256": args.author_sha256,
              "scope": "handoff_receiver_only", "public_activation": False,
              "output_drain": False, "write_close_control": False, "terminal_archive": False}
    (output / "PACKAGE.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
