#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Link the stream owner with its retained native JSON and SHA-256 images."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess


HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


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
        raise ValueError(f"Manifest is not for the admitted Linux callable image: {manifest}")
    source = data["source"]
    if Path(source).name != source or not source.endswith(".hepta"):
        raise ValueError("Expected a native source member basename")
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
    for name in ("authored", "durability-authored", "durability-manifest", "status-manifest", "json-manifest", "sha-manifest", "codec-manifest", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    for name in ("author-sha256", "durability-author-sha256", "durability-sha256", "status-sha256", "json-sha256", "sha-sha256", "codec-sha256"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()

    authored = json.loads(pinned(args.authored / "AUTHOR.json", args.author_sha256))
    if authored["schema"] != "hepta.runtime.stream-final-status.author.v1":
        raise ValueError("Unexpected authoring receipt schema")
    bindings = authored["source_inputs"]
    for name, binding in bindings.items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Expected relative source binding")
        pinned(ROOT / path, binding["sha256"])
    source = authored["source"]["sha256"]
    pinned(args.authored / "stream_final_status.hepta", source)
    status, status_manifest = load_image(args.status_manifest, args.status_sha256, source)
    if status_manifest.get("qualification") != "original_native_cold_admission":
        raise ValueError("Status image was not built by the admitted current compiler")
    value, value_manifest = load_image(args.json_manifest, args.json_sha256,
                                       bindings["native/serde_json_span.hepta"]["sha256"])
    hasher, hash_manifest = load_image(args.sha_manifest, args.sha_sha256,
                                       authored["archive_sha256_source"]["sha256"])
    codec, codec_manifest = load_image(args.codec_manifest, args.codec_sha256,
                                      bindings["native/binary_codec.hepta"]["sha256"])
    barrier_author = json.loads(pinned(args.durability_authored / "AUTHOR.json", args.durability_author_sha256))
    if barrier_author["schema"] != "hepta.runtime.stream-final-durability.author.v1":
        raise ValueError("Unexpected terminal durability author receipt")
    for name, binding in barrier_author["source_inputs"].items():
        path = Path(name)
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("Expected relative durability source binding")
        pinned(ROOT / path, binding["sha256"])
    barrier_source = barrier_author["source"]["sha256"]
    pinned(args.durability_authored / "stream_final_durability.hepta", barrier_source)
    barrier, barrier_manifest = load_image(args.durability_manifest, args.durability_sha256, barrier_source)
    for helper in (value_manifest, hash_manifest, codec_manifest, barrier_manifest):
        if (helper.get("qualification") != "original_native_cold_admission"
                or helper["compiler_commit"] != status_manifest["compiler_commit"]):
            raise ValueError("Byte owner is not bound to the admitted status compiler")
    kernel = pinned(HERE / "kernel.S", bindings["authoring/stream_final_status/kernel.S"]["sha256"])

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    for name, raw in (("status.bin", status), ("durability.bin", barrier), ("json.bin", value), ("sha.bin", hasher), ("codec.bin", codec), ("kernel.S", kernel)):
        (output / name).write_bytes(raw)
    executable = output / "hia-stream-final-status"
    receipts = []
    try:
        run(["as", "--64", "-o", "boundary.o", "kernel.S"], output, receipts)
        run(["ld", "-nostdlib", "-z", "noexecstack", "--build-id=none", "-o", executable.name,
             "boundary.o"], output, receipts)
        run(["readelf", "-lW", executable.name], output, receipts)
    finally:
        (output / "BUILD-PROCESSES.json").write_text(json.dumps(receipts, indent=2) + "\n")
    segments = (output / "readelf.stdout").read_bytes()
    if b"INTERP" in segments or b"RWE" in segments:
        raise ValueError("Unexpected interpreter or writable executable segment")
    executable.chmod(0o500)
    report = {"schema": "hepta.runtime.stream-final-status.executable.v1", "elf_bytes": executable.stat().st_size,
              "elf_sha256": digest(executable.read_bytes()), "status_image_sha256": digest(status),
              "durability_image_sha256": digest(barrier), "durability_source_sha256": barrier_source,
              "durability_author_sha256": args.durability_author_sha256, "terminal_durability": True,
              "json_image_sha256": digest(value), "status_compiler": status_manifest["compiler_commit"],
              "json_compiler": value_manifest["compiler_commit"], "kernel_sha256": digest(kernel),
              "status_source_sha256": source, "author_sha256": args.author_sha256, "terminal_only": False, "live_legacy_broker": True,
              "terminal_archive": True, "live_archive": bool(authored.get("live_archive_route")),
              "stream_list": bool(authored.get("list_route")),
              "private_stream_effect": bool(authored.get("private_effect_route")),
              "sha_image_sha256": digest(hasher), "codec_image_sha256": digest(codec), "public_activation": False}
    (output / "PACKAGE.json").write_text(json.dumps(report, sort_keys=True, indent=2) + "\n")
    print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
