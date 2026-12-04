#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Pack the installed native_jobs graph using the original HIA image packer."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from author import MEMBERS, ROOT


BASE_MANIFEST = "48ce85202c9c5990637c739f337eeb2fcdbd31390f830b7fcc3513f206c8559c"
COMPILER_COMMIT = "6056b159a3a9201017976f9f2d6b37910c72ac51"
COMPILER = "acb6478d1a466d17210611c5fcbbd5aeec3109b0813e917f0bb5c8419f3c33a9"
IMAGES = {
    "json": "9fad88ebcf92f9ea9cbd4a61c015a55ad5c32674c5e8ae04fa9080179720f6fa",
    "identity": "602b01a0251a0828a8c776d2a4a93ea240cc7660a8a13397f4eb04900f964061",
    "validation": "25edc4738298c0a3150a7d8ee34234c946f110abaf2422505e60dff54f1411db",
    "rea_profiles_value": "ba57caee481d94695b3058d25acbeca819b416d4fde5b06e45002bc931ec13f3",
}


def sha(raw):
    return sha256(raw).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checked_read(path, expected):
    require(path.is_file() and not path.is_symlink(), f"Expected an ordinary file: {path}")
    raw = path.read_bytes()
    require(sha(raw) == expected, f"File identity differs: {path}")
    return raw


def member_path(manifest, name):
    require(isinstance(name, str) and name not in ("", ".", "..") and Path(name).name == name,
            f"Expected a member basename: {manifest}")
    return manifest.parent / name


def load_replacement(manifest, role):
    metadata = manifest.read_bytes()
    doc = json.loads(metadata)
    source_hash = MEMBERS[role][1]
    image_hash = IMAGES[role]
    require(doc["schema"] == "hepta.runtime.native-module.v1"
            and doc["abi"] == "hepta.runtime.borrowed-bytes.linux-x86_64.v1"
            and doc["target"] == "linux-x86_64" and doc["standalone"] is None
            and doc["buffer_profile"] == "history.v1"
            and doc["compiler_commit"] == COMPILER_COMMIT and doc["compiler_sha256"] == COMPILER
            and doc["source_sha256"] == source_hash and doc["image_sha256"] == image_hash,
            f"Native member or compiler identity differs: {role}")
    checked_read(member_path(manifest, doc["source"]), source_hash)
    image = checked_read(member_path(manifest, doc["image"]), image_hash)
    return image, {"source_sha256": source_hash, "image_sha256": image_hash,
                   "manifest_sha256": sha(metadata), "image_bytes": len(image)}


def read_frame(frame, pack, names):
    require(frame[:8] == b"HIAIMG02", "Unknown HIA image frame")
    prefix_size, count, patch_count, reserved = struct.unpack_from("<4Q", frame, 8)
    require(reserved == 0 and count == len(names) == len(set(names)) == 157
            and patch_count == len(pack["fixed_patches"]), "Original pack inventory differs")
    end = 40 + prefix_size
    sizes = struct.unpack_from(f"<{count}Q", frame, end)
    start = end + 8 * count
    cursor = start + 24 * patch_count
    patches = list(struct.iter_unpack("<3Q", frame[start:cursor]))
    require(patches == [tuple(row) for row in pack["fixed_patches"]], "Original patches differ")
    parts = []
    for size in sizes:
        parts.append(frame[cursor:cursor + size])
        cursor += size
    require(cursor == len(frame), "Original image extent differs")
    return frame[40:end], patches, parts


def image_frame(prefix, patches, parts):
    return (b"HIAIMG02" + struct.pack("<4Q", len(prefix), len(parts), len(patches), 0)
            + prefix + b"".join(struct.pack("<Q", len(part)) for part in parts)
            + b"".join(struct.pack("<3Q", *patch) for patch in patches) + b"".join(parts))


def independent_image(prefix, patches, parts):
    image = bytearray(prefix)
    starts = []
    for part in parts:
        image.extend(bytes((-len(image)) % 16))
        starts.append(len(image))
        image.extend(part)
    text_size = len(image)
    image.extend(bytes((-text_size) % 4096))
    for kind, offset, index in patches:
        if kind == 1:
            struct.pack_into("<Q", image, offset, 4194304 + starts[index])
        else:
            require(kind == 2, "Unknown original image patch")
            struct.pack_into("<I", image, offset, starts[index] - offset - 4)
    struct.pack_into("<QQ", image, 96, text_size, text_size)
    struct.pack_into("<QQQ", image, 128, len(image), 4194304 + len(image), 4194304 + len(image))
    return bytes(image), starts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path, required=True,
                        help="Pinned current public build directory with manifest, pack frame and ELF")
    parser.add_argument("--packer-manifest", type=Path, required=True)
    for role in MEMBERS:
        parser.add_argument("--" + role.replace("_", "-"), type=Path, required=True,
                            help=f"Exact compiler manifest for {role}")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(ROOT / "scripts"))
    from hia_native_loader import NativeModule

    manifest = json.loads(checked_read(args.baseline / "manifest.json", BASE_MANIFEST))
    pack = manifest["pack"]
    names = manifest["physical_image_members"]
    old_frame = checked_read(args.baseline / "pack.input.bin", pack["input_sha256"])
    old_image = checked_read(args.baseline / "runtime-mcp.elf", manifest["elf_sha256"])
    prefix, patches, old_parts = read_frame(old_frame, pack, names)
    reconstructed, prior_starts = independent_image(prefix, patches, old_parts)
    require(reconstructed == old_image and prior_starts == pack["image_offsets"]
            and image_frame(prefix, patches, old_parts) == old_frame,
            "Could not reproduce the exact original public build")

    changes = {}
    parts = list(old_parts)
    for role in MEMBERS:
        index = names.index(role)
        parts[index], row = load_replacement(getattr(args, role), role)
        changes[role] = {**row, "previous_image_sha256": sha(old_parts[index]), "physical_index": index}
    frame = image_frame(prefix, patches, parts)
    expected, starts = independent_image(prefix, patches, parts)
    with NativeModule(args.packer_manifest, manifest_sha256=pack["manifest_sha256"]) as module:
        code, reply, workspace = module.invoke_raw(frame, output_capacity=32 + len(expected),
                                                   workspace_capacity=pack["workspace_capacity"])
    require(code == 32 and reply[:32] == b"HIAIMR02" + struct.pack("<3Q", 0, len(expected), 0)
            and reply[32:] == expected, "Native packer differs from the independent layout")
    inverse = [old_parts[i] if role in changes else expected[starts[i]:starts[i] + len(parts[i])]
               for i, role in enumerate(names)]
    require(image_frame(prefix, patches, inverse) == old_frame, "Original pack frame inverse differs")

    output = args.output.absolute()
    output.mkdir(mode=0o700)
    elf = output / "runtime-mcp.elf"
    elf.write_bytes(expected)
    elf.chmod(0o500)
    (output / "pack.input.bin").write_bytes(frame)
    (output / "pack.reply-header.bin").write_bytes(reply[:32])
    (output / "pack.workspace.bin").write_bytes(workspace)
    (output / "manifest.json").write_text(json.dumps({
        "schema": "hepta.runtime.installed-native-jobs.scoped-pack.v1", "status": "PACKED_NOT_DEPLOYED",
        "original_manifest_sha256": BASE_MANIFEST, "original_elf_sha256": manifest["elf_sha256"],
        "compiler_commit": COMPILER_COMMIT, "compiler_sha256": COMPILER,
        "packer_manifest_sha256": pack["manifest_sha256"], "image_prefix_sha256": sha(prefix),
        "pack_input_sha256": sha(frame), "pack_output_sha256": sha(reply), "pack_return": code,
        "elf_sha256": sha(expected), "elf_bytes": len(expected), "changes": changes,
        "unchanged_image_count": len(parts) - len(changes), "full_original_frame_inverse": True,
        "default_graph_changed": False, "runtime_qualification": False,
    }, sort_keys=True, indent=2) + "\n")


if __name__ == "__main__":
    main()
