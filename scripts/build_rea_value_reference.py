# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Build the retained Value reference by invoking its real HIA emitter."""
from pathlib import Path
import argparse
import json
import struct

from hia_native_build import NativeBuild, digest, json_bytes, write_new

COMPILER = "d3e2c90173cf733e42b299d0c4274df4b593a12f"
COMPILER_IMAGE = "bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0"
SPECS = {'value_ref': {'label': 'rea_value_ref_engine_packer', 'source_sha256': '7ae81962a25debbc63181a45611a9c9ec8e72c9ca57c309b7405773b26f08f01', 'source_bytes': 29777, 'composition_sha256': '2156df12dfaf81f2f605e4d89fcab81f5e42e6f808aa7c5d61e464cf2b4cbaa1', 'mechanical': 'rea_value_ref_engine.S', 'mechanical_sha256': '85ca2de99a1a69b7fbcd5e97f3365e858cf24a04dc0ca258f19299855711d461', 'request': 'HRVFPQ01', 'response': 'HRVFPK01', 'version': 1, 'header': 80, 'flat': 1437, 'flat_sha256': 'ef62b42417d982a93708b6469e824a3c7174059c158629c956f51766a680f3cb', 'roles': ['create', 'retain', 'borrow', 'release', 'state'], 'entries': [0, 253, 337, 565, 762]}}

def build_capability(builder: NativeBuild, runtime_root: Path, kind: str) -> Path:
    if kind not in SPECS:
        raise ValueError("unknown closed REA capability")
    root = runtime_root.resolve(strict=True)
    spec = SPECS[kind]
    paths = {
        "source": root / ("native/" + spec["label"] + ".hepta"),
        "composition": root / ("native/" + spec["label"] + "_composition.json"),
        "mechanical": root / ("scripts/" + spec["mechanical"]),
    }
    captured = {name: path.read_bytes() for name, path in paths.items()}
    if (len(captured["source"]) != spec["source_bytes"]
            or any(digest(raw) != spec[key + "_sha256"] for key, raw in captured.items())):
        raise ValueError("REA fixed capability source differs")
    comp = json.loads(captured["composition"])
    mech = comp["mechanical"]
    if (comp["source"] != {"bytes": spec["source_bytes"], "sha256": spec["source_sha256"]}
            or mech["flat_bytes"] != spec["flat"]
            or mech["flat_sha256"] != spec["flat_sha256"]
            or mech["source_sha256"] != spec["mechanical_sha256"]
            or mech["reference_executed"] is not False):
        raise ValueError("REA capability composition differs")
    if kind == "parent":
        entries = [mech["entries"][name] for name in spec["roles"]]
    else:
        prefix = {"edit": "rea_value_edit_", "spawn": "rea_spawn_",
                  "flow": "rea_evidence_flow_", "value_ref": "rea_value_ref_"}[kind]
        entries = [mech["exports"][prefix + name] for name in spec["roles"]]
    if entries != spec["entries"]:
        raise ValueError("REA capability entry table differs")

    name = "rea-cap-" + kind
    emitter_manifest = builder.compile(name + "-emitter", paths["source"], standalone=None)
    manifest_raw = emitter_manifest.read_bytes()
    meta = json.loads(manifest_raw)
    image_path = emitter_manifest.parent / meta["image"]
    image = image_path.read_bytes()
    copied_source = emitter_manifest.parent / meta["source"]
    if (meta["compiler_commit"] != COMPILER
            or meta["compiler_sha256"] != COMPILER_IMAGE
            or meta["source_sha256"] != spec["source_sha256"]
            or copied_source.read_bytes() != captured["source"]
            or meta["image_sha256"] != digest(image)
            or meta["standalone"] is not None):
        raise ValueError("REA capability compiler identity differs")
    request = spec["request"].encode() + struct.pack("<QQ", spec["version"], 0)
    folder = builder.root / "products" / name
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    from tools.qualify_hia_selfhost import invoke
    receipt, output = invoke(folder, "actual-hia-emission", image_path, request)
    size = spec["header"] + spec["flat"]
    if (receipt.get("status") != "returned"
            or type(receipt.get("abi_status")) is not int or receipt["abi_status"] != 0
            or type(receipt.get("core_u32")) is not int or receipt["core_u32"] != size
            or type(receipt.get("result_u64")) is not int or receipt["result_u64"] != size
            or type(receipt.get("input_bytes")) is not int or receipt["input_bytes"] != 24
            or receipt.get("source_unchanged") is not True
            or receipt.get("input_sha256") != digest(request)
            or receipt.get("artifact_sha256") != digest(image)
            or receipt.get("output_sha256") != digest(output)
            or receipt.get("forbidden_compiler_modules_loaded") != []
            or len(output) < size):
        raise ValueError("REA capability emission receipt is incomplete")
    frame = output[:size]
    words = [int.from_bytes(spec["response"].encode(), "little"),
             spec["version"], spec["header"], spec["flat"], *entries]
    if kind != "parent":
        words.append(0)
    expected_header = struct.pack("<" + "Q" * len(words), *words)
    if (len(expected_header) != spec["header"] or frame[:spec["header"]] != expected_header
            or digest(frame[spec["header"]:]) != spec["flat_sha256"]):
        raise ValueError("actual HIA capability differs from its fixed image")
    builder._recheck()
    if (any(path.read_bytes() != captured[key] for key, path in paths.items())
            or emitter_manifest.read_bytes() != manifest_raw
            or copied_source.read_bytes() != captured["source"]
            or image_path.read_bytes() != image):
        raise ValueError("REA capability input or admitted manifest changed")
    write_new(folder / "emitted-frame.bin", frame)
    write_new(folder / "module.image.bin", frame[spec["header"]:])
    record = {
        "schema": "hepta.runtime.retained-value-reference-build.v1",
        "kind": kind, "compiler_commit": COMPILER, "compiler_sha256": COMPILER_IMAGE,
        "source_sha256": spec["source_sha256"],
        "composition_sha256": spec["composition_sha256"],
        "mechanical_source_sha256": spec["mechanical_sha256"],
        "emitter_manifest": str(emitter_manifest),
        "emitter_manifest_sha256": digest(manifest_raw),
        "emitter_image_sha256": digest(image),
        "native_emitter_receipt": receipt,
        "header_bytes": spec["header"], "roles": spec["roles"], "entries": entries,
        "image": "module.image.bin", "image_bytes": spec["flat"],
        "image_sha256": spec["flat_sha256"],
        "frame": "emitted-frame.bin", "frame_bytes": len(frame), "frame_sha256": digest(frame),
        "assembler_used_in_construction": False, "reference_product_used": False,
        "runtime_python_required": False, "runtime_libc_required": False,
        "matching_source_cold_qualified": False,
        "default_public_qualified": False, "whole_runtime_qualified": False,
    }
    manifest = folder / "manifest.json"
    write_new(manifest, json_bytes(record))
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime", "hepta", "build-root"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--kind", choices=tuple(SPECS), required=True)
    args = parser.parse_args()
    manifest = build_capability(NativeBuild(args.hepta, args.build_root),
                                args.runtime, args.kind)
    print(json.dumps({"manifest": str(manifest), "default_public_qualified": False}))


if __name__ == "__main__":
    main()
