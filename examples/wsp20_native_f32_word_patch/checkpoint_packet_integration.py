"""Apply and reverse a source-bound private FP32 head packet through HIA.

The host validates the recorded tensor schema and source identities, derives
an exact byte-diff patch, and verifies the native output against one recorded
trained child tensor. It does not reconstruct the full child artifact: other
parameter tensors may differ. No inference or production write occurs here.
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import time

from api import (INVALID_INDEX, INVALID_ORDER, INVALID_WORD_WIDTH, MAX_BASE,
                 NONFINITE_WORD, STALE_WORD, NativePatchF32, patch, sha, unpack_words)

HERE = Path(__file__).resolve().parent
REPOSITORY = HERE.parents[1]


def checked_sha(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("invalid source identity")
    return value


def save_new(path, value):
    with path.open("x") as stream:
        json.dump(value, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def tensor_file(manifest_path, record):
    relative = Path(record["file"])
    if relative.is_absolute() or len(relative.parts) != 1 or relative.name in (".", ".."):
        raise ValueError("tensor packet must be a sibling regular file")
    source = manifest_path.parent / relative
    if source.is_symlink() or not source.is_file():
        raise ValueError("tensor packet is not a regular non-symlink file")
    data = source.read_bytes()
    if sha(data) != checked_sha(record["tensor_sha256"]):
        raise ValueError("source tensor packet changed")
    if record["source_packet_bits_identical"] is not True:
        raise ValueError("producer did not verify source-packet tensor identity")
    checked_sha(record["adapter_sha256"])
    return source, data


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--extraction-report", required=True, type=Path)
    parser.add_argument("--extraction-protocol", required=True, type=Path)
    parser.add_argument("--private-out", required=True, type=Path)
    parser.add_argument("--report", required=True, type=Path)
    args = parser.parse_args()
    started = time.perf_counter()
    private = args.private_out.resolve()
    if private.is_relative_to(REPOSITORY) or private.exists():
        raise ValueError("private integration output must be fresh and outside this repository")
    if args.report.exists():
        raise ValueError("public receipt exists; preserve the previous execution")
    manifest_path = args.manifest.resolve(strict=True)
    manifest_raw = manifest_path.read_bytes()
    if sha(manifest_raw) != checked_sha(args.manifest_sha256):
        raise ValueError("the explicitly pinned private manifest changed")
    manifest = json.loads(manifest_raw)
    if manifest["schema"] != "hepta.private-fp32-head-bit-packet.v1":
        raise ValueError("unrecognized producer schema")
    if manifest["visibility"] != "PRIVATE_MODEL_DERIVED_DO_NOT_PUBLISH":
        raise ValueError("producer visibility contract changed")
    if manifest["dtype"] != "F32" or manifest["byte_order"] != "little":
        raise ValueError("native entry requires explicit little-endian binary32")
    shape = manifest["shape"]
    if not shape or any(type(x) is not int or x <= 0 for x in shape):
        raise ValueError("invalid tensor shape")
    word_count = math.prod(shape)
    if word_count != manifest["element_count"] or word_count * 4 > MAX_BASE:
        raise ValueError("declared tensor shape or native extent differs")
    parent_path, base = tensor_file(manifest_path, manifest["parent"])
    latest_path, expected = tensor_file(manifest_path, manifest["latest"])
    if len(base) != word_count * 4 or len(expected) != len(base):
        raise ValueError("packet extent differs from declared tensor schema")
    extraction_raw = args.extraction_report.read_bytes()
    extraction = json.loads(extraction_raw)
    protocol_raw = args.extraction_protocol.read_bytes()
    protocol = json.loads(protocol_raw)
    if extraction["schema"] != "hepta.head-packet-extraction.v1" or extraction["status"] != "PASS":
        raise ValueError("upstream source-bound extraction has not passed")
    if extraction["packet_sha256"] != checked_sha(manifest["source_packet_sha256"]):
        raise ValueError("tensor packet and full extraction identify different inputs")
    if extraction["source_sha256"]["protocol.json"] != sha(protocol_raw):
        raise ValueError("source extraction protocol changed")
    for role in ("parent", "latest"):
        if protocol["expected_files_sha256"][role + "/adapter.safetensors"] != manifest[role]["adapter_sha256"]:
            raise ValueError("adapter identity differs from extraction protocol")
        if protocol[role + "_candidate_id"] != manifest[role]["candidate_id"]:
            raise ValueError("candidate identity differs from extraction protocol")
        for kind in ("parity", "serialized_packet_parity"):
            if extraction[kind][role]["all_pass"] is not True:
                raise ValueError("upstream functional packet parity has not passed")
    if extraction["no_parameter_updates_performed"] is not True:
        raise ValueError("upstream packet task changed its source parameter scope")
    old_words, new_words = unpack_words(base), unpack_words(expected)
    records = [(i, old, new) for i, (old, new) in enumerate(zip(old_words, new_words, strict=True)) if old != new]
    if len(records) != manifest["changed_bitwise_coordinates"] or not records:
        raise ValueError("source-bound difference count changed or the packet is a no-op")
    forward = patch(records)
    reverse = patch([(i, new, old) for i, old, new in records])
    native = NativePatchF32(args.target)
    output = native.apply(base, forward)
    if output != expected:
        raise AssertionError("native FP32 output differs from the recorded child tensor")
    untouched = [i for i, (old, new) in enumerate(zip(old_words, new_words, strict=True)) if old == new]
    if any(output[4*i:4*i+4] != base[4*i:4*i+4] for i in untouched):
        raise AssertionError("native patch changed an untargeted FP32 word")
    restored = native.apply(output, reverse)
    if restored != base:
        raise AssertionError("native inverse did not restore the entire original tensor byte packet")

    index, old, new = records[-1]
    stale = [*records[:-1], (index, old ^ 1, new)]
    high_bits = [*records[:-1], (index, old, new | (1 << 32))]
    nan = [*records[:-1], (index, old, 0x7fc00001)]
    refusals = []
    for label, data, wire, expected_status in (
        ("actual_late_stale", base, patch(stale), STALE_WORD),
        ("actual_late_high32", base, patch(high_bits), INVALID_WORD_WIDTH),
        ("actual_late_nan", base, patch(nan), NONFINITE_WORD),
        ("actual_late_out_of_range", base, patch([*records, (word_count, 0, 0)]), INVALID_INDEX),
        ("actual_late_duplicate", base, patch([*records, records[-1]]), INVALID_ORDER),
        ("forward_replay_on_candidate", output, forward, STALE_WORD),
        ("inverse_on_wrong_parent", base, reverse, STALE_WORD),
    ):
        status, preserved = native.raw(data, wire)
        if status != expected_status or preserved != b"\xa5" * len(data):
            raise AssertionError("actual tensor packet refusal changed output: " + label)
        refusals.append(dict(case=label, status=status, output_unchanged=True, inputs_unchanged=True))
    for path, before in ((manifest_path, manifest_raw), (parent_path, base), (latest_path, expected),
                         (args.extraction_report, extraction_raw), (args.extraction_protocol, protocol_raw)):
        if path.read_bytes() != before:
            raise AssertionError("a read-only local source file changed during the integration")

    os.umask(0o077)
    private.mkdir(parents=True, exist_ok=False)
    for name, data in (("parent_tensor.bin", base), ("forward_patch.bin", forward),
                       ("native_candidate_tensor.bin", output), ("inverse_patch.bin", reverse),
                       ("native_restored_tensor.bin", restored), ("source_manifest.json", manifest_raw)):
        with (private / name).open("xb") as stream:
            stream.write(data)
    result = dict(schema="wsp20-native-f32-actual-tensor-integration-v1", status="pass",
        scope="One actual trained checkpoint tensor pair; source-bound native byte transport and inverse proof only; not full child artifact reconstruction",
        source_sha256={name: sha((HERE / name).read_bytes()) for name in
            ("checkpoint_packet_integration.py", "api.py", "word_patch_f32.pseudo", "word_patch_f32.hepta")},
        build_receipt_sha256=sha((args.target / "build.json").read_bytes()),
        native_image_sha256=native.receipt["build"]["artifact_sha256"],
        input_identities=dict(private_manifest_sha256=sha(manifest_raw),
            extraction_report_sha256=sha(extraction_raw), extraction_protocol_sha256=sha(protocol_raw),
            full_packet_sha256=manifest["source_packet_sha256"],
            parent_adapter_sha256=manifest["parent"]["adapter_sha256"],
            child_adapter_sha256=manifest["latest"]["adapter_sha256"],
            parent_tensor_sha256=sha(base), expected_child_tensor_sha256=sha(expected)),
        output_identities=dict(forward_patch_sha256=sha(forward), native_candidate_sha256=sha(output),
            inverse_patch_sha256=sha(reverse), native_restored_sha256=sha(restored)),
        tensor=dict(dtype="F32", byte_order="little", words=word_count,
            tensor_bytes=len(base), changed_words=len(records), unchanged_words=len(untouched),
            patch_bytes=len(forward), byte_identical_to_recorded_child_tensor=True,
            untouched_words_preserved=True, inverse_restores_all_original_bytes=True),
        native_calls=dict(successful=2, refused=len(refusals)), refusals=refusals,
        provenance=dict(producer_source_packet_bits_identical=True,
            extraction_full_forward_and_serialized_packet_parity_passed=True,
            original_extraction_quality_holdout_count=extraction["quality_holdout_count"],
            source_checkpoints_verified_by_extraction_producer=True,
            local_packet_and_receipt_sources_unchanged=True,
            remote_checkpoint_read_or_write_by_this_script=False),
        claims=dict(actual_native_execution=True, actual_fp32_tensor_transport=True,
            inverse_through_same_hia_primitive=True, private_parameter_values_published=False,
            native_full_model_parsing=False, native_forward_inference=False,
            new_model_quality_test=False, quality_improvement=False,
            full_child_artifact_reconstructed=False, whole_checkpoint_adaptation=False,
            production_artifact_written=False, production_rollback=False, crash_atomic=False),
        elapsed_seconds=time.perf_counter() - started,
        environment=dict(python=platform.python_version(), machine=platform.machine()))
    private_result = dict(result, private_tensor_key=manifest["tensor_key"], private_tensor_shape=shape)
    save_new(private / "integration_private.json", private_result)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    save_new(args.report, result)
    print(json.dumps(dict(status="pass", tensor_words=word_count, changed_words=len(records),
        unchanged_words=len(untouched), exact_native_apply=True, exact_native_inverse=True,
        bytes_restored=len(restored), refusal_cases=len(refusals)), sort_keys=True))


if __name__ == "__main__":
    main()
