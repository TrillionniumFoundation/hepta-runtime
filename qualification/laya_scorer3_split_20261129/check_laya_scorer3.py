"""Independent stdlib numerical check for the fixed Laya scorer.3 suffix.

This program never evaluates a neural layer. It reads two already produced
outputs and original cached logits/masks, verifies pinned source bytes and
compares every declared scalar. The executing source, native/reference
executables and their packet binding must be authenticated by the driver.
No labels, calibration, gradients, fit or threshold selection are permitted.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import stat
import struct
import sys

SCHEMA = "hepta.laya.scorer3-independent-numeric-check.v1"
FORMAT_BLOB = "9488e2db836e23cef6eaf7a1b91cf27ddb49b975"
FORMAT_SHA256 = "2e0ba22cb68a9488b0dbe59add8ddae9e050bc0877e9c85ed485f51552774f86"
ROWS, OPTIONS, WIDTH, CHUNKS = 512, 7, 768, 16
VALUES = ROWS * OPTIONS
PACKET_BYTES = 22072137
OUTPUT_BYTES = 143384
RESULT_BYTE_LIMIT = 262144
TOLERANCE = 1e-5
MASK_BITS = 0xC61C4000  # exact F32 -10000.0
PACKET_CONTEXT_SHA256 = (
    "9d628fd971b700382ac6f65920a86f149777b2e748e0c955fb3b19695aa8f204",
    "708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1",
    "12b62bed64b33afc5138f788c7aa8685924cbdae81753346880e5cce5711c2e1",
    "41ce2a721b4e244d93e9fc60fb38d3f7a6bc3410bec7888bf34ec84434a04071",
    "7a88ba443c14348024ef7d1e814a3579bb7be4f8b1af6fa809235274a9c19729",
    "105374c817c966a6d480de2d822eb8bbba056536a7562857f6cef7764fcb9ae5",
    "e52500864e1ec7d7981699ff88dafaee48fdfe1c9025589ca878f129915e1a2d",
    "52211b7707fe437309a07c5ada2ee13ef1fb84b7dade8362021add88d75874ac",
    "64bfa801f4d98c795f64d76fedea70c377b5b9225a26d73c426893e5338be29d",
    "cb531f2ffc75956ae165623ccd15267547aa791e97dd1eac8f386aa23c5a3da5",
)
SECTIONS = (
    (348, 2467, "base3_custody_original_json", None, "708a1840a029c7f1009d20297f2d75e4dc0d1b9cf7e4df0410d72fac8cf161d1"),
    (2815, 1536, "base3_weight_original_f16", None, "239a0f9e248bae8a226ddacfe50d466fff87c538142f3fafdde0f8b46e3d5476"),
    (4351, 2, "base3_bias_original_f16", None, "913ff7834221bb7056374f12c0971fa66884577980ee4b4aae2215f32e46b354"),
    (4353, 9572, "parent_original_safetensors", None, "52adec4b889f2898d554877e3534f3121503f88850920868e9adc5b6547a7a73"),
    (13925, 9572, "candidate_original_safetensors", None, "ddc4dbbb17d14a33b468bb1282281455941f944d84b868a8bb49f22432e2246f"),
    (23497, 1378040, "original_feature_chunk", 0, "dc41a776e793e55cd5315fac872dfd9d4e057daab872af6889727e9e90b8ebc5"),
    (1401537, 1378040, "original_feature_chunk", 32, "297500fd5805f9d266265b6b05f26bf654a06889c62b0ba505af38508c0af3ca"),
    (2779577, 1378040, "original_feature_chunk", 64, "8a8f85aa8dabf553819e17b22c8faf07bcaa2f88c2740508ed17fb5e8effc0ae"),
    (4157617, 1378040, "original_feature_chunk", 96, "b1b722f7eb7c6fe14e2850864f76e61cae901eceeade3db23dfa25271d441200"),
    (5535657, 1378040, "original_feature_chunk", 128, "f06d63ddd7e4d23c053696f3b2cb70f6041147f3e388c18fc02a4ca9df085952"),
    (6913697, 1378040, "original_feature_chunk", 160, "a27257a119f9bb4f2795cf694fc42a98ac7ae31365308fa92bb50bdf454d85e6"),
    (8291737, 1378040, "original_feature_chunk", 192, "ec6f6b4fff25bc8a2813238bb5aa6e379ff25144cd1a0bfd8f7640ca5250bc18"),
    (9669777, 1378040, "original_feature_chunk", 224, "5695ba63d5dc4cf5f17881c41ddedfb3e4c2b0b0a302587d4f6f998b1ce118d1"),
    (11047817, 1378040, "original_feature_chunk", 256, "5ea11cb2aa8547e9fecf712ac98901881471178b728142e6e1063bc4e2621a35"),
    (12425857, 1378040, "original_feature_chunk", 288, "30da82d85b7b6d0b95cdf4dc2ae3c62ec9b209e92b952e58a051f19b732d131e"),
    (13803897, 1378040, "original_feature_chunk", 320, "902e199a2089059cfc444723a4e2a325b98822e9656abd0f342345c6cb069ee0"),
    (15181937, 1378040, "original_feature_chunk", 352, "c8eabe26c3f7acd2e60337e84f9bf3236fa743be135d229429170963c8d55493"),
    (16559977, 1378040, "original_feature_chunk", 384, "13a7bc09b1ea1772462d54088191ee98bf2a18d72f3cf800042a1bd4f83d424c"),
    (17938017, 1378040, "original_feature_chunk", 416, "22fccfb932b890cc08596cc01e77f77a946508739030c0334c74698b0ee2c290"),
    (19316057, 1378040, "original_feature_chunk", 448, "4bb7fd782f8973dbe3a47848832fcced2263e258dc6bb6d0d5272d72e5612d0d"),
    (20694097, 1378040, "original_feature_chunk", 480, "2d06cae69e6d324cf3ff2815d7d9743353f5e3abdeca94ac5578ad91564c9570"),
)
RECORDS = tuple(f"{phase}/{stage}" for phase in ("parent", "candidate")
                for stage in ("base", "inner", "adapter", "unmasked", "logits"))
CHUNK_HEADER = {
    "features": {"dtype": "F32", "shape": [32, 7, 768],
                 "data_offsets": [0, 688128]},
    "last_input": {"dtype": "F32", "shape": [32, 7, 768],
                   "data_offsets": [688128, 1376256]},
    "parent_action_logits": {"dtype": "F32", "shape": [32, 2],
                             "data_offsets": [1376256, 1376512]},
    "parent_logits": {"dtype": "F32", "shape": [32, 7],
                      "data_offsets": [1376512, 1377408]},
    "marker_mask": {"dtype": "BOOL", "shape": [32, 7],
                    "data_offsets": [1377408, 1377632]},
}


class Denied(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise Denied(reason)


def new_counters():
    return {
        "packet_sections_hash_attempted": 0,
        "packet_sections_hash_verified": 0,
        "original_feature_chunks_hash_verified": 0,
        "output_f32_values_decoded": 0,
        "cached_parent_f32_values_decoded": 0,
        "mask_bool_bytes_decoded": 0,
        "stage_scalar_error_comparisons": 0,
        "additional_parent_cache_scalar_error_comparisons": 0,
        "argmax_rows_computed": 0,
        "argmax_equality_pairs_checked": 0,
        "model_forward_calls": 0,
        "suffix_forward_calls": 0,
        "encoder_forward_calls": 0,
        "gradient_steps": 0,
        "label_values_decoded": 0,
        "calibrator_fits": 0,
        "last_input_numeric_values_decoded": 0,
        "base_or_adapter_numeric_values_decoded": 0,
        "weight_mutations": 0,
    }


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical_path(value, *, allow_missing_leaf=False):
    require(isinstance(value, str), "PATH_STRING_REQUIRED")
    require(os.path.isabs(value) and os.path.normpath(value) == value,
            "ABSOLUTE_CANONICAL_PATH_REQUIRED")
    path = Path(value)
    # Reject symlink components, including the leaf for every input.
    for item in (*reversed(path.parents), path):
        try:
            metadata = os.lstat(item)
        except FileNotFoundError:
            if allow_missing_leaf and item == path:
                continue
            raise
        require(not stat.S_ISLNK(metadata.st_mode), "SYMLINK_PATH_REJECTED")
        if item != path:
            require(stat.S_ISDIR(metadata.st_mode), "NON_DIRECTORY_COMPONENT")
    return path


def stat_signature(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_mode,
            metadata.st_nlink, metadata.st_size, metadata.st_mtime_ns,
            metadata.st_ctime_ns)


def read_pinned(value, expected_bytes, expected_sha256):
    require(isinstance(expected_sha256, str)
            and re.fullmatch("[0-9a-f]{64}", expected_sha256) is not None,
            "LOWERCASE_FULL_SHA256_REQUIRED")
    path = canonical_path(value)
    before = os.lstat(path)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1,
            "REGULAR_SINGLE_LINK_FILE_REQUIRED")
    require(before.st_size == expected_bytes, "INPUT_SIZE_MISMATCH")
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    pieces = []
    try:
        opened = os.fstat(descriptor)
        require(stat_signature(before) == stat_signature(opened),
                "INPUT_REPLACED_BEFORE_READ")
        remaining = expected_bytes
        while remaining:
            piece = os.read(descriptor, min(65536, remaining))
            require(bool(piece), "EARLY_INPUT_EOF")
            pieces.append(piece)
            remaining -= len(piece)
        require(os.read(descriptor, 1) == b"", "INPUT_GREW")
        require(stat_signature(opened) == stat_signature(os.fstat(descriptor)),
                "INPUT_CHANGED_DURING_READ")
    finally:
        os.close(descriptor)
    require(stat_signature(opened) == stat_signature(os.lstat(path)),
            "INPUT_REPLACED_AFTER_READ")
    raw = b"".join(pieces)
    actual = sha256(raw)
    require(actual == expected_sha256, "INPUT_SHA256_MISMATCH")
    return raw, {
        "path": str(path), "bytes": len(raw), "sha256": actual,
        "regular_single_link": True, "stable_during_read": True,
    }


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "DUPLICATE_HEADER_JSON_KEY")
        result[key] = value
    return result


def validate_chunk_header(raw):
    require(len(raw) == 1378040, "CHUNK_SIZE")
    require(struct.unpack_from("<Q", raw, 0) == (400,), "CHUNK_HEADER_LENGTH")
    header = json.loads(bytes(raw[8:408]).decode("utf-8"),
                        object_pairs_hook=unique_object)
    require(type(header) is dict and set(header) == set(CHUNK_HEADER),
            "CHUNK_EXACT_TENSOR_NAMES")
    for name, expected in CHUNK_HEADER.items():
        actual = header[name]
        require(type(actual) is dict and set(actual) == set(expected),
                "CHUNK_EXACT_TENSOR_FIELDS")
        require(type(actual["dtype"]) is str
                and actual["dtype"] == expected["dtype"], "CHUNK_DTYPE")
        for field in ("shape", "data_offsets"):
            value = actual[field]
            require(type(value) is list
                    and all(type(item) is int for item in value)
                    and value == expected[field], "CHUNK_SHAPE_OR_EXTENT")


def parse_packet(raw, counters):
    require(len(raw) == PACKET_BYTES, "PACKET_SIZE")
    require(raw[:8] == b"LAYAS3P1", "PACKET_MAGIC")
    require(struct.unpack_from("<5I", raw, 8) == (1, ROWS, OPTIONS, WIDTH, CHUNKS),
            "PACKET_VERSION_OR_DIMENSIONS")
    view = memoryview(raw)
    for index, expected in enumerate(PACKET_CONTEXT_SHA256):
        require(bytes(view[28 + 32*index:60 + 32*index]).hex() == expected,
                "PACKET_CONTEXT_PIN")
    # Finish every section's identity check before decoding any cache scalar.
    sections_report = []
    cursor = 348
    for offset, length, role, start, expected in SECTIONS:
        require(offset == cursor and offset + length <= len(raw),
                "INTERNAL_SECTION_LAYOUT")
        counters["packet_sections_hash_attempted"] += 1
        actual = sha256(view[offset:offset+length])
        require(actual == expected, "PACKET_SECTION_SHA256:" + role)
        counters["packet_sections_hash_verified"] += 1
        if role == "original_feature_chunk":
            counters["original_feature_chunks_hash_verified"] += 1
        sections_report.append({
            "offset": offset, "bytes": length, "role": role,
            "start": start, "sha256": actual,
        })
        cursor += length
    require(cursor == len(raw), "PACKET_TRAILING_BYTES")
    cached_values, cached_bits, mask = [], [], []
    for number, (offset, length, role, start, _) in enumerate(SECTIONS[5:]):
        require(role == "original_feature_chunk" and start == 32*number,
                "CHUNK_ORDER")
        chunk = view[offset:offset+length]
        validate_chunk_header(chunk)
        values = struct.unpack_from("<224f", chunk, 408 + 1376512)
        bits = struct.unpack_from("<224I", chunk, 408 + 1376512)
        counters["cached_parent_f32_values_decoded"] += len(values)
        require(all(math.isfinite(value) for value in values),
                "NONFINITE_CACHED_PARENT_LOGIT")
        flags = bytes(chunk[408 + 1377408:408 + 1377632])
        counters["mask_bool_bytes_decoded"] += len(flags)
        require(len(flags) == 224 and all(value in (0, 1) for value in flags),
                "NON_BOOLEAN_MASK")
        cached_values.extend(values)
        cached_bits.extend(bits)
        mask.extend(flags)
    require(len(cached_values) == len(cached_bits) == len(mask) == VALUES,
            "COHORT_LENGTH")
    return {
        "values": tuple(cached_values), "bits": tuple(cached_bits),
        "mask": tuple(mask), "sections": sections_report,
    }


def parse_output(raw, counters):
    require(len(raw) == OUTPUT_BYTES, "OUTPUT_SIZE")
    require(raw[:8] == b"LAYAS3O1", "OUTPUT_MAGIC")
    require(struct.unpack_from("<4I", raw, 8) == (1, ROWS, OPTIONS, 10),
            "OUTPUT_VERSION_OR_DIMENSIONS")
    values, bits, record_sha256 = {}, {}, {}
    for index, name in enumerate(RECORDS):
        offset = 24 + index * VALUES * 4
        current = struct.unpack_from("<3584f", raw, offset)
        current_bits = struct.unpack_from("<3584I", raw, offset)
        counters["output_f32_values_decoded"] += len(current)
        require(all(math.isfinite(value) for value in current),
                "NONFINITE_OUTPUT_STAGE:" + name)
        values[name], bits[name] = current, current_bits
        record_sha256[name] = sha256(memoryview(raw)[offset:offset+VALUES*4])
    require(24 + len(RECORDS)*VALUES*4 == len(raw), "OUTPUT_TRAILING_BYTES")
    return {"values": values, "bits": bits, "record_sha256": record_sha256}


def errors(left, right, left_bits, right_bits):
    require(len(left) == len(right) == len(left_bits) == len(right_bits) == VALUES,
            "INTERNAL_COMPARISON_LENGTH")
    differences = [abs(a-b) for a, b in zip(left, right)]
    largest = max(differences)
    index = differences.index(largest)  # deterministic first maximum
    return {
        "scalars": VALUES, "max_absolute_error": largest,
        "mean_absolute_error": math.fsum(differences) / VALUES,
        "root_mean_square_error": math.sqrt(math.fsum(x*x for x in differences) / VALUES),
        "first_maximum": {"row": index // OPTIONS, "option": index % OPTIONS},
        "bitwise_different_scalars": sum(a != b for a, b in zip(left_bits, right_bits)),
    }


def first_argmaxes(values, counters):
    require(len(values) == VALUES, "ARGMAX_LENGTH")
    choices = []
    for row in range(ROWS):
        start = row * OPTIONS
        best = 0
        for option in range(1, OPTIONS):
            if values[start + option] > values[start + best]:
                best = option
        choices.append(best)
    counters["argmax_rows_computed"] += ROWS
    return choices


def argmax_pair(left, right, counters):
    require(len(left) == len(right) == ROWS, "ARGMAX_PAIR_LENGTH")
    mismatches = [row for row, (a, b) in enumerate(zip(left, right)) if a != b]
    counters["argmax_equality_pairs_checked"] += ROWS
    return {
        "rows": ROWS, "matching_rows": ROWS-len(mismatches),
        "mismatch_rows": mismatches, "passed": not mismatches,
        "tie_rule": "first_index_on_the_complete_seven_masked_logits",
    }


def index_summary(indices):
    encoded = json.dumps(indices, separators=(",", ":")).encode("ascii")
    return {
        "count": len(indices), "first_at_most_32": indices[:32],
        "all_flat_indices_sha256": sha256(encoded),
        "hash_encoding": "compact_json_array_of_all_indices_in_increasing_order",
    }


def mask_contract(bits, mask, unmasked_bits=None):
    require(len(bits) == len(mask) == VALUES, "MASK_LENGTH")
    if unmasked_bits is not None:
        require(len(unmasked_bits) == VALUES, "UNMASKED_LENGTH")
    bad_false = [i for i, flag in enumerate(mask) if not flag and bits[i] != MASK_BITS]
    bad_true = ([] if unmasked_bits is None else
                [i for i, flag in enumerate(mask) if flag and bits[i] != unmasked_bits[i]])
    return {
        "false_slots": sum(not flag for flag in mask),
        "false_slot_exact_f32_minus_10000": not bad_false,
        "bad_false_slots": index_summary(bad_false),
        "true_slot_exact_unmasked_copy_checked": unmasked_bits is not None,
        "true_slot_exact_unmasked_copy": None if unmasked_bits is None else not bad_true,
        "bad_true_slots": index_summary(bad_true),
        "passed": not bad_false and not bad_true,
    }


def compare(native, reference, packet, counters):
    stage_reports = {}
    for name in RECORDS:
        stage_reports[name] = errors(native["values"][name], reference["values"][name],
                                     native["bits"][name], reference["bits"][name])
        counters["stage_scalar_error_comparisons"] += VALUES
    # Error summaries above already cover both final-logit comparisons.
    cached_reports = {}
    for label, output in (("native_parent_vs_cache", native),
                          ("reference_parent_vs_cache", reference)):
        cached_reports[label] = errors(output["values"]["parent/logits"], packet["values"],
                                       output["bits"]["parent/logits"], packet["bits"])
        counters["additional_parent_cache_scalar_error_comparisons"] += VALUES
    choices = {
        "cache": first_argmaxes(packet["values"], counters),
        "native_parent": first_argmaxes(native["values"]["parent/logits"], counters),
        "native_candidate": first_argmaxes(native["values"]["candidate/logits"], counters),
        "reference_parent": first_argmaxes(reference["values"]["parent/logits"], counters),
        "reference_candidate": first_argmaxes(reference["values"]["candidate/logits"], counters),
    }
    pairs = (
        ("native_parent_vs_reference", "native_parent", "reference_parent",
         stage_reports["parent/logits"]),
        ("native_candidate_vs_reference", "native_candidate", "reference_candidate",
         stage_reports["candidate/logits"]),
        ("native_parent_vs_cache", "native_parent", "cache",
         cached_reports["native_parent_vs_cache"]),
        ("reference_parent_vs_cache", "reference_parent", "cache",
         cached_reports["reference_parent_vs_cache"]),
    )
    gates = {}
    for name, left, right, error in pairs:
        argmax = argmax_pair(choices[left], choices[right], counters)
        within = error["max_absolute_error"] <= TOLERANCE
        gates[name] = {
            "error": error, "maximum_absolute_tolerance": TOLERANCE,
            "within_tolerance": within, "argmax": argmax,
            "passed": within and argmax["passed"],
        }
    masks = {"original_cached_parent": mask_contract(packet["bits"], packet["mask"])}
    for label, output in (("native", native), ("reference", reference)):
        for phase in ("parent", "candidate"):
            masks[label + "_" + phase] = mask_contract(
                output["bits"][phase + "/logits"], packet["mask"],
                output["bits"][phase + "/unmasked"])
    all_masked_rows = [row for row in range(ROWS)
                       if not any(packet["mask"][row*OPTIONS:(row+1)*OPTIONS])]
    all_masked_rule = {
        name: [row for row in all_masked_rows if value[row] != 0]
        for name, value in choices.items()
    }
    all_masked_passed = not any(all_masked_rule.values())
    passed = (all(value["passed"] for value in gates.values())
              and all(value["passed"] for value in masks.values())
              and all_masked_passed)
    return {
        "passed": passed, "status": "PASS" if passed else "FAIL_NUMERICAL_GATE",
        "all_ten_stage_diagnostics": stage_reports,
        "intermediate_stage_threshold": None,
        "intermediate_stage_threshold_policy": "diagnostic_only_no_additional_error_threshold",
        "four_predeclared_final_logit_gates": gates,
        "mask_contract": masks,
        "all_masked_rows": all_masked_rows,
        "all_masked_argmax_must_be_zero": {
            "passed": all_masked_passed, "mismatch_rows_by_output": all_masked_rule,
        },
        "native_record_sha256": native["record_sha256"],
        "reference_record_sha256": reference["record_sha256"],
        "first_argmax_indices": choices,
        "accounting": {
            "output_records_compared": 10, "scalars_per_record": VALUES,
            "stage_scalar_error_comparisons": 10*VALUES,
            "additional_cache_scalar_error_comparisons": 2*VALUES,
            "total_actual_scalar_error_comparisons": 12*VALUES,
            "final_logit_gate_scalar_comparisons": 4*VALUES,
            "final_logit_gate_comparisons_reuse_stage_errors": True,
            "argmax_equality_pairs": 4*ROWS,
            "argmax_rows_computed": 5*ROWS,
            "additional_neural_evaluations": 0,
        },
    }


def write_new_report(value, report):
    path = canonical_path(value, allow_missing_leaf=True)
    require(not path.exists(), "OUTPUT_ALREADY_EXISTS")
    raw = (json.dumps(report, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")
    require(len(raw) <= RESULT_BYTE_LIMIT, "RESULT_BYTE_LIMIT")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        remaining = memoryview(raw)
        while remaining:
            written = os.write(descriptor, remaining)
            require(written > 0, "REPORT_SHORT_WRITE")
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    parent_descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY
                                | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(parent_descriptor)
    finally:
        os.close(parent_descriptor)
    return {"path": str(path), "bytes": len(raw), "sha256": sha256(raw)}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--packet", required=True)
    parser.add_argument("--packet-sha256", required=True)
    parser.add_argument("--native-output", required=True)
    parser.add_argument("--native-sha256", required=True)
    parser.add_argument("--reference-output", required=True)
    parser.add_argument("--reference-sha256", required=True)
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    counters = new_counters()
    report = {
        "schema": SCHEMA, "passed": False, "status": "FAIL_CLOSED",
        "fixed_format_blob": FORMAT_BLOB, "fixed_format_sha256": FORMAT_SHA256,
        "source_authentication_scope": (
            "Whole input files and fixed source sections are checked here. "
            "The driver separately binds the actually executed checker/reference/native "
            "source, executable, invocation, packet and complete process receipts."),
        "claim_limits": {
            "new_neural_execution": False, "new_quality_improvement": False,
            "new_blind_test": False, "full_encoder_reimplementation": False,
            "current_live_pocket4_backend_verified": False,
            "production_admission": False, "global_ndu_utility_verified": False,
        },
        "counters": counters, "inputs": {},
    }
    try:
        raw_packet, identity = read_pinned(args.packet, PACKET_BYTES, args.packet_sha256)
        report["inputs"]["packet"] = identity
        packet = parse_packet(raw_packet, counters)
        report["verified_original_sections"] = packet["sections"]
        # Release the 22 MB immutable packet before reading the two small outputs.
        del raw_packet
        native_raw, identity = read_pinned(args.native_output, OUTPUT_BYTES, args.native_sha256)
        report["inputs"]["native"] = identity
        native = parse_output(native_raw, counters)
        del native_raw
        reference_raw, identity = read_pinned(args.reference_output, OUTPUT_BYTES,
                                               args.reference_sha256)
        report["inputs"]["reference"] = identity
        reference = parse_output(reference_raw, counters)
        del reference_raw
        report.update(compare(native, reference, packet, counters))
    except (Denied, OSError, UnicodeError, json.JSONDecodeError, struct.error,
            OverflowError, RecursionError) as error:
        report["status"] = "FAIL_CLOSED"
        report["reason"] = type(error).__name__ + ": " + str(error)
    receipt = write_new_report(args.output, report)
    print(json.dumps({"schema": SCHEMA, "passed": report["passed"],
                      "status": report["status"], "result": receipt},
                     sort_keys=True, allow_nan=False))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
