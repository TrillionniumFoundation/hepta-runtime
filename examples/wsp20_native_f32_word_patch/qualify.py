"""Execute the binary32 HIA patch contract, including late-record refusals.

Fixtures are explicitly synthetic and public. An actual checkpoint packet is
a separate integration task and is not claimed by this qualification.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import platform
import struct
import time

from api import (INVALID_EXTENT, INVALID_INDEX, INVALID_ORDER, INVALID_WORD_WIDTH,
                 MAX_BASE, MAX_PATCH, NONFINITE_WORD, STALE_WORD,
                 NativePatchF32, patch, sha, words)

HERE = Path(__file__).resolve().parent


def expected_bytes(base, records):
    # Independent, exact byte substitution. No validator is shared with HIA.
    output = bytearray(base)
    for index, _old, new in records:
        output[index * 4:index * 4 + 4] = struct.pack("<I", new)
    return bytes(output)


def acceptance(native):
    values = [0, 0x80000000, 1, 0x80000001, 0x7f7fffff, 0xff7fffff,
              0x3f800000, 0x7fc0002a, 0x7f800000]
    base = words(values)
    records = [(0, values[0], 0x80000000), (1, values[1], 0),
               (4, values[4], 1), (6, values[6], 0xff7fffff)]
    output = native.apply(base, patch(records))
    if output != expected_bytes(base, records):
        raise AssertionError("native binary32 bytes differ from independent substitution")
    inverse = patch([(i, new, old) for i, old, new in records])
    if native.apply(output, inverse) != base:
        raise AssertionError("native binary32 inverse did not restore all bytes")
    if native.apply(base, b"") != base or native.apply(b"", b"") != b"":
        raise AssertionError("native binary32 empty patch identity failed")
    maximum = words([0x3f800000] * (MAX_BASE // 4))
    all_records = [(i, 0x3f800000, 0x80000000) for i in range(MAX_BASE // 4)]
    if len(patch(all_records)) != MAX_PATCH:
        raise AssertionError("maximum packet does not exercise the declared bound")
    maximum_output = native.apply(maximum, patch(all_records))
    if maximum_output != words([0x80000000] * (MAX_BASE // 4)):
        raise AssertionError("maximum binary32 patch did not replace every word")
    if native.apply(maximum_output, patch([(i, new, old) for i, old, new in all_records])) != maximum:
        raise AssertionError("maximum binary32 inverse failed")
    return dict(successful_native_calls=6,
        exact_native_inverse=True, signed_zero_bits_preserved=True,
        subnormals_and_finite_extremes=True,
        untouched_nan_and_infinity_preserved=True,
        no_float_conversion_or_rounding=True,
        empty_patch_is_exact_copy=True, empty_buffer_identity=True,
        maximum_base_bytes=MAX_BASE, maximum_patch_bytes=MAX_PATCH,
        maximum_words=MAX_BASE // 4)


def refusals(native):
    base_values = [0, 0x80000000, 0x3f800000, 0x40000000]
    base = words(base_values)
    first = (0, base_values[0], 0x3f800000)
    last = (3, base_values[3], 0)
    cases = []
    for length in (1, 2, 3, 5, 15, 17):
        cases.append(("unaligned_base_" + str(length), bytes(length), b"", None, INVALID_EXTENT))
    cases.append(("base_exceeds_bound", bytes(MAX_BASE + 4), b"", None, INVALID_EXTENT))
    for length in (0, len(base) - 1, len(base) + 1):
        cases.append(("output_extent_" + str(length), base, b"", length, INVALID_EXTENT))
    for length in (1, 23, 25):
        cases.append(("partial_record_" + str(length), base, bytes(length), None, INVALID_EXTENT))
    cases.append(("patch_exceeds_bound", base, bytes(MAX_PATCH + 24), None, INVALID_EXTENT))
    cases.append(("index_at_word_count", base, patch([first, (4, 0, 0)]), None, INVALID_INDEX))
    cases.append(("index_uint64_max_no_overflow", base,
                  patch([first, ((1 << 64) - 1, 0, 0)]), None, INVALID_INDEX))
    cases.append(("empty_base_with_patch", b"", patch([(0, 0, 0)]), None, INVALID_INDEX))
    cases.append(("adjacent_duplicate", base, patch([first, first]), None, INVALID_ORDER))
    cases.append(("descending", base, patch([last, first]), None, INVALID_ORDER))
    cases.append(("nonadjacent_duplicate", base, patch([first, last, first]), None, INVALID_ORDER))
    cases.append(("stale_old_last_record", base,
                  patch([first, (3, base_values[3] ^ 1, 0)]), None, STALE_WORD))
    cases.append(("signed_zero_requires_exact_match", base,
                  patch([(0, 0x80000000, 0)]), None, STALE_WORD))
    for name, nonfinite in (("positive_infinity", 0x7f800000),
                            ("negative_infinity", 0xff800000),
                            ("quiet_nan", 0x7fc00001),
                            ("signaling_nan", 0x7f800001),
                            ("negative_nan", 0xffc00001)):
        cases.append(("new_" + name, base,
                      patch([first, (3, base_values[3], nonfinite)]), None, NONFINITE_WORD))
        invalid_old = words([0, 0x80000000, 0x3f800000, nonfinite])
        cases.append(("targeted_old_" + name, invalid_old,
                      patch([first, (3, nonfinite, 0)]), None, NONFINITE_WORD))
    for label, high in (("bit32", 1 << 32), ("bit63", 1 << 63),
                        ("all_high_bits", 0xffffffff00000000)):
        cases.append(("old_nonzero_high32_" + label, base,
                      patch([first, (3, base_values[3] | high, 0)]), None, INVALID_WORD_WIDTH))
        cases.append(("new_nonzero_high32_" + label, base,
                      patch([first, (3, base_values[3], 0x3f800000 | high)]), None, INVALID_WORD_WIDTH))
    cases.append(("binary64_one_is_not_binary32_packet", base,
                  patch([first, (3, base_values[3], 0x3ff0000000000000)]), None, INVALID_WORD_WIDTH))
    result = []
    for name, data, records, output_size, expected in cases:
        status, output = native.raw(data, records, output_size)
        size = len(data) if output_size is None else output_size
        if status != expected or output != b"\xa5" * size:
            raise AssertionError("binary32 refusal contract failed: " + name)
        result.append(dict(case=name, status=status, output_unchanged=True, inputs_unchanged=True))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--report", type=Path, default=HERE / "evidence/qualification.json")
    args = parser.parse_args()
    if args.report.exists():
        raise ValueError("qualification output already exists; preserve old evidence")
    started = time.perf_counter()
    native = NativePatchF32(args.target)
    accepted, rejected = acceptance(native), refusals(native)
    result = dict(schema="wsp20-native-f32-word-patch-qualification-v1", status="pass",
        source_sha256={name: sha((HERE / name).read_bytes()) for name in
            ("api.py", "build.py", "qualify.py", "word_patch_f32.pseudo", "word_patch_f32.hepta")},
        build_receipt_sha256=sha((args.target / "build.json").read_bytes()),
        native_image_sha256=native.receipt["build"]["artifact_sha256"],
        acceptance=accepted, refusals=rejected, refusal_count=len(rejected),
        elapsed_seconds=time.perf_counter() - started,
        environment=dict(python=platform.python_version(), machine=platform.machine()),
        claims=dict(actual_native_execution=True, native_binary32_word_validation=True,
            zero_extended_fields_required=True, no_silent_high32_truncation=True,
            native_parameter_buffer_write=True, exact_native_inverse=True,
            all_records_validated_before_output_write=True,
            host_owned_tensor_schema=True, host_owned_artifact_identity=True,
            no_dtype_autodetection=True, no_native_floating_arithmetic_claim=True,
            actual_checkpoint_integration=False, live_checkpoint_adoption=False,
            crash_atomic=False, production_rollback=False, model_quality_improvement=False))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x") as stream:
        json.dump(result, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")
    print(json.dumps(dict(status=result["status"], native_success_calls=accepted["successful_native_calls"],
        native_refusals=len(rejected), exact_native_inverse=True,
        max_words=MAX_BASE // 4, elapsed_seconds=result["elapsed_seconds"]), sort_keys=True))


if __name__ == "__main__":
    main()
