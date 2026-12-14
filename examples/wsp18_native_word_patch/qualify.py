"""Execute native word edits and refusals, then the source-bound fit53 edit.

No model parameter values enter the public report. The native image owns
validation and buffer editing; Python owns packet construction and persistence.
"""
from __future__ import annotations

import argparse
import copy
import ctypes
import gzip
import hashlib
import json
from pathlib import Path
import platform
import struct
import time

HERE = Path(__file__).resolve().parent
SUPPORT = HERE.with_name("wsp18_native_ldlt")
INVALID_EXTENT, INVALID_ORDER, INVALID_INDEX = 0xffffffff, 0xfffffffe, 0xfffffffd
STALE_WORD, NONFINITE_WORD = 0xfffffffc, 0xfffffffb
MAX_BASE, MAX_PATCH = 65536, 196608


def sha(value):
    return hashlib.sha256(value).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def words(values):
    return b"".join(struct.pack("<Q", value) for value in values)


def patch(records):
    return b"".join(struct.pack("<QQQ", *record) for record in records)


def unpack_words(data):
    return [item[0] for item in struct.iter_unpack("<Q", data)]


class NativePatch:
    def __init__(self, target):
        self.receipt = json.loads((target / "build.json").read_bytes())
        image = target / "word_patch.so"
        if sha(image.read_bytes()) != self.receipt["build"]["artifact_sha256"]:
            raise ValueError("native patch image changed")
        self.lib = ctypes.CDLL(str(image.resolve()))
        self.fn = getattr(self.lib, self.receipt["entry"])
        self.fn.argtypes = [ctypes.c_void_p, ctypes.c_uint64] * 3
        self.fn.restype = ctypes.c_uint64

    def raw(self, base, edits, output_size=None):
        size = len(base) if output_size is None else output_size
        base_buffer = ctypes.create_string_buffer(base, max(1, len(base)))
        edits_buffer = ctypes.create_string_buffer(edits, max(1, len(edits)))
        output = ctypes.create_string_buffer(b"\xa5" * size, max(1, size))
        before = (base_buffer.raw, edits_buffer.raw)
        status = int(self.fn(base_buffer, len(base), edits_buffer, len(edits), output, size))
        if before != (base_buffer.raw, edits_buffer.raw):
            raise AssertionError("native primitive changed an input buffer")
        return status, output.raw[:size]

    def apply(self, base, edits):
        status, out = self.raw(base, edits)
        if status != len(base):
            raise AssertionError("unexpected native patch refusal")
        return out


def expected_bytes(base, records):
    # The independent expected result performs exact byte replacement; it does
    # not call the native finite, ordering, length or expected-word validators.
    result = bytearray(base)
    for index, _old, new in records:
        result[8 * index:8 * index + 8] = struct.pack("<Q", new)
    return bytes(result)


def acceptance(native):
    # Nonfinite untargeted words are intentionally opaque and must survive.
    values = [0, 1 << 63, 1, (1 << 63) | 1, 0x7fefffffffffffff,
              0xffefffffffffffff, 0x3ff0000000000000, 0x7ff800000000002a,
              0x7ff0000000000000]
    base = words(values)
    records = [(0, values[0], 1 << 63), (1, values[1], 0),
               (4, values[4], 1), (6, values[6], 0xffefffffffffffff)]
    out = native.apply(base, patch(records))
    if out != expected_bytes(base, records):
        raise AssertionError("signed-zero/extreme patch differs from independent bytes")
    restored = native.apply(out, patch([(i, new, old) for i, old, new in records]))
    if restored != base:
        raise AssertionError("native inverse did not restore all original bytes")
    if native.apply(base, b"") != base or native.apply(b"", b"") != b"":
        raise AssertionError("native empty patch did not copy exactly")
    # Exercise the declared bounded maximum without allocating a model-sized
    # tensor or relying on guessed pointers/invalid FFI memory.
    maximum = words([0x3ff0000000000000] * (MAX_BASE // 8))
    all_records = [(i, 0x3ff0000000000000, 1 << 63) for i in range(MAX_BASE // 8)]
    all_patch = patch(all_records)
    if len(all_patch) != MAX_PATCH:
        raise AssertionError("maximum-case fixture is not at the declared bound")
    maximum_out = native.apply(maximum, all_patch)
    if maximum_out != words([1 << 63] * (MAX_BASE // 8)):
        raise AssertionError("maximum admitted patch did not write every word")
    if native.apply(maximum_out, patch([(i, new, old) for i, old, new in all_records])) != maximum:
        raise AssertionError("maximum native inverse did not restore bytes")
    return dict(successful_native_calls=6, signed_zero_bits_preserved=True,
        subnormal_and_finite_extreme_values=True, untargeted_nan_and_infinity_bits_preserved=True,
        empty_patch_is_exact_copy=True, empty_buffer_identity=True,
        maximum_base_bytes=MAX_BASE, maximum_patch_bytes=MAX_PATCH,
        maximum_words=MAX_BASE // 8, exact_native_inverse=True)


def refusals(native):
    base_values = [0, 1 << 63, 0x3ff0000000000000, 0x4000000000000000]
    base = words(base_values)
    first = (0, base_values[0], 0x3ff0000000000000)
    last = (3, base_values[3], 0)
    cases = []
    for length in (1, 7, 9, 31, 33):
        cases.append(("unaligned_base_" + str(length), bytes(length), b"", None, INVALID_EXTENT))
    cases.append(("base_exceeds_bound", bytes(MAX_BASE + 8), b"", None, INVALID_EXTENT))
    for length in (0, len(base) - 1, len(base) + 1):
        cases.append(("output_extent_" + str(length), base, b"", length, INVALID_EXTENT))
    for length in (1, 23, 25):
        cases.append(("partial_record_" + str(length), base, bytes(length), None, INVALID_EXTENT))
    cases.append(("patch_exceeds_bound", base, bytes(MAX_PATCH + 24), None, INVALID_EXTENT))
    cases.append(("index_at_word_count", base, patch([first, (4, 0, 0)]), None, INVALID_INDEX))
    cases.append(("index_uint64_max_no_overflow", base, patch([first, ((1 << 64) - 1, 0, 0)]), None, INVALID_INDEX))
    cases.append(("empty_base_with_patch", b"", patch([(0, 0, 0)]), None, INVALID_INDEX))
    cases.append(("adjacent_duplicate", base, patch([first, first]), None, INVALID_ORDER))
    cases.append(("descending", base, patch([last, first]), None, INVALID_ORDER))
    cases.append(("nonadjacent_duplicate", base, patch([first, last, first]), None, INVALID_ORDER))
    cases.append(("stale_old_last_record", base, patch([first, (3, base_values[3] ^ 1, 0)]), None, STALE_WORD))
    cases.append(("signed_zero_is_exact_expected_word", base, patch([(0, 1 << 63, 0)]), None, STALE_WORD))
    for name, nonfinite in (("positive_infinity", 0x7ff0000000000000),
                            ("negative_infinity", 0xfff0000000000000),
                            ("quiet_nan", 0x7ff8000000000001),
                            ("signaling_nan", 0x7ff0000000000001),
                            ("negative_nan", 0xfff8000000000001)):
        cases.append(("new_" + name, base, patch([first, (3, base_values[3], nonfinite)]), None, NONFINITE_WORD))
        invalid_old = words([0, 1 << 63, 0x3ff0000000000000, nonfinite])
        cases.append(("targeted_old_" + name, invalid_old, patch([first, (3, nonfinite, 0)]), None, NONFINITE_WORD))
    rows = []
    for name, data, edits, size, expected in cases:
        status, output = native.raw(data, edits, size)
        if status != expected or output != b"\xa5" * (len(data) if size is None else size):
            raise AssertionError("refusal contract failed: " + name)
        rows.append(dict(case=name, status=status, output_unchanged=True, input_buffers_unchanged=True))
    return rows


def head_bytes(model):
    weights, biases = model["network"]["w2"], model["network"]["b2"]
    if len(weights) != 4 or len(biases) != 4 or any(len(row) != 48 for row in weights):
        raise ValueError("unexpected source-bound fit53 affine head")
    values = [value for row, bias in zip(weights, biases, strict=True) for value in [*row, bias]]
    return struct.pack("<196d", *values)


def actual_checkpoint(native, args):
    report_bytes = (SUPPORT / "evidence/checkpoint_integration.json").read_bytes()
    report = json.loads(report_bytes)
    if report["status"] != "pass":
        raise ValueError("upstream fixed functional integration has not passed")
    compressed_path = args.audit_root.resolve() / "fit53_historical/value_edit/inputs/fit_53_A.json.gz"
    compressed = compressed_path.read_bytes()
    original = gzip.decompress(compressed)
    if sha(compressed) != report["identities"]["checkpoint_gzip_sha256"]:
        raise ValueError("source checkpoint identity changed")
    if sha(original) != report["identities"]["checkpoint_decompressed_sha256"]:
        raise ValueError("decompressed checkpoint identity changed")
    candidate_raw = args.candidate_file.read_bytes()
    if sha(candidate_raw) != report["identities"]["hia_candidate_sha256"]:
        raise ValueError("fixed HIA-derived candidate changed")
    original_model, candidate_model = json.loads(original), json.loads(candidate_raw)
    base, expected = head_bytes(original_model), head_bytes(candidate_model)
    old_words, new_words = unpack_words(base), unpack_words(expected)
    records = [(i, old, new) for i, (old, new) in enumerate(zip(old_words, new_words, strict=True)) if old != new]
    if [record[0] for record in records] != list(range(49)):
        raise ValueError("fixed candidate no longer changes precisely the first 49 words")
    apply_packet = patch(records)
    output = native.apply(base, apply_packet)
    if output != expected or output[49 * 8:] != base[49 * 8:]:
        raise AssertionError("native actual-checkpoint edit changed unexpected bits")
    inverse_packet = patch([(i, new, old) for i, old, new in records])
    restored = native.apply(output, inverse_packet)
    if restored != base:
        raise AssertionError("native actual-checkpoint inverse did not restore parent word bytes")
    # Rebuild only the declared row from the NATIVE output, and bind it to the
    # candidate whose complete model forward/action comparison already passed.
    native_candidate = copy.deepcopy(original_model)
    native_values = struct.unpack("<196d", output)
    native_candidate["network"]["w2"][0] = list(native_values[:48])
    native_candidate["network"]["b2"][0] = native_values[48]
    encoded = canonical(native_candidate)
    if encoded != candidate_raw:
        raise AssertionError("native tensor edit did not reproduce the exact tested candidate artifact")
    stale = list(records)
    index, old, new = stale[-1]
    stale[-1] = (index, old ^ 1, new)
    late_nan = list(records)
    index, old, _new = late_nan[-1]
    late_nan[-1] = (index, old, 0x7ff8000000000001)
    rejection_rows = []
    for name, base_bytes, wire, expected_status in (
            ("actual_late_stale_49th_word", base, patch(stale), STALE_WORD),
            ("actual_late_nan_49th_word", base, patch(late_nan), NONFINITE_WORD),
            ("forward_patch_replay_on_candidate", output, apply_packet, STALE_WORD),
            ("inverse_patch_on_wrong_parent", base, inverse_packet, STALE_WORD)):
        status, unchanged = native.raw(base_bytes, wire)
        if status != expected_status or unchanged != b"\xa5" * len(base_bytes):
            raise AssertionError("actual checkpoint rejection did not preserve output: " + name)
        rejection_rows.append(dict(case=name, status=status, output_unchanged=True, input_buffers_unchanged=True))
    if compressed_path.read_bytes() != compressed:
        raise AssertionError("original checkpoint file changed")
    private = args.private_out.resolve()
    if private.is_relative_to(HERE.parents[1]) or private.exists():
        raise ValueError("private output must be a fresh directory outside the repository")
    private.mkdir(parents=True, exist_ok=False)
    for name, data in (("base_head.bin", base), ("forward_patch.bin", apply_packet),
                       ("candidate_head.bin", output), ("inverse_patch.bin", inverse_packet),
                       ("restored_head.bin", restored), ("native_candidate.json", encoded)):
        (private / name).write_bytes(data)
    return dict(scope="Native parameter-word editing of actual trained finite synthetic HCSN fit53 A; no live pocket4 adoption",
        checkpoint_gzip_sha256=sha(compressed), checkpoint_decompressed_sha256=sha(original),
        fixed_functional_integration_report_sha256=sha(report_bytes),
        candidate_artifact_sha256=sha(encoded), identical_to_previously_forward_tested_candidate=True,
        base_word_packet_sha256=sha(base), forward_patch_sha256=sha(apply_packet),
        native_output_sha256=sha(output), inverse_patch_sha256=sha(inverse_packet),
        restored_word_packet_sha256=sha(restored), head_shape=[4, 49], head_words=196,
        edited_words=49, unchanged_words=147, base_packet_bytes=len(base),
        patch_packet_bytes=len(apply_packet), exact_apply=True, exact_native_inverse=True,
        source_checkpoint_unchanged=True, actual_checkpoint_refusals=rejection_rows,
        original_forward_action_disagreements=report["actions"]["hia_numpy_disagreements"],
        original_forward_states=report["fixed_selection"]["evaluated_states"],
        forward_evidence_note="No new efficacy test. Exact candidate bytes link to the already executed 210-state full-model functional comparison.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--audit-root", required=True, type=Path)
    parser.add_argument("--candidate-file", required=True, type=Path)
    parser.add_argument("--private-out", required=True, type=Path)
    parser.add_argument("--report", type=Path, default=HERE / "evidence/qualification.json")
    args = parser.parse_args()
    started = time.perf_counter()
    native = NativePatch(args.target.resolve())
    accepted = acceptance(native)
    rejected = refusals(native)
    actual = actual_checkpoint(native, args)
    result = dict(schema="wsp18-native-word-patch-qualification-v1", status="pass",
        source_sha256={name: sha((HERE / name).read_bytes()) for name in
            ("build.py", "qualify.py", "word_patch.pseudo", "word_patch.hepta")},
        build_receipt_sha256=sha((args.target / "build.json").read_bytes()),
        native_image_sha256=native.receipt["build"]["artifact_sha256"],
        acceptance=accepted, refusals=rejected, refusal_count=len(rejected) + len(actual["actual_checkpoint_refusals"]),
        actual_checkpoint=actual, elapsed_seconds=time.perf_counter() - started,
        environment=dict(python=platform.python_version(), machine=platform.machine()),
        claims=dict(native_validation_and_word_writes=True, exact_expected_old_bits=True,
            validation_refusal_preserves_output=True, inverse_through_same_native_primitive=True,
            model_schema_native=False, authorization_native=False, semantic_budget_native=False,
            durable_transaction_native=False, crash_atomic=False, production_rollback=False,
            live_pocket4_checkpoint=False, model_quality_improvement=False))
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2, sort_keys=True, allow_nan=False) + "\n")
    print(json.dumps(dict(status=result["status"], rejection_cases=result["refusal_count"],
        actual_words=actual["head_words"], edited_words=actual["edited_words"],
        exact_native_inverse=actual["exact_native_inverse"],
        exact_tested_candidate=actual["identical_to_previously_forward_tested_candidate"]), sort_keys=True))


if __name__ == "__main__":
    main()
