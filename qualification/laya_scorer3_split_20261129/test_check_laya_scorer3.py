"""Eight synthetic stdlib controls for the independent Laya numeric checker.

Only fixed-format synthetic vectors and temporary byte files are used.
No original packet, feature cache, label, checkpoint or NN is read/evaluated.
The source identity is pinned before importing the new checker module.
"""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest

SOURCE = Path(__file__).resolve().with_name("check_laya_scorer3.py")
EXPECTED_SOURCE_SHA256 = "942bfb6c325fbeb22ce3a419865d7be07842edda42e8f4bd69a93c22a965a5d4"
if hashlib.sha256(SOURCE.read_bytes()).hexdigest() != EXPECTED_SOURCE_SHA256:
    raise RuntimeError("CHECKER_SOURCE_IDENTITY")
SPEC = importlib.util.spec_from_file_location("frozen_laya_numeric_checker", SOURCE)
checker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(checker)

BASE = tuple(float(i) for _ in range(512) for i in range(7))


def make_output(overrides=None):
    overrides = overrides or {}
    result = bytearray(b"LAYAS3O1" + struct.pack("<4I", 1, 512, 7, 10))
    for name in checker.RECORDS:
        values = overrides.get(name, BASE)
        if len(values) != checker.VALUES:
            raise ValueError("synthetic record length")
        result.extend(struct.pack("<3584f", *values))
    return bytes(result)


def make_packet_view(values=BASE, mask=None):
    mask = tuple([1] * checker.VALUES) if mask is None else tuple(mask)
    encoded = struct.pack("<3584f", *values)
    return {
        "values": struct.unpack("<3584f", encoded),
        "bits": struct.unpack("<3584I", encoded), "mask": mask, "sections": [],
        "synthetic_control_only": True,
    }


def check_pair(native_overrides=None, reference_overrides=None, packet=None):
    counters = checker.new_counters()
    native = checker.parse_output(make_output(native_overrides), counters)
    reference = checker.parse_output(make_output(reference_overrides), counters)
    result = checker.compare(native, reference, packet or make_packet_view(), counters)
    return result, counters


def header_chunk(header):
    raw = json.dumps(header, separators=(",", ":"), allow_nan=False).encode("ascii")
    if len(raw) > 400:
        raise ValueError("synthetic header too long")
    return struct.pack("<Q", 400) + raw.ljust(400, b" ") + bytes(1377632)


class NumericCheckerControls(unittest.TestCase):
    def test_complete_positive_all_values_and_exact_accounting(self):
        result, counts = check_pair()
        self.assertTrue(result["passed"])
        self.assertEqual(counts["output_f32_values_decoded"], 71680)
        self.assertEqual(counts["stage_scalar_error_comparisons"], 35840)
        self.assertEqual(counts["additional_parent_cache_scalar_error_comparisons"], 7168)
        self.assertEqual(counts["argmax_rows_computed"], 2560)
        self.assertEqual(counts["argmax_equality_pairs_checked"], 2048)
        self.assertEqual(result["accounting"]["total_actual_scalar_error_comparisons"], 43008)
        self.assertEqual(result["accounting"]["final_logit_gate_scalar_comparisons"], 14336)
        self.assertEqual(result["first_argmax_indices"]["cache"], [6]*512)
        self.assertEqual(counts["model_forward_calls"], 0)

    def test_last_candidate_scalar_is_checked(self):
        values = list(BASE)
        values[-1] += .001
        result, _ = check_pair({"candidate/unmasked": values, "candidate/logits": values})
        self.assertFalse(result["passed"])
        gate = result["four_predeclared_final_logit_gates"]["native_candidate_vs_reference"]
        self.assertFalse(gate["within_tolerance"])
        self.assertEqual(gate["error"]["first_maximum"], {"row": 511, "option": 6})
        self.assertTrue(gate["argmax"]["passed"])

    def test_intermediate_discrepancy_is_diagnostic_without_new_error_gate(self):
        values = list(BASE)
        values[-1] = 1e10
        result, _ = check_pair({"candidate/inner": values})
        self.assertTrue(result["passed"])
        self.assertIsNone(result["intermediate_stage_threshold"])
        self.assertGreater(result["all_ten_stage_diagnostics"]["candidate/inner"]["max_absolute_error"], 1e9)

    def test_argmax_mismatch_fails_even_below_absolute_tolerance(self):
        small = 2.0**-20
        reference = [x for _ in range(512) for x in (0., small, -1., -1., -1., -1., -1.)]
        native = reference[:]
        native[-7], native[-6] = small, 0.
        result, _ = check_pair(
            {"candidate/unmasked": native, "candidate/logits": native},
            {"candidate/unmasked": reference, "candidate/logits": reference})
        gate = result["four_predeclared_final_logit_gates"]["native_candidate_vs_reference"]
        self.assertTrue(gate["within_tolerance"])
        self.assertEqual(gate["argmax"]["mismatch_rows"], [511])
        self.assertFalse(result["passed"])

    def test_mask_exact_bits_true_copy_and_all_false_first_index(self):
        values = (-10000.,)*checker.VALUES
        changes = {"parent/logits": values, "candidate/logits": values}
        result, _ = check_pair(changes, changes,
                               make_packet_view(values, [0]*checker.VALUES))
        self.assertTrue(result["passed"])
        self.assertEqual(result["all_masked_rows"], list(range(512)))
        for choices in result["first_argmax_indices"].values():
            self.assertEqual(choices, [0]*512)
        corrupt = [checker.MASK_BITS]*checker.VALUES
        corrupt[-1] ^= 1
        status = checker.mask_contract(corrupt, [0]*checker.VALUES)
        self.assertFalse(status["passed"])
        self.assertEqual(status["bad_false_slots"]["count"], 1)
        self.assertEqual(status["bad_false_slots"]["first_at_most_32"], [3583])
        # A true mask slot preserves its own unmasked bit pattern, including -0.
        zeros = [0]*checker.VALUES
        negative_zero = zeros[:]
        negative_zero[-1] = 0x80000000
        status = checker.mask_contract(zeros, [1]*checker.VALUES, negative_zero)
        self.assertFalse(status["passed"])
        self.assertEqual(status["bad_true_slots"]["count"], 1)

    def test_output_dimensions_trailing_and_nonfinite_stage_fail_closed(self):
        original = make_output()
        wrong_rows = original[:12] + struct.pack("<I", 511) + original[16:]
        wrong_records = original[:20] + struct.pack("<I", 9) + original[24:]
        for raw in (b"BADMAGIC"+original[8:], wrong_rows, wrong_records,
                    original[:-1], original+b"\0"):
            with self.subTest(bytes=len(raw)):
                with self.assertRaises(checker.Denied):
                    checker.parse_output(raw, checker.new_counters())
        for value in (float("nan"), float("inf"), -float("inf")):
            values = list(BASE)
            values[-1] = value
            raw = make_output({"candidate/base": values})
            with self.assertRaisesRegex(checker.Denied, "NONFINITE_OUTPUT_STAGE"):
                checker.parse_output(raw, checker.new_counters())

    def test_header_duplicate_extent_and_packet_context_reject(self):
        checker.validate_chunk_header(header_chunk(checker.CHUNK_HEADER))
        bad = copy.deepcopy(checker.CHUNK_HEADER)
        bad["features"]["data_offsets"][1] = 688127
        with self.assertRaisesRegex(checker.Denied, "CHUNK_SHAPE_OR_EXTENT"):
            checker.validate_chunk_header(header_chunk(bad))
        with self.assertRaisesRegex(checker.Denied, "DUPLICATE_HEADER_JSON_KEY"):
            json.loads('{"dtype":"F32","dtype":"F32"}',
                       object_pairs_hook=checker.unique_object)
        with self.assertRaisesRegex(checker.Denied, "PACKET_SIZE"):
            checker.parse_packet(b"LAYAS3P1", checker.new_counters())
        raw = bytearray(checker.PACKET_BYTES)
        raw[:28] = b"LAYAS3P1" + struct.pack("<5I", 1, 512, 7, 768, 16)
        counts = checker.new_counters()
        with self.assertRaisesRegex(checker.Denied, "PACKET_CONTEXT_PIN"):
            checker.parse_packet(raw, counts)
        self.assertEqual(counts["packet_sections_hash_attempted"], 0)
        self.assertEqual(counts["cached_parent_f32_values_decoded"], 0)

    def test_input_hash_links_and_report_create_only(self):
        with tempfile.TemporaryDirectory(prefix="laya-checker-controls-") as temp:
            root = Path(temp).resolve()
            source = root/"control.bin"
            raw = b"control"
            source.write_bytes(raw)
            digest = hashlib.sha256(raw).hexdigest()
            actual, receipt = checker.read_pinned(str(source), len(raw), digest)
            self.assertEqual(actual, raw)
            self.assertTrue(receipt["stable_during_read"])
            with self.assertRaisesRegex(checker.Denied, "INPUT_SHA256_MISMATCH"):
                checker.read_pinned(str(source), len(raw), "0"*64)
            hard = root/"hard.bin"
            os.link(source, hard)
            with self.assertRaisesRegex(checker.Denied, "REGULAR_SINGLE_LINK"):
                checker.read_pinned(str(hard), len(raw), digest)
            hard.unlink()
            link = root/"link.bin"
            link.symlink_to(source)
            with self.assertRaisesRegex(checker.Denied, "SYMLINK"):
                checker.read_pinned(str(link), len(raw), digest)
            report_path = root/"report.json"
            checker.write_new_report(str(report_path), {"passed": False, "synthetic": True})
            preserved = report_path.read_bytes()
            with self.assertRaisesRegex(checker.Denied, "OUTPUT_ALREADY_EXISTS"):
                checker.write_new_report(str(report_path), {"passed": True})
            self.assertEqual(report_path.read_bytes(), preserved)


if __name__ == "__main__":
    unittest.main(verbosity=2)
