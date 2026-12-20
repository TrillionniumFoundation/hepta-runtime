# Copyright 2026 Muvon Un Limited
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Behavior controls for fixed capture, floating-point graphs and owner plans."""
import base64
from fractions import Fraction
import importlib.util
import json
from pathlib import Path
import struct
import tempfile
import unittest

from act_contract import (Adapter, Capture, ContractError, canonical, load_pinned_module,
                          unique_json, verify_bindings)
from act_numeric import (NumericError, add32, effective_head, exact_relative_guard,
                         mul32, replay_sequential, round32, sha, squared_difference,
                         torch_replay, word_bytes, words)
from act_preflight import (IDENTITY_FIELDS, action_metrics, global_exact_guard,
                           native_request_plan, verify_byte_restoration)


def f32(values):
    return struct.pack("<" + "f" * len(values), *values)


def b64(raw):
    return base64.b64encode(raw).decode()


def fixture_adapter(a=None, b=None):
    a = f32([0.0] * 64) if a is None else a
    b = f32([0.0] * 2) if b is None else b
    entries = [("model.act_head.2.A", [1, 64], a),
               ("model.act_head.2.B", [2, 1], b),
               ("model.scorer.1.A", [1, 1], f32([1.0]))]
    header, body = {}, bytearray()
    for name, shape, raw in entries:
        start = len(body)
        body.extend(raw)
        header[name] = {"dtype": "F32", "shape": shape, "data_offsets": [start, len(body)]}
    encoded = json.dumps(header, separators=(",", ":")).encode()
    encoded += b" " * ((-len(encoded)) % 8)
    return struct.pack("<Q", len(encoded)) + encoded + body


def fixture_document():
    # Deliberately synthetic controls, not user checkpoint evidence.
    hidden = f32(([1.0] + [0.0] * 255) * 72)
    logits = f32([1.0, -1.0] * 72)
    base = f32([1.0] + [0.0] * 255 + [-1.0] + [0.0] * 255)
    adapter = fixture_adapter()
    hash_value = sha(b"synthetic-test-identity")
    return {"schema": "wsp.fixed72.action-diagnostic-inputs.v1",
            "capture_manifest_sha256": hash_value, "head_manifest_sha256": hash_value,
            "base_manifest_sha256": hash_value, "base_model_sha256": hash_value,
            "parent_adapter_sha256": hash_value, "latest_adapter_sha256": sha(adapter),
            "base_id": "SYNTHETIC_TEST_ONLY", "editable_columns": list(range(64)),
            "hidden_shape": [72, 256], "per_layer_relative_limit": 0.005,
            "global_relative_limit": 0.0025, "new_labels": 0, "new_model_forwards": 0,
            "price_labels_must_not_be_used": True,
            "rows": [{"index": i, "kind": "ACT" if i < 40 else "PRICE",
                      "row_id": str(i), "input_id": str(i),
                      "parent_correct": i % 2 == 0, "target_class": 3} for i in range(72)],
            "source_record_hashes": [{"receipt_sha256": hash_value,
                                      "hidden_sha256": sha(hidden[i * 1024:(i + 1) * 1024]),
                                      "logits_sha256": sha(logits[i * 8:(i + 1) * 8])} for i in range(72)],
            "hidden_f32le_b64": b64(hidden), "logits_f32le_b64": b64(logits),
            "base_head_f32le_b64": b64(base), "parent_head_f32le_b64": b64(base),
            "head_bias_f32le_b64": b64(f32([0.0, 0.0])),
            "latest_adapter_safetensors_b64": b64(adapter)}


def capture(document=None):
    raw = canonical(fixture_document() if document is None else document)
    return Capture.from_bytes(raw, sha(raw))


def changed_adapter(captured, replacements):
    raw = bytearray(captured.adapter.raw)
    for name, replacement in replacements.items():
        tensor = captured.adapter.tensors[name]
        if len(replacement) != len(tensor.raw):
            raise ValueError("fixture replacement length")
        raw[tensor.start:tensor.end] = replacement
    return Adapter.parse(bytes(raw))


class IEEEControls(unittest.TestCase):
    def test_nearest_even_normal_ties(self):
        self.assertEqual(round32(Fraction(1) + Fraction(1, 1 << 24)), 0x3f800000)
        self.assertEqual(round32(Fraction(1) + Fraction(3, 1 << 24)), 0x3f800002)

    def test_gradual_underflow_and_signed_zero(self):
        self.assertEqual(round32(Fraction(1, 1 << 150)), 0)
        self.assertEqual(round32(Fraction(3, 1 << 150)), 2)
        self.assertEqual(mul32(0x80000000, 0x3f800000), 0x80000000)
        self.assertEqual(add32(0x80000000, 0x80000000), 0x80000000)
        self.assertEqual(add32(0x80000000, 0), 0)

    def test_overflow_is_not_a_valid_candidate_output(self):
        with self.assertRaises(NumericError):
            mul32(0x7f7fffff, 0x40000000)

    def test_unmerged_and_merged_reduction_are_observably_different(self):
        hidden = f32([1.0, 1.0] + [0.0] * 254)
        base = f32([2.0 ** 24, -(2.0 ** 24)] + [0.0] * 510)
        result = replay_sequential(hidden, base, f32([0.0, 0.0]),
                                   f32([1.0] + [0.0] * 63), f32([1.0, 0.0]))
        self.assertEqual(words(result["unmerged"])[0], 0x3f800000)
        self.assertEqual(words(result["merged"])[0], 0)
        self.assertFalse(result["deployment_backend_equivalence_claimed"])

    def test_equal_effective_matrix_does_not_bind_unmerged_factor_gauge(self):
        base, bias = f32([0.0] * 512), f32([0.0, 0.0])
        hidden = f32([0.5] + [0.0] * 255)
        tiny_a = word_bytes([1] + [0] * 63)
        tiny_b = f32([2.0 ** 127, 0.0])
        normal_a = f32([2.0 ** -126] + [0.0] * 63)
        normal_b = f32([2.0 ** 104, 0.0])
        left = replay_sequential(hidden, base, bias, tiny_a, tiny_b)
        right = replay_sequential(hidden, base, bias, normal_a, normal_b)
        self.assertEqual(left["effective"], right["effective"])
        self.assertNotEqual(left["unmerged"], right["unmerged"])

    def test_factor_change_and_effective_change_are_different_metrics(self):
        base = f32([0.0] * 512)
        a, b = f32([1.0] + [0.0] * 63), f32([1.0, -1.0])
        c, d = f32([2.0] + [0.0] * 63), f32([0.5, -0.5])
        self.assertGreater(squared_difference(a + b, c + d), 0)
        self.assertEqual(squared_difference(effective_head(base, a, b), effective_head(base, c, d)), 0)

    def test_exact_budget_checks_stored_words_at_boundary(self):
        parent = f32([1.0, 0.0])
        self.assertTrue(exact_relative_guard(f32([1.0, 0.25]), parent, 0.25)["passed"])
        above = word_bytes([0x3f800000, 0x3e800001])
        self.assertFalse(exact_relative_guard(above, parent, 0.25)["passed"])


class CaptureControls(unittest.TestCase):
    def test_ACT_labels_use_parent_correct_and_ignore_PRICE_target(self):
        captured = capture()
        self.assertEqual(captured.action_rows_and_labels()[:2], [(0, 0), (1, 1)])
        metrics = action_metrics(captured, captured.logits)
        self.assertEqual(metrics["raw_argmax_correct"], 20)
        self.assertFalse(metrics["PRICE_target_class_used_for_supervision"])

    def test_nonfinite_words_refused_even_with_recomputed_outer_hash(self):
        document = fixture_document()
        document["base_head_f32le_b64"] = b64(word_bytes([0x7fc00000] + [0] * 511))
        with self.assertRaises(NumericError):
            capture(document)

    def test_complete_SHA_and_per_row_SHA_independently_required(self):
        raw = canonical(fixture_document())
        with self.assertRaises(ContractError):
            Capture.from_bytes(raw, "0" * 64)
        document = fixture_document()
        document["source_record_hashes"][0]["hidden_sha256"] = "0" * 64
        with self.assertRaisesRegex(ContractError, "ROW_TENSOR_SHA"):
            capture(document)

    def test_shape_and_duplicate_JSON_are_rejected(self):
        document = fixture_document()
        document["hidden_f32le_b64"] = b64(f32([0.0] * 256))
        with self.assertRaises(NumericError):
            capture(document)
        with self.assertRaisesRegex(ContractError, "DUPLICATE_JSON"):
            unique_json('{"x":1,"x":2}')

    def test_unrelated_tensor_mutation_refused(self):
        captured = capture()
        other = changed_adapter(captured, {"model.scorer.1.A": f32([2.0])})
        with self.assertRaisesRegex(ContractError, "NON_ACT_TENSOR_CHANGED"):
            captured.adapter.changes(other, (captured.a_name, captured.b_name))

    def test_missing_source_profile_or_global_context_stays_incomplete(self):
        result = verify_bindings(capture(), None)
        self.assertFalse(result["complete"])
        self.assertIn("actual_ACT_profile", result["missing"])

    def test_actual_profile_temperature_can_produce_zero_ACT_despite_raw_argmax(self):
        captured = capture()
        logits = f32([2600.0, 0.0] * 72)
        result = action_metrics(captured, logits, {"act_index": 0, "escalate_index": 1,
            "temperature": 2688.9150390625, "probability_threshold": 5 / 6,
            "ood_margin_temperature_multiplier": 10.0})
        self.assertEqual(result["research_decision"]["ACT_count"], 0)
        self.assertGreater(result["research_decision"]["rows"][0]["p_act_reference"], 0.7)

    def test_global_budget_includes_preexisting_non_ACT_change(self):
        captured = capture()
        records = []
        for name, candidate_value in [("model.scorer.1", 1.1), ("model.scorer.3", 1.0)]:
            parent, current = f32([1.0]), f32([candidate_value])
            records.append({"name": name, "parent_effective_f32le_b64": b64(parent),
                            "candidate_effective_f32le_b64": b64(current),
                            "parent_effective_sha256": sha(parent), "candidate_effective_sha256": sha(current)})
        bindings = {"global_norm": {"required_layer_names": ["model.act_head.2", "model.scorer.1", "model.scorer.3"],
                                     "source_manifest_sha256": sha(b"control"), "other_layers": records}}
        result = global_exact_guard(captured, captured.parent_effective, bindings)
        self.assertTrue(result["complete"])
        self.assertFalse(result["passed"])

    def test_pinned_original_module_executes_only_verified_bytes(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "original.py"
            raw = b"def original_contract(x):\n    return x + 7\n"
            path.write_bytes(raw)
            with self.assertRaises(ContractError):
                load_pinned_module(path, "0" * 64, module_name="_act_test_original_bad")
            module = load_pinned_module(path, sha(raw), module_name="_act_test_original_ok")
            self.assertEqual(module.original_contract(5), 12)


class ExistingOwnerControls(unittest.TestCase):
    def test_two_factor_request_is_not_mislabeled_single_tensor_atomic(self):
        captured = capture()
        candidate = changed_adapter(captured, {
            captured.a_name: f32([0.125] + [0.0] * 63), captured.b_name: f32([0.25, -0.25])})
        identity = {key: sha(key.encode()) for key in IDENTITY_FIELDS}
        result = native_request_plan(captured, candidate, "/controller/models/adapter.safetensors", identity)
        self.assertFalse(result["executed"])
        self.assertFalse(result["single_tensor_route_expresses_complete_candidate"])
        self.assertEqual(result["changed_words"], 3)
        request = result["isolated_owner_request"]
        self.assertEqual(request["op"], "patch")
        self.assertEqual(request["params"]["training"], {"policy": "inference_only"})
        self.assertEqual(len(request["params"]["members"]), 2)
        self.assertEqual(len(request["params"]["request_id"]), 64)
        self.assertNotIn("backend", request["params"])
        self.assertNotIn("kernel", request["params"])

    def test_source_noop_generates_no_artificial_successful_call(self):
        captured = capture()
        result = native_request_plan(captured, captured.adapter, "/controller/models/a.safetensors")
        self.assertEqual(result["native_calls"], 0)
        self.assertEqual(result["deployed_single_tensor_requests"], [])

    def test_restoration_requires_all_bytes_and_does_not_claim_native(self):
        source = fixture_adapter()
        result = verify_byte_restoration(source, source)
        self.assertFalse(result["native_execution_claimed"])
        with self.assertRaises(ContractError):
            verify_byte_restoration(source, source[:-1] + bytes([source[-1] ^ 1]))


@unittest.skipUnless(importlib.util.find_spec("torch"), "PyTorch is not installed in this executor")
class TorchGraphControls(unittest.TestCase):
    def test_exact_small_fixture_matches_both_graphs(self):
        captured = capture()
        result = torch_replay(captured.hidden, captured.base, captured.bias,
                              captured.adapter.tensors[captured.a_name].raw,
                              captured.adapter.tensors[captured.b_name].raw)
        self.assertEqual(result["unmerged"], captured.logits)
        self.assertEqual(result["merged"], captured.logits)
        self.assertFalse(result["original_deployment_source_executed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
