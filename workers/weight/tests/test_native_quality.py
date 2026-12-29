"""Synthetic protocol/fault regressions only; no model, HIA or native execution."""
import hashlib
import os
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from weight_runtime.artifacts import PathPolicy
from weight_runtime.errors import WeightError, canonical, digest
from weight_runtime.native_factory import NativeTransportSession
from weight_runtime.native_lifecycle import NativeOwnedSession, QUALITY_SCHEMA, SCHEMA, ROLES
from weight_runtime.native_quality import (
    ANALYSIS_KIND, FUNCTION, NativeQualityAdapter, PROFILES, LOGIT_INPUT, pin,
    quality_decision, read_bound, validate_v2,
)


class MemoryStore:
    def __init__(self, root):
        self.root, self.items = root, {}
        self.root.mkdir(mode=0o700)

    def put(self, data, kind, metadata=None):
        name = "a-" + str(len(self.items))
        ref = {"id": name, "sha256": pin(data)["sha256"], "uri": "hia://artifacts/" + name}
        self.items[name] = (ref, data, metadata or {}, kind)
        return ref

    def get(self, ref, *, kind=None):
        old, data, metadata, actual_kind = self.items[ref["id"]]
        if old != ref or kind is not None and actual_kind != kind:
            raise ValueError("synthetic artifact mismatch")
        return data, metadata


class MemoryOwner:
    def __init__(self, service):
        self.service = service
        self.calls = []
        self.fail_at = None
        self.leases = {}

    def acquire(self, key, slot, *, expected_generation, expected_artifact):
        lease = {"id": "lease-" + slot, "slot": slot, "generation": expected_generation,
                 "artifact": expected_artifact}
        self.leases[key] = lease
        return lease

    def invoke(self, acquisition, request, function, arguments):
        self.calls.append((acquisition, request, function, arguments))
        if self.fail_at == len(self.calls):
            raise RuntimeError("injected missing native terminal")
        lease = self.leases[acquisition]
        index = (len(self.calls)-1) % 72
        incoming = bytes.fromhex(arguments[0]["bytes_hex"])
        actual = self.service.vector[8*index:8*index+8]
        buffers = []
        for argument, data in ((0, incoming), (1, actual)):
            metadata = {"lease": lease["id"], "generation": lease["generation"],
                        "artifact": lease["artifact"], "function": function, "argument": argument,
                        "termination_confirmed": True}
            ref = self.service.store.put(data, "invocation-buffer", metadata)
            buffers.append({"argument": argument, "kind": "readbuf" if argument == 0 else "mutbuf",
                            "byte_length": len(data), "sha256": pin(data)["sha256"], "artifact": ref})
        return {"status": "returned", "values": [0], "termination_confirmed": True,
                "generation": lease["generation"], "artifact": lease["artifact"], "buffers": buffers}


class MemoryService:
    def __init__(self, root, vector):
        self.store = MemoryStore(root)
        self.identities = {"fixture": "no-native"}
        self.vector, self.constructors = vector, 0
        self.owner = MemoryOwner(self)

    def owned_slot_leases(self, owner, binding):
        self.constructors += 1
        return self.owner


def synthetic_rows():
    labels, saved = [], []
    for i in range(72):
        correct = bool(i % 2)
        # target_class deliberately belongs to another (PRICE) head.
        labels.append({"index": i, "role": "PRICE" if i < 32 else "ACT",
                       "parent_correct": correct, "target_class": 3})
        saved.append({"index": i, "raw_action": 0, "target": int(not correct),
                      "parent_correct": correct, "v2_ACT_probability": .75,
                      "recommendation": "ESCALATE_RESEARCH_ONLY"})
    return labels, {name: {"v2_observations": [dict(x) for x in saved]} for name in PROFILES}


def calibration_fixture(vector):
    labels, old_records = synthetic_rows()
    profile = {"action_optimizer_admitted": True, "action_temperature_training_only": 2.0,
               "labels": {"ACT_correct": 20, "ESCALATE_wrong": 20}, "training_rows": 40,
               "model_promotion": False, "action_head_trade_permission": False}
    profile["profile_id"] = digest(profile)
    population = {"schema": "original72-frozen-labels-v1", "rows": labels,
                  "capture_manifest_sha256": "a"*64, "original_index_sha256": "b"*64,
                  "labels_recomputed_from_new_parent": False}
    old = {"candidate_id": "synthetic", "action_profile_id": profile["profile_id"], "temperature": 2.0,
           "label_binding": {"capture_manifest_sha256": "a"*64, "original_index_sha256": "b"*64}}
    raw = {"labels": canonical(population), "semantic_protocol": canonical(old),
           "candidate_manifest": canonical({"candidate_id": "synthetic", "action_training_profile": profile})}
    for name in PROFILES:
        rows = old_records[name]["v2_observations"]
        for item in rows:
            item["inference_report"] = {
                "action_correct_probs": [item["v2_ACT_probability"]],
                "recommendations": [item["recommendation"]],
                "training_only_temperature": 2.0, "frozen_profile_id": profile["profile_id"],
                "model_or_trade_permission": False, "ood_abstentions": 0,
                "status": "FROZEN_TRAIN_TEMPERATURE_RESEARCH_ONLY",
                "action_support_diagnostic": {"frozen_profile_id": profile["profile_id"],
                    "labels": profile["labels"], "action_optimizer_admitted": True,
                    "diagnostic_only": True, "reason": None}}
        record = {"status": "passed", "numeric_profile": {"fixture": "retained"},
                  "libm_identity": {"fixture": "retained"}, "v2_observations": rows,
                  "rows": [{"saved_logits" if name=="original_actual" else "actual_logits": pin(vector[8*i:8*i+8])}
                           for i in range(72)]}
        raw[{"original_actual": "baseline_result", "stage_actual": "stage_actual_evaluation",
             "inverse_actual": "restored_actual_evaluation"}[name]] = canonical(record)
        raw[LOGIT_INPUT[name]] = vector
    bound = {"decision_key": {"profile_id": profile["profile_id"], "temperature": 2.0},
             "capture": {"numeric_profile": {"fixture": "retained"}, "libm_identity": {"fixture": "retained"}}}
    return raw, bound


class QualityFixtures(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="native-quality-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.input_root = self.root/"inputs"
        self.input_root.mkdir(mode=0o700)
        self.policy = PathPolicy([str(self.input_root)], str(self.root/"output"))
        self.vector = struct.pack("<ff", 1.0, 0.0)*72

    def make(self, budget=216, schema=QUALITY_SCHEMA):
        service = MemoryService(self.root/("service-"+str(len(list(self.root.glob("service-*"))))), self.vector)
        artifact = {"id": "a-kernel", "sha256": "1"*64, "uri": "hia://artifacts/kernel"}
        role = {"service": "q", "target_slot": "quality-fixture", "expected_generation": "1",
                "expected_artifact": artifact, "functions": [FUNCTION]}
        profile = {"schema": schema, "worker_package_sha256": "a"*64,
                   "program_manifest_sha256": "b"*64, "control_profile_sha256": "d"*64,
                   "evidence_sha256": "e"*64, "parameter_sha256": "f"*64,
                   "services": {"q": {"state_root": str(service.store.root), "implementation": service.identities}},
                   "roles": {"quality": role} if schema == QUALITY_SCHEMA else {name: dict(role) for name in ROLES},
                   "max_native_invocations": budget, "max_cleanup_attempts": 3}
        if schema == QUALITY_SCHEMA:
            profile["quality_contract_sha256"] = "c"*64
        path = self.root/("session-"+str(len(list(self.root.glob("session-*")))))
        native = NativeOwnedSession("synthetic-session", path, profile=profile, services={"q": service}, create=True)
        self.addCleanup(native.detach)
        native.open({"expected_profile_sha256": digest(profile)})
        if schema == SCHEMA:
            return native, service
        descriptor = {"path": str(self.input_root/"contract.json"), "bytes": 1, "sha256": "c"*64}
        adapter = NativeQualityAdapter(native, self.policy, descriptor)
        labels, records = synthetic_rows()
        raw = {"BASE": self.vector, "T": bytes(288), "baseline_logits": self.vector,
               **{LOGIT_INPUT[name]: self.vector for name in PROFILES}}
        candidate = {"key": "7"*64, "artifact": {}, "metadata": {}}
        snapshot = {"raw": raw, "name": "original_actual", "candidate": candidate,
                    "candidate_bytes": bytes(9988), "labels": labels, "records": records,
                    "service": service, "image": pin(b"fixture-image"),
                    "bound": {"pins": {}}, "contract_raw": b"",
                    "contract": {"function_cache_key_sha256": "8"*64,
                                 "decision_evidence_key_sha256": "9"*64, "input_files": {}}}
        adapter._snapshot = Mock(return_value=snapshot)
        adapter._after = Mock()
        return native, service, adapter, snapshot

    def params(self, key="7"*64):
        return {"analysis_kind": ANALYSIS_KIND, "expected_contract_sha256": "c"*64,
                "candidate_ref": {"key": key}}

    def test_quality_requires_explicit_schema(self):
        native, _ = self.make(schema=SCHEMA)
        with self.assertRaises(WeightError) as raised:
            NativeQualityAdapter(native, self.policy, {"path": str(self.input_root/"x"),
                                                       "bytes": 1, "sha256": "c"*64})
        self.assertEqual(raised.exception.code, "NATIVE_QUALITY_PROFILE")

    def test_legacy_probe_still_uses_original_journal(self):
        native, service = self.make(schema=SCHEMA)
        params = {"role": "quality", "function": FUNCTION,
                  "arguments": [{"bytes_hex": bytes(20).hex()}, {"bytes_hex": bytes(8).hex()}]}
        first = native.probe(params, request_id="legacy")
        self.assertEqual(first, native.probe(params, request_id="legacy"))
        self.assertEqual(len(service.owner.calls), 1)
        self.assertTrue((native.root/("call-"+digest("legacy")+".done.json")).is_file())

    def test_quality_probe_cannot_bypass_typed_adapter(self):
        native, service, _, _ = self.make()
        with self.assertRaises(WeightError) as raised:
            native.probe({"role": "quality", "function": FUNCTION, "arguments": []}, request_id="raw")
        self.assertEqual(raised.exception.code, "UNSUPPORTED_OPERATION")
        self.assertEqual(len(service.owner.calls), 0)

    def test_locked_helper_rejects_direct_call(self):
        native, service, _, _ = self.make()
        with self.assertRaises(WeightError) as raised:
            native._invoke_locked({"role": "quality", "function": FUNCTION, "arguments": []}, request_id="raw")
        self.assertEqual(raised.exception.code, "NATIVE_SESSION_BUSY")
        self.assertEqual(len(service.owner.calls), 0)

    def test_whole_batch_budget_checked_before_snapshot_or_calls(self):
        native, service, adapter, _ = self.make(budget=71)
        result = adapter.analyze(self.params(), request_id="budget")
        self.assertEqual((result["status"], result["reason"]), ("NOT_EVALUATED", "NATIVE_BUDGET"))
        adapter._snapshot.assert_not_called()
        self.assertEqual(len(service.owner.calls), 0)
        self.assertEqual(list(native.root.glob("quality-*.intent.json")), [])

    def test_caller_cannot_supply_private_paths_or_bytes(self):
        _, service, adapter, _ = self.make()
        params = self.params()
        params["BASE"] = {"path": "/private/caller", "bytes_hex": "00"}
        with self.assertRaises(WeightError):
            adapter.analyze(params, request_id="authority")
        self.assertEqual(len(service.owner.calls), 0)

    def test_unqualified_candidate_has_no_native_attempt(self):
        _, service, adapter, _ = self.make()
        adapter._snapshot.side_effect = WeightError("UNQUALIFIED_CANDIDATE", "fixture")
        result = adapter.analyze(self.params("6"*64), request_id="unregistered")
        self.assertEqual((result["status"], result["decision"]), ("NOT_EVALUATED", None))
        self.assertEqual(len(service.owner.calls), 0)

    def test_missing_evidence_is_not_model_reject(self):
        _, service, adapter, _ = self.make()
        adapter._snapshot.side_effect = FileNotFoundError("fixture missing source")
        result = adapter.analyze(self.params(), request_id="missing")
        self.assertEqual((result["status"], result["decision"]), ("NOT_EVALUATED", None))
        self.assertEqual(len(service.owner.calls), 0)

    def test_complete_gate_uses_actual_outputs_and_distinct_target_schema(self):
        native, service, adapter, _ = self.make()
        result = adapter.analyze(self.params(), request_id="complete")
        self.assertEqual(result["status"], "EVALUATED")
        self.assertEqual(result["decision"], "ACCEPT")
        self.assertEqual(result["ACT40_raw_correct"], 20)
        self.assertEqual(result["ACT40_v2_covered"], 40)
        self.assertEqual(result["ACT40_recommendation_cost"], [1, 2])
        self.assertEqual(result["native_rows_confirmed"], 72)
        self.assertEqual(len(service.owner.calls), 72)
        self.assertEqual(service.constructors, 1)
        self.assertEqual(len(list(native.root.glob("call-*.intent.json"))), 72)
        adapter._after.assert_called_once()

    def test_same_key_replays_zero_calls_and_changed_content_conflicts(self):
        _, service, adapter, _ = self.make()
        first = adapter.analyze(self.params(), request_id="same")
        self.assertEqual(first, adapter.analyze(self.params(), request_id="same"))
        self.assertEqual(len(service.owner.calls), 72)
        with self.assertRaises(WeightError) as raised:
            adapter.analyze(self.params("6"*64), request_id="same")
        self.assertEqual(raised.exception.code, "IDEMPOTENCY_CONFLICT")
        self.assertEqual(len(service.owner.calls), 72)

    def test_partial_native_attempt_is_unknown_and_never_resumed(self):
        native, service, adapter, _ = self.make()
        service.owner.fail_at = 4
        result = adapter.analyze(self.params(), request_id="partial")
        self.assertEqual((result["status"], result["decision"]), ("UNKNOWN", None))
        self.assertEqual(result["native_rows_confirmed"], 3)
        self.assertEqual(adapter.analyze(self.params(), request_id="partial"), result)
        other = adapter.analyze(self.params(), request_id="new-key")
        self.assertEqual(other["status"], "UNKNOWN")
        self.assertEqual(len(service.owner.calls), 4)
        self.assertEqual(len(list(native.root.glob("call-*.intent.json"))), 4)
        self.assertEqual(len(list(native.root.glob("call-*.done.json"))), 3)

    def test_source_after_failure_keeps_completed_calls_and_unknown_quality(self):
        _, service, adapter, _ = self.make()
        adapter._after.side_effect = WeightError("NATIVE_QUALITY_IDENTITY", "fixture changed source")
        result = adapter.analyze(self.params(), request_id="after")
        self.assertEqual((result["status"], result["decision"]), ("UNKNOWN", None))
        self.assertEqual(result["native_rows_confirmed"], 72)
        self.assertEqual(adapter.analyze(self.params(), request_id="after"), result)
        self.assertEqual(len(service.owner.calls), 72)

    def test_unqualified_output_is_not_tolerance_or_model_reject(self):
        _, service, adapter, _ = self.make()
        service.vector = struct.pack("<ff", 1.0000001192092896, 0.0)*72
        result = adapter.analyze(self.params(), request_id="different-by-one-ulp")
        self.assertEqual((result["status"], result["decision"]), ("UNKNOWN", None))
        self.assertEqual(result["reason"], "CALIBRATION_EVIDENCE_UNAVAILABLE")
        self.assertEqual(len(service.owner.calls), 72)

    def test_close_intent_fences_even_completed_quality_lookup(self):
        native, service, adapter, _ = self.make()
        native._write("close.intent.json", native._close_intent(native._plan()))
        with self.assertRaises(WeightError) as raised:
            adapter.analyze(self.params(), request_id="closed")
        self.assertEqual(raised.exception.code, "NATIVE_SESSION_CLOSING")
        self.assertEqual(len(service.owner.calls), 0)

    def test_old_boot_does_not_reacquire_or_execute(self):
        native, service, adapter, _ = self.make()
        native.boot_id = "0"*32
        with self.assertRaises(WeightError) as raised:
            adapter.analyze(self.params(), request_id="oldboot")
        self.assertEqual(raised.exception.code, "NATIVE_OLD_BOOT")
        self.assertEqual((service.constructors, len(service.owner.calls)), (1, 0))

    def test_stage_rejects_only_actual_price_gate(self):
        labels, records = synthetic_rows()
        stage = bytes(256)+self.vector[256:]
        raw = {"baseline_logits": self.vector, "stage_actual_logits": stage}
        result = quality_decision(stage, "stage_actual", raw, labels, records)
        self.assertEqual(result["decision"], "REJECT")
        self.assertEqual([k for k, v in result["gates"].items() if not v],
                         ["PRICE32_ACT2_logits_byte_preserved"])

    def test_ood_is_unavailable_not_implicitly_escalated(self):
        labels, records = synthetic_rows()
        records["original_actual"]["v2_observations"][32]["v2_ACT_probability"] = None
        records["original_actual"]["v2_observations"][32]["recommendation"] = "ESCALATE_OOD_ACTION_LOGIT_SHIFT"
        with self.assertRaises(WeightError) as raised:
            quality_decision(self.vector, "original_actual", {"baseline_logits": self.vector}, labels, records)
        self.assertEqual(raised.exception.code, "CALIBRATION_EVIDENCE_UNAVAILABLE")

    def test_unknown_recommendation_is_unavailable(self):
        labels, records = synthetic_rows()
        records["original_actual"]["v2_observations"][32]["recommendation"] = "RESEARCH_ONLY_ESCALATE"
        with self.assertRaises(WeightError) as raised:
            quality_decision(self.vector, "original_actual", {"baseline_logits": self.vector}, labels, records)
        self.assertEqual(raised.exception.code, "CALIBRATION_EVIDENCE_UNAVAILABLE")

    def descriptor(self, path, content):
        path.write_bytes(content)
        path.chmod(0o600)
        return {"path": str(path), **pin(content)}

    def test_pinned_read_uses_actual_bytes(self):
        content = b"registered cache"
        item = self.descriptor(self.input_root/"cache", content)
        self.assertEqual(read_bound(self.policy, item), content)

    def test_changed_source_bytes_fail(self):
        item = self.descriptor(self.input_root/"cache", b"old")
        (self.input_root/"cache").write_bytes(b"new")
        with self.assertRaises(WeightError):
            read_bound(self.policy, item)

    def test_private_path_outside_authority_fails(self):
        item = self.descriptor(self.root/"outside", b"cache")
        with self.assertRaises(WeightError) as raised:
            read_bound(self.policy, item)
        self.assertEqual(raised.exception.code, "NATIVE_QUALITY_PATH")

    def test_symlink_file_fails(self):
        item = self.descriptor(self.input_root/"cache", b"cache")
        (self.input_root/"link").symlink_to(self.input_root/"cache")
        item["path"] = str(self.input_root/"link")
        with self.assertRaises(OSError):
            read_bound(self.policy, item)

    def test_symlink_directory_fails(self):
        directory = self.input_root/"dir"
        directory.mkdir(mode=0o700)
        item = self.descriptor(directory/"cache", b"cache")
        (self.input_root/"link").symlink_to(directory, target_is_directory=True)
        item["path"] = str(self.input_root/"link/cache")
        with self.assertRaises(OSError):
            read_bound(self.policy, item)

    def test_hardlink_file_fails(self):
        item = self.descriptor(self.input_root/"cache", b"cache")
        os.link(self.input_root/"cache", self.input_root/"copy")
        with self.assertRaises(WeightError) as raised:
            read_bound(self.policy, item)
        self.assertEqual(raised.exception.code, "NATIVE_QUALITY_FILE")

    def test_group_writable_file_fails(self):
        item = self.descriptor(self.input_root/"cache", b"cache")
        (self.input_root/"cache").chmod(0o660)
        with self.assertRaises(WeightError):
            read_bound(self.policy, item)

    def test_factory_injects_original_request_id_only(self):
        session = NativeTransportSession("fixture", {})
        session.native = SimpleNamespace(dispatch=Mock())
        session.quality = SimpleNamespace(analyze=Mock(return_value={"status": "NOT_EVALUATED"}))
        result = session.dispatch("analyze", {**self.params(), "timeout_ms": 1000}, request_id="original")
        session.quality.analyze.assert_called_once_with(self.params(), request_id="original")
        session.native.dispatch.assert_not_called()
        self.assertEqual(result["status"], "NOT_EVALUATED")

    def test_caller_cannot_grant_quality_contract_on_open(self):
        session = NativeTransportSession("fixture", {})
        with self.assertRaises(WeightError) as raised:
            session.open({"provider": "hia_owned_v1", "quality_contract": {"path": "/caller"}})
        self.assertEqual(raised.exception.code, "NATIVE_ARGUMENT")
        self.assertIsNone(session.native)


    def test_complete_v2_binding_accepts_retained_rows_without_inference(self):
        raw, bound = calibration_fixture(self.vector)
        labels, records = validate_v2(raw, bound)
        self.assertEqual(len(labels), 72)
        self.assertEqual(records["original_actual"]["v2_observations"],
                         records["inverse_actual"]["v2_observations"])

    def test_equal_probabilities_do_not_hide_changed_inverse_record(self):
        from weight_runtime.errors import loads
        raw, bound = calibration_fixture(self.vector)
        record = loads(raw["restored_actual_evaluation"])
        record["v2_observations"][0]["unexpected_provenance"] = "changed"
        raw["restored_actual_evaluation"] = canonical(record)
        with self.assertRaises(WeightError) as raised:
            validate_v2(raw, bound)
        self.assertEqual(raised.exception.code, "NATIVE_QUALITY_CALIBRATION")

    def test_retained_ood_shape_is_unavailable_without_new_inference(self):
        from weight_runtime.errors import loads
        raw, bound = calibration_fixture(self.vector)
        record = loads(raw["baseline_result"])
        row = record["v2_observations"][32]
        row["v2_ACT_probability"] = None
        row["recommendation"] = "ESCALATE_OOD_ACTION_LOGIT_SHIFT"
        row["inference_report"]["action_correct_probs"] = [None]
        row["inference_report"]["recommendations"] = [row["recommendation"]]
        raw["baseline_result"] = canonical(record)
        with self.assertRaises(WeightError) as raised:
            validate_v2(raw, bound)
        self.assertEqual(raised.exception.code, "CALIBRATION_EVIDENCE_UNAVAILABLE")

    def test_recommendation_must_match_frozen_probability_rule(self):
        from weight_runtime.errors import loads
        raw, bound = calibration_fixture(self.vector)
        record = loads(raw["baseline_result"])
        row = record["v2_observations"][32]
        row["v2_ACT_probability"] = .9
        row["inference_report"]["action_correct_probs"] = [.9]
        raw["baseline_result"] = canonical(record)
        with self.assertRaises(WeightError) as raised:
            validate_v2(raw, bound)
        self.assertEqual(raised.exception.code, "NATIVE_QUALITY_CALIBRATION")

    def test_real_after_binds_complete_kernel_metadata(self):
        from weight_runtime.errors import loads
        from weight_runtime.native_quality import CANDIDATE_KIND
        store = MemoryStore(self.root/"after-store")
        image = b"fixed synthetic image"
        metadata = {"output_kind": "shared", "signatures": {
            FUNCTION: {"parameters": ["readbuf", "mutbuf"], "results": ["u32"]}},
            "other_provenance": {"same": True}}
        artifact = store.put(image, "native", metadata)
        candidate = bytes(9988)
        candidate_metadata = {"schema": "synthetic-candidate"}
        candidate_ref = store.put(candidate, CANDIDATE_KIND, candidate_metadata)
        contract_raw = b"{}"
        path = self.input_root/"after-contract.json"
        path.write_bytes(contract_raw)
        adapter = object.__new__(NativeQualityAdapter)
        adapter.native = SimpleNamespace(profile={"roles": {"quality": {"expected_artifact": artifact}}})
        adapter.policy = self.policy
        adapter.descriptor = {"path": str(path), **pin(contract_raw)}
        snapshot = {"contract_raw": contract_raw, "contract": {"input_files": {}}, "raw": {},
                    "candidate": {"artifact": candidate_ref, "metadata": candidate_metadata},
                    "candidate_bytes": candidate, "service": SimpleNamespace(store=store),
                    "image": pin(image), "image_metadata": loads(canonical(metadata))}
        # Exercise the real production method; the unchanged full pair passes.
        NativeQualityAdapter._after(adapter, snapshot)
        # Both value and JSON type changes are identities, including fields
        # outside signature/ABI. Python True == 1 must not bypass this gate.
        for changed in (False, 1):
            with self.subTest(value=changed, type=type(changed).__name__):
                metadata["other_provenance"]["same"] = changed
                self.assertEqual(store.get(artifact, kind="native")[0], image)
                self.assertIs(snapshot["image_metadata"]["other_provenance"]["same"], True)
                with self.assertRaises(WeightError) as raised:
                    NativeQualityAdapter._after(adapter, snapshot)
                self.assertEqual(raised.exception.code, "NATIVE_QUALITY_KERNEL")

    def test_no_framework_imports(self):
        self.assertFalse(any(name in sys.modules for name in ("torch", "numpy", "hepta")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
