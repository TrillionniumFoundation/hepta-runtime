"""Synthetic contract/transaction tests only: no native process or model quality."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from weight_runtime import transport
from weight_runtime.errors import WeightError, canonical, digest
from weight_runtime.hcsn_native import create_bytes, pin_bytes, read_pinned, NativeSequenceAdapter
from weight_runtime.hcsn_paired import HcsnPairedSession, ConfiguredBinding, accounting_lower_bounds
from weight_runtime.hcsn_paired_contract import (
    PROVIDER, POLICY, CALL, RECEIPT, PairedEvaluationResult, json_bytes, sha_value,
)

NOW = 2000
SESSION = "ws_0123456789abcdef01234567"


def artifact(path, raw):
    path = Path(path)
    path.write_bytes(raw)
    return {"path": str(path), **pin_bytes(raw)}


class Fixture:
    def __init__(self, root):
        self.root = Path(root)
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()
        self.output = self.root / "artifacts"
        self.calls = []
        self.fail_at = None
        self.short_at = None
        self.nonfinite = False
        self.account_complete = True
        self.stats_only_accountant = False
        self.clock_ticks = 0
        self.clock_step_ns = 100
        raw_defs = {
            "objective": b"SYNTHETIC TEST ONLY: logit word as fixture metric",
            "objective_units": b"SYNTHETIC fixture word",
            "accounting": b"SYNTHETIC deterministic accounting, not observed native cost",
            "workload_semantics": b"SYNTHETIC one complete sequence; no real holdout",
        }
        definitions = {key: artifact(self.inputs / (key + ".txt"), value)
                       for key, value in raw_defs.items()}
        controls = {"metric": artifact(self.inputs / "control.txt", b"SYNTHETIC unchanged control"),
                    "units": artifact(self.inputs / "control_units.txt", b"SYNTHETIC control units")}
        definitions["controls"] = [controls]
        self.policy = {
            "schema": POLICY, "baseline_sha256": "",
            "evaluator": {"provider": PROVIDER, "profile_sha256": "1"*64,
                          "worker_sha256": "2"*64, "worker_package_sha256": "3"*64,
                          "native_client_sha256": "4"*64},
            "domain": {"observations": 1, "budget": {
                "maximum_queries_per_model": 1, "maximum_cpu_nanoseconds_per_model": 1000000000,
                "maximum_wall_milliseconds_per_model": 100000, "maximum_memory_bytes": 1 << 30,
                "cpu_threads": 1, "accounting_definition_sha256": definitions["accounting"]["sha256"]}},
            "ndu_definition_sha256": definitions["objective"]["sha256"],
            "ndu_units_sha256": definitions["objective_units"]["sha256"],
            "minimum_ndu_improvement_f64_bits": "0000000000000000",
            "no_harm": [{"metric_sha256": controls["metric"]["sha256"],
                         "units_sha256": controls["units"]["sha256"], "direction": "higher",
                         "maximum_degradation_f64_bits": "0000000000000000"}],
            "frozen_unix_ms": 1000, "expires_unix_ms": 3000, "maximum_receipt_age_ms": 1000,
        }
        domain = {}
        for key in ("holdout", "split", "ordered_rows", "feature_snapshot"):
            domain[key] = artifact(self.inputs / (key + ".json"), ("SYNTHETIC " + key).encode())
            self.policy["domain"][key + "_sha256"] = domain[key]["sha256"]
        baseline = bytes(1526)
        candidate = bytearray(baseline)
        candidate[806] = 1
        models = {name: artifact(self.inputs / (name + ".bin"), raw)
                  for name, raw in (("baseline", baseline), ("candidate", bytes(candidate)))}
        self.policy["baseline_sha256"] = models["baseline"]["sha256"]
        self.pair = {"schema": "hepta.weight.hcsn-frozen-pair-inputs.v1",
                     "artifact_id": "wc1_" + "5"*64, "policy": self.policy,
                     **models, "domain_inputs": domain}
        self.pair_pin = artifact(self.inputs / "pair.json", json_bytes(self.pair))
        module = artifact(self.inputs / "definition.py", b"# synthetic injection seam; not imported\n")
        self.config = {"schema": "hepta.weight.hcsn-configured-producer.v1",
                       "native": {}, "definition_module": module, "definition_sources": [module],
                       "definitions": definitions, "maximum_pair_input_bytes": 65536,
                       "maximum_definition_bytes": 65536, "maximum_domain_input_bytes": 65536,
                       "maximum_sequences": 1, "maximum_total_steps": 1}
        self.open_request = {
            "id": "open", "op": "open", "session_id": SESSION,
            "params": {"provider": PROVIDER, "model": self.pair_pin,
                       "input_roots": [str(self.inputs)], "output_root": str(self.output),
                       "cpu_threads": 1, "max_memory_bytes": 1 << 30,
                       "timeout_ms": 100000, "idle_timeout_s": 30}}
        self.request = {
            "id": "pair", "op": "analyze", "session_id": SESSION,
            "params": {"operation": "hcsn_paired_evaluation", "timeout_ms": 100000,
                       "evaluation": {"schema": CALL, "artifact_id": self.pair["artifact_id"],
                                      "baseline_sha256": models["baseline"]["sha256"],
                                      "candidate_sha256": models["candidate"]["sha256"],
                                      "policy_sha256": sha_value(self.policy)}}}

    def observe(self):
        self.clock_ticks += 1
        return {"monotonic_ns": self.clock_ticks * self.clock_step_ns,
                "self_user_seconds": 0.0, "self_system_seconds": 0.0,
                "reaped_child_user_seconds": 0.0, "reaped_child_system_seconds": 0.0,
                "self_lifetime_peak_rss_bytes": 1024,
                "reaped_child_lifetime_peak_rss_bytes": 0,
                "accounting_scope": "SYNTHETIC TEST OBSERVATION"}

    def session(self, session_id):
        fixture = self
        class Binding(ConfiguredBinding):
            def load_executor(self, definitions, policy, domain_inputs):
                return FixtureExecutor(fixture)
            def make_native(self):
                self.adapter = FixtureNative(fixture)
                return self.adapter
        return HcsnPairedSession(session_id, self.config, Binding,
                                observe=self.observe, now_ms=lambda: NOW)

    def dispatcher(self):
        return transport.Dispatcher(SESSION, session_factory=self.session)


class FixtureNative:
    def __init__(self, fixture):
        self.fixture = fixture

    def custody(self):
        return None

    def invoke(self, directory, payload, capacity, workspace):
        directory.mkdir(mode=0o700)
        number = len(self.fixture.calls) + 1
        self.fixture.calls.append({"number": number, "input_sha256": pin_bytes(payload)["sha256"]})
        (directory / "input.bin").write_bytes(payload)
        if number == self.fixture.fail_at:
            (directory / "partial.json").write_text('{"synthetic":"unknown native outcome"}')
            raise WeightError("SYNTHETIC_NATIVE_UNKNOWN", "No actual native process was used")
        raw = bytearray(capacity)
        raw[:32] = b"HCSO011\0" + payload[8:32]
        word = 0x4000000000000000 if payload[32 + 806] else 0x3ff0000000000000
        raw[3296:3304] = word.to_bytes(8, "little")
        if number == self.fixture.short_at:
            raw = raw[:-1]
        (directory / "output.bin").write_bytes(raw)
        return bytes(raw), {"synthetic_test_double": True, "number": number}


class FixtureExecutor:
    def __init__(self, fixture):
        self.fixture = fixture

    def prepare(self):
        return [{"observation_id": "synthetic-0", "rows_f64le_hex": "00" * 40, "retain": False}]

    def score(self, outputs, context):
        value = "7ff0000000000000" if self.fixture.nonfinite else (
            "%016x" % int.from_bytes(outputs[0]["logits_f64le"][:8], "little"))
        control = self.fixture.policy["no_harm"][0]
        return {"ndu_utility_f64_bits": value,
                "no_harm": [{"metric_sha256": control["metric_sha256"],
                             "units_sha256": control["units_sha256"],
                             "value_f64_bits": "4010000000000000"}]}

    def account(self, stats):
        if self.fixture.stats_only_accountant:
            return {**accounting_lower_bounds(stats["before"], stats["after"], stats["queries"]),
                    "terminal_accounting_complete": True}
        return {"queries": stats["queries"], "cpu_nanoseconds": 1000000,
                "wall_milliseconds": 1000, "peak_memory_bytes": 4096,
                "terminal_accounting_complete": self.fixture.account_complete}


class PairedProducerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="hcsn-paired-source-test-")
        self.addCleanup(self.temp.cleanup)
        self.f = Fixture(self.temp.name)
        self.d = self.f.dispatcher()
        response = self.d.handle(self.f.open_request)
        self.assertTrue(response["ok"], response)

    def run_pair(self):
        return self.d.handle(copy.deepcopy(self.f.request))

    def test_exact_typed_frame_has_no_standard_result_enrichment(self):
        response = self.run_pair()
        self.assertTrue(response["ok"], response)
        self.assertEqual(set(response), {"id", "ok", "result"})
        self.assertEqual(set(response["result"]),
                         {"schema", "artifact_id", "policy_sha256", "original_request_sha256",
                          "baseline", "candidate"})
        self.assertEqual(response["result"]["schema"], RECEIPT)
        self.assertEqual(response["result"]["original_request_sha256"], digest(self.f.request))
        self.assertLessEqual(len(canonical(response)) + 1, 16384)
        self.assertEqual(len(self.f.calls), 2)
        done = self.d.ledger / (digest("pair") + ".done.json")
        retained = json.loads(done.read_bytes())
        self.assertIn("paired_diagnostics", retained)
        self.assertIn("cost", retained["paired_diagnostics"])
        closure = retained["paired_diagnostics"]["evidence"]["observed_request_closure"]
        self.assertGreater(closure["after"]["monotonic_ns"], closure["before"]["monotonic_ns"])
        self.assertEqual(retained["response"], response)

    def test_complete_request_replay_returns_original_without_invoking(self):
        first = self.run_pair()
        second = self.run_pair()
        self.assertEqual(first, second)
        self.assertEqual(len(self.f.calls), 2)

    def test_same_id_changed_request_refused_before_effect(self):
        self.run_pair()
        changed = copy.deepcopy(self.f.request)
        changed["params"]["timeout_ms"] += 1
        response = self.d.handle(changed)
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "IDEMPOTENCY_CONFLICT")
        self.assertEqual(len(self.f.calls), 2)

    def test_baseline_failure_prevents_candidate_and_is_not_zero_measurement(self):
        self.f.fail_at = 1
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertNotIn("result", response)
        self.assertEqual(len(self.f.calls), 1)
        self.assertEqual(self.run_pair(), response)
        self.assertEqual(len(self.f.calls), 1)

    def test_candidate_failure_retains_completed_baseline(self):
        self.f.fail_at = 2
        response = self.run_pair()
        self.assertFalse(response["ok"])
        work = self.f.output / ("hcsn-" + digest(self.f.request))
        self.assertTrue((work / "baseline" / "ARM_COMPLETE.json").is_file())
        self.assertTrue((work / "candidate" / "000000" / "partial.json").is_file())
        self.assertEqual(len(self.f.calls), 2)

    def test_short_native_output_does_not_become_a_score(self):
        self.f.short_at = 1
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HCSN_NATIVE_OUTPUT")
        self.assertEqual(len(self.f.calls), 1)

    def test_nonfinite_metric_fails_before_second_arm(self):
        self.f.nonfinite = True
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HCSN_WORD")
        self.assertEqual(len(self.f.calls), 1)

    def test_stats_snapshot_only_accountant_cannot_claim_complete_closure(self):
        self.f.stats_only_accountant = True
        self.f.clock_step_ns = 1000000
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HCSN_ACCOUNTING")
        self.assertEqual(len(self.f.calls), 1)

    def test_incomplete_accounting_refuses_success(self):
        self.f.account_complete = False
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HCSN_ACCOUNTING")
        self.assertEqual(len(self.f.calls), 1)


    def test_done_publication_failure_quarantines_original_effect(self):
        original = transport.atomic_create
        def fail_done(path, raw):
            if str(path).endswith(digest("pair") + ".done.json"):
                raise OSError("synthetic done-publication failure")
            return original(path, raw)
        with mock.patch.object(transport, "atomic_create", side_effect=fail_done):
            response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(len(self.f.calls), 2)
        pending = self.d.ledger / (digest("pair") + ".pending.json")
        self.assertTrue(pending.is_file())
        self.assertFalse(pending.with_name(pending.name.replace(".pending.", ".done.")).exists())
        second = self.run_pair()
        self.assertFalse(second["ok"])
        self.assertEqual(second["error"]["code"], "UNKNOWN_OPERATION_STATE")
        self.assertEqual(len(self.f.calls), 2)

    def test_reopened_unknown_session_refuses_new_compute_identity(self):
        original = transport.atomic_create
        def fail_done(path, raw):
            if str(path).endswith(digest("pair") + ".done.json"):
                raise OSError("synthetic publication loss")
            return original(path, raw)
        with mock.patch.object(transport, "atomic_create", side_effect=fail_done):
            self.run_pair()
        fresh = self.f.dispatcher()
        self.assertTrue(fresh.handle(self.f.open_request)["ok"])
        request = copy.deepcopy(self.f.request)
        request["id"] = "not-a-replacement"
        refused = fresh.handle(request)
        self.assertEqual(refused["error"]["code"], "UNKNOWN_OPERATION_STATE")
        self.assertEqual(len(self.f.calls), 2)

    def test_failed_pair_is_not_retried_under_another_key(self):
        self.f.fail_at = 1
        self.run_pair()
        request = copy.deepcopy(self.f.request)
        request["id"] = "fresh-but-same-session"
        refused = self.d.handle(request)
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["error"]["code"], "UNKNOWN_OPERATION_STATE")
        self.assertEqual(len(self.f.calls), 1)

    def test_wrong_model_policy_or_operation_refuses_before_native(self):
        for field, value in (("candidate_sha256", "a"*64), ("policy_sha256", "b"*64)):
            request = copy.deepcopy(self.f.request)
            request["id"] = "wrong-" + field
            request["params"]["evaluation"][field] = value
            self.assertFalse(self.d.handle(request)["ok"])
        request = copy.deepcopy(self.f.request)
        request["id"] = "wrong-operation"
        request["params"]["operation"] = "statistics"
        self.assertFalse(self.d.handle(request)["ok"])
        self.assertEqual(self.f.calls, [])

    def test_changed_original_domain_bytes_stop_before_native(self):
        Path(self.f.pair["domain_inputs"]["holdout"]["path"]).write_bytes(b"changed")
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "HCSN_CUSTODY")
        self.assertEqual(self.f.calls, [])

    def test_no_probe_patch_or_intervention_route_is_added(self):
        for op in ("probe", "patch", "intervene", "seal"):
            request = {"id": "disabled-" + op, "op": op, "session_id": SESSION, "params": {}}
            result = self.d.handle(request)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "UNSUPPORTED_OPERATION")
        self.assertEqual(self.f.calls, [])

    def test_existing_artifact_limit_stops_before_native_effect(self):
        self.d.session.store.max_total_bytes = self.d.session.store.total_bytes
        response = self.run_pair()
        self.assertFalse(response["ok"])
        self.assertEqual(response["error"]["code"], "ARTIFACT_LIMIT")
        self.assertEqual(self.f.calls, [])

    def test_missing_configured_binding_is_not_a_default_objective(self):
        def missing(session_id):
            return HcsnPairedSession(session_id, None, now_ms=lambda: NOW)
        fresh = transport.Dispatcher(SESSION, session_factory=missing)
        refused = fresh.handle(self.f.open_request)
        self.assertFalse(refused["ok"])
        self.assertEqual(refused["error"]["code"], "HCSN_NOT_CONFIGURED")
        self.assertEqual(self.f.calls, [])

    def test_missing_definition_body_is_refused_without_native(self):
        self.f.config["definitions"].pop("accounting")
        fresh = self.f.dispatcher()
        refused = fresh.handle(self.f.open_request)
        self.assertFalse(refused["ok"])
        self.assertEqual(self.f.calls, [])


class LegacySession:
    typed = False

    def __init__(self, session_id):
        self.session_id = session_id
        self.provider = self.store = self.policy = None
        self.closed = False
        self.forward_examples = self.patch_candidates = 0

    def dispatch(self, op, params):
        if op == "open":
            self.provider = object()
            return {"model_id": "legacy", "backend_id": "legacy", "open_spec_id": "legacy"}
        if self.typed:
            return PairedEvaluationResult({"schema": RECEIPT}, {})
        return {"schema": RECEIPT, "untrusted_json_tag": True}

    def close(self, params):
        self.closed = True
        self.provider = None
        return {"closed": True}


class ExistingTransportBoundaryTests(unittest.TestCase):
    def test_json_schema_tag_cannot_bypass_legacy_enrichment(self):
        with tempfile.TemporaryDirectory(prefix="hcsn-legacy-source-test-") as root:
            f = Fixture(root)
            d = transport.Dispatcher(SESSION, session_factory=LegacySession)
            self.assertTrue(d.handle(f.open_request)["ok"])
            response = d.handle(f.request)
            self.assertTrue(response["ok"])
            self.assertIn("cost", response["result"])
            self.assertIn("session_id", response["result"])
            self.assertEqual(f.calls, [])

    def test_typed_object_from_wrong_session_is_refused(self):
        class WrongSession(LegacySession):
            typed = True
        with tempfile.TemporaryDirectory(prefix="hcsn-legacy-source-test-") as root:
            f = Fixture(root)
            d = transport.Dispatcher(SESSION, session_factory=WrongSession)
            self.assertTrue(d.handle(f.open_request)["ok"])
            result = d.handle(f.request)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error"]["code"], "PROTOCOL_ERROR")

    def test_unqualified_original_child_never_starts_a_process(self):
        with mock.patch("weight_runtime.hcsn_native.subprocess.run") as launch:
            with self.assertRaises(WeightError):
                NativeSequenceAdapter(None, {
                    "python": {}, "child": {"sha256": "0"*64},
                    "image": {}, "qualification": {}})
            launch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
