"""Configured native HCSN paired session, with no default scoring objective."""
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import sys
import time

from .artifacts import ArtifactStore, PathPolicy, atomic_create
from .errors import need, loads, identifier, WeightError
from .hcsn_paired_contract import (
    PROVIDER, PairedEvaluationResult, exact, uint, clone, json_bytes, sha_value,
    policy_identity, definition_identity, request_identity, finite_word, paired_result, measurement,
)
from .hcsn_native import NativeSequenceAdapter, read_pinned, create_bytes, observation, pin_bytes

CONFIGURATION_SCHEMA = "hepta.weight.hcsn-configured-producer.v1"
PAIR_SCHEMA = "hepta.weight.hcsn-frozen-pair-inputs.v1"
EXECUTOR_SCHEMA = "hepta.weight.hcsn-frozen-definition-executor.v1"


class ConfiguredBinding:
    def __init__(self, configuration, path_policy):
        need(type(configuration) is dict, "HCSN_NOT_CONFIGURED",
             "Dedicated worker package has no configured producer")
        exact(configuration, {"schema", "native", "definition_module", "definition_sources",
                              "definitions", "maximum_pair_input_bytes", "maximum_definition_bytes",
                              "maximum_domain_input_bytes", "maximum_sequences",
                              "maximum_total_steps"}, "configuration")
        need(configuration["schema"] == CONFIGURATION_SCHEMA,
             "HCSN_NOT_CONFIGURED", "Configured producer schema differs")
        for key in ("maximum_pair_input_bytes", "maximum_definition_bytes",
                    "maximum_domain_input_bytes", "maximum_sequences", "maximum_total_steps"):
            uint(configuration[key], key)
        self.configuration, self.policy = configuration, path_policy
        self.observed = []
        self.evidence_store = None
        self.module = self.module_name = self.adapter = None

    def read(self, pin, limit):
        raw = read_pinned(self.policy, pin, limit)
        self.observed.append((clone(pin), raw))
        return raw

    def definitions(self):
        spec = exact(self.configuration["definitions"],
                     {"objective", "objective_units", "controls", "accounting",
                      "workload_semantics"}, "definition inputs")
        limit = self.configuration["maximum_definition_bytes"]
        result = {key: self.read(spec[key], limit)
                  for key in ("objective", "objective_units", "accounting", "workload_semantics")}
        need(type(spec["controls"]) is list, "HCSN_DEFINITION", "Ordered control definitions required")
        result["controls"] = []
        for row in spec["controls"]:
            exact(row, {"metric", "units"}, "control inputs")
            result["controls"].append({key: self.read(row[key], limit) for key in ("metric", "units")})
        return result

    def load_executor(self, definitions, policy, domain_inputs):
        need(self.module is None, "HCSN_STATE", "Definition executor already loaded")
        source_rows = self.configuration["definition_sources"]
        need(type(source_rows) is list and source_rows, "HCSN_DEFINITION",
             "Complete configured definition-source inventory required")
        seen, source_bytes = set(), {}
        for row in source_rows:
            need(row["path"] not in seen, "HCSN_DEFINITION", "Duplicate definition source")
            seen.add(row["path"])
            source_bytes[row["path"]] = self.read(row, self.configuration["maximum_definition_bytes"])
        entry = self.configuration["definition_module"]
        need(entry in source_rows, "HCSN_DEFINITION", "Executor must occur in source inventory")
        self.module_name = "_hepta_hcsn_frozen_" + entry["sha256"]
        need(self.module_name not in sys.modules, "HCSN_STATE", "Definition module already resident")
        spec = importlib.util.spec_from_file_location(self.module_name, self.policy.read(entry["path"]))
        need(spec is not None and spec.loader is not None, "HCSN_DEFINITION", "Configured module loader unavailable")
        module = importlib.util.module_from_spec(spec)
        self.module = module
        sys.modules[self.module_name] = module
        try:
            # Only administrator/package-pinned source; no request chooses code.
            code = compile(source_bytes[entry["path"]], str(self.policy.read(entry["path"])),
                           "exec", dont_inherit=True)
            exec(code, module.__dict__)
            need(getattr(module, "INTERFACE_SCHEMA", None) == EXECUTOR_SCHEMA
                 and callable(getattr(module, "bind", None)),
                 "HCSN_DEFINITION", "Original-definition adapter interface missing")
            executor = module.bind(definitions, clone(policy), dict(domain_inputs))
            for name in ("prepare", "score", "account"):
                need(callable(getattr(executor, name, None)), "HCSN_DEFINITION",
                     "Configured executor is incomplete", method=name)
            self.custody()
            return executor
        except BaseException:
            self.close()
            raise

    def make_native(self):
        need(self.adapter is None, "HCSN_STATE", "Native adapter already selected")
        self.adapter = NativeSequenceAdapter(self.policy, self.configuration["native"], self.evidence_store)
        return self.adapter

    def custody(self):
        for pin, raw in self.observed:
            need(read_pinned(self.policy, pin, len(raw)) == raw,
                 "HCSN_CUSTODY", "Configured source or input changed")
        if self.adapter is not None:
            self.adapter.custody()

    def close(self):
        if self.module_name is not None and sys.modules.get(self.module_name) is self.module:
            del sys.modules[self.module_name]
        self.module = self.module_name = None


def sequence_inputs(prepared, policy, configuration):
    need(type(prepared) is list and len(prepared) == policy["domain"]["observations"],
         "HCSN_WORKLOAD", "One complete declared observation per full sequence required")
    uint(len(prepared), "sequence count", min(configuration["maximum_sequences"],
                                             policy["domain"]["budget"]["maximum_queries_per_model"]))
    result, seen, total_steps = [], set(), 0
    for item in prepared:
        exact(item, {"observation_id", "rows_f64le_hex", "retain"}, "prepared sequence")
        identifier(item["observation_id"], "observation id")
        need(item["observation_id"] not in seen, "HCSN_WORKLOAD", "Duplicate observation identity")
        seen.add(item["observation_id"])
        hex_words = item["rows_f64le_hex"]
        need(type(hex_words) is str and len(hex_words) > 0 and len(hex_words) % 80 == 0
             and all(c in "0123456789abcdef" for c in hex_words),
             "HCSN_WORKLOAD", "Complete original five-word little-endian rows required")
        rows = bytes.fromhex(hex_words)
        length = len(rows) // 40
        uint(length, "original sequence length", 16384)
        need(type(item["retain"]) is bool, "HCSN_WORKLOAD", "Explicit trace mode required")
        for offset in range(0, len(rows), 8):
            bits = int.from_bytes(rows[offset:offset + 8], "little")
            need((bits >> 52) & 2047 != 2047, "HCSN_WORKLOAD", "Original external input must be finite")
        trace = 3584 * length if item["retain"] else 0
        output_bytes, scratch_bytes = 3456 + trace, 16384 + trace
        need(max(1558 + len(rows), output_bytes, scratch_bytes) <= 1 << 20,
             "HCSN_EXTENT", "Original per-range native 1 MiB extent")
        total_steps += length
        uint(total_steps, "total steps", configuration["maximum_total_steps"])
        result.append({"observation_id": item["observation_id"], "rows": rows,
                       "length": length, "retain": item["retain"],
                       "output_bytes": output_bytes, "scratch_bytes": scratch_bytes})
    return tuple(result)


def frame(model, sequence):
    need(type(model) is bytes and len(model) == 1526, "HCSN_CHECKPOINT", "Complete original checkpoint required")
    return (b"HCSF011\0" + (1).to_bytes(8, "little")
            + sequence["length"].to_bytes(8, "little")
            + int(sequence["retain"]).to_bytes(8, "little") + model + sequence["rows"])


def output_record(raw, sequence):
    expected = (b"HCSO011\0" + (1).to_bytes(8, "little")
                + sequence["length"].to_bytes(8, "little")
                + int(sequence["retain"]).to_bytes(8, "little"))
    need(type(raw) is bytes and len(raw) == sequence["output_bytes"] and raw[:32] == expected,
         "HCSN_NATIVE_OUTPUT", "Complete sequence output/header differs")
    return {"observation_id": sequence["observation_id"], "output": raw,
            "length": sequence["length"], "retain": sequence["retain"],
            "state_f64le": raw[32:3232], "features_f64le": raw[3232:3296],
            "logits_f64le": raw[3296:3376], "events_f64le": raw[3376:3440],
            "mass_probability_f64le": raw[3440:3456], "trace": raw[3456:]}


def accounting_lower_bounds(before, after, queries):
    cpu = sum(after[k] - before[k] for k in
              ("self_user_seconds", "self_system_seconds",
               "reaped_child_user_seconds", "reaped_child_system_seconds"))
    need(cpu >= 0 and after["monotonic_ns"] >= before["monotonic_ns"],
         "HCSN_ACCOUNTING", "Observed accounting moved backwards")
    return {"queries": queries,
            "cpu_nanoseconds": max(1, math.ceil(cpu * 1000000000)),
            "wall_milliseconds": max(1, (after["monotonic_ns"] - before["monotonic_ns"] + 999999) // 1000000),
            "peak_memory_bytes": max(after["self_lifetime_peak_rss_bytes"],
                                     after["reaped_child_lifetime_peak_rss_bytes"])}


class HcsnPairedSession:
    def __init__(self, session_id, configuration, binding_factory=ConfiguredBinding,
                 observe=observation, now_ms=None):
        self.session_id = identifier(session_id, "session_id")
        self.configuration, self.binding_factory = configuration, binding_factory
        self.observe = observe
        self.now_ms = now_ms or (lambda: int(time.time() * 1000))
        self.provider = self.store = self.policy = self.binding = None
        self.closed = False
        self.forward_examples = self.patch_candidates = 0
        self.pair = self.executor = self.sequences = self.native = None

    def open(self, params):
        need(self.provider is None and not self.closed, "SESSION_STATE", "Session already opened/closed")
        need(params.get("provider") == PROVIDER, "HCSN_PROVIDER", "Dedicated configured provider required")
        allowed = {"provider", "model", "expected_model_id", "input_roots", "output_root",
                   "timeout_ms", "idle_timeout_s", "cpu_threads", "max_memory_bytes"}
        need(set(params) <= allowed, "HCSN_SCHEMA", "Unknown native provider open fields")
        self.policy = PathPolicy(params["input_roots"], params["output_root"])
        self.store = ArtifactStore(self.policy.output)
        started = self.observe()
        try:
            self.binding = self.binding_factory(self.configuration, self.policy)
            self.binding.evidence_store = self.store
            raw = self.binding.read(params["model"], self.configuration["maximum_pair_input_bytes"])
            self.pair = loads(raw)
            exact(self.pair, {"schema", "artifact_id", "policy", "baseline", "candidate",
                              "domain_inputs"}, "frozen pair inputs")
            need(self.pair["schema"] == PAIR_SCHEMA, "HCSN_SCHEMA", "Frozen pair schema differs")
            self.evaluation_policy = clone(self.pair["policy"])
            self.policy_sha256 = policy_identity(self.evaluation_policy, self.now_ms())
            budget = self.evaluation_policy["domain"]["budget"]
            need(type(params.get("cpu_threads")) is int and params["cpu_threads"] == budget["cpu_threads"]
                 and type(params.get("max_memory_bytes")) is int
                 and params["max_memory_bytes"] == budget["maximum_memory_bytes"],
                 "HCSN_BUDGET", "Owner-injected resource policy differs from frozen policy")
            self.models = {name: self.binding.read(self.pair[name], 1526)
                           for name in ("baseline", "candidate")}
            need(all(len(raw) == 1526 for raw in self.models.values())
                 and self.models["baseline"][:806] == self.models["candidate"][:806],
                 "HCSN_CHECKPOINT", "Complete checkpoints and protected original core/header required")
            need(self.pair["baseline"]["sha256"] == self.evaluation_policy["baseline_sha256"]
                 and self.pair["candidate"]["sha256"] != self.pair["baseline"]["sha256"],
                 "HCSN_BINDING", "Frozen baseline/candidate identity differs")
            domain_spec = exact(self.pair["domain_inputs"],
                                {"holdout", "split", "ordered_rows", "feature_snapshot"}, "domain inputs")
            domain_inputs = {}
            for key in ("holdout", "split", "ordered_rows", "feature_snapshot"):
                need(domain_spec[key]["sha256"] == self.evaluation_policy["domain"][key + "_sha256"],
                     "HCSN_BINDING", "Original domain input pin differs", field=key)
                domain_inputs[key] = self.binding.read(
                    domain_spec[key], self.configuration["maximum_domain_input_bytes"])

            definitions = self.binding.definitions()
            self.definition_sha256 = definition_identity(definitions, self.evaluation_policy)
            self.executor = self.binding.load_executor(definitions, self.evaluation_policy, domain_inputs)
            self.sequences = sequence_inputs(self.executor.prepare(), self.evaluation_policy, self.configuration)
            self.native = self.binding.make_native()
            self.binding.custody()
            self.open_spec_id = sha_value(params)
            self.model_id = sha_value({"baseline": self.pair["baseline"]["sha256"],
                                      "candidate": self.pair["candidate"]["sha256"],
                                      "policy": self.policy_sha256})
            self.backend_id = sha_value(self.configuration)
            if params.get("expected_model_id") is not None:
                need(params["expected_model_id"] == self.model_id,
                     "IDENTITY_MISMATCH", "Expected pair identity differs")
            self.admission_observed = {"before": started, "after": self.observe()}
            state = {"schema": "hepta.weight.session.v1", "session_id": self.session_id,
                     "open_spec_id": self.open_spec_id, "model_id": self.model_id,
                     "backend_id": self.backend_id, "provider": PROVIDER,
                     "definition_sha256": self.definition_sha256,
                     "training_allowed": False, "production_activation_allowed": False}
            atomic_create(self.policy.output / "session.json", json_bytes(state) + b"\n")
            self.provider = self.binding
            return {**state, "output_root": str(self.policy.output),
                    "supported_ops": ["inspect", "analyze", "query", "close"],
                    "native_calls_during_open": 0}
        except BaseException:
            self.closed = True
            if self.binding is not None:
                self.binding.close()
            self.provider = None
            raise

    def _active(self):
        need(self.provider is not None and not self.closed, "SESSION_STATE", "Open a configured paired session first")

    def _checkpoint(self, deadline):
        need(time.monotonic_ns() <= deadline, "HCSN_BUDGET", "Frozen paired request deadline")
        policy_identity(self.evaluation_policy, self.now_ms())

    def _arm_checkpoint(self, before, deadline):
        self._checkpoint(deadline)
        lower = accounting_lower_bounds(before, self.observe(), 0)
        budget = self.evaluation_policy["domain"]["budget"]
        for field, cap in (("cpu_nanoseconds", "maximum_cpu_nanoseconds_per_model"),
                           ("wall_milliseconds", "maximum_wall_milliseconds_per_model"),
                           ("peak_memory_bytes", "maximum_memory_bytes")):
            need(lower[field] <= budget[cap], "HCSN_BUDGET", "Observed per-model budget exceeded", field=field)

    def _arm(self, name, directory, deadline):
        self._checkpoint(deadline)
        deadline = min(deadline, time.monotonic_ns()
                       + self.evaluation_policy["domain"]["budget"]["maximum_wall_milliseconds_per_model"] * 1000000)
        directory.mkdir(mode=0o700, exist_ok=False)
        before = self.observe()
        model = self.models[name]
        outputs, calls = [], []
        for index, sequence in enumerate(self.sequences):
            self._arm_checkpoint(before, deadline)
            self.forward_examples += 1
            payload = frame(model, sequence)
            raw, native_record = self.native.invoke(
                directory / ("%06d" % index), payload,
                sequence["output_bytes"], sequence["scratch_bytes"])
            outputs.append(output_record(raw, sequence))
            calls.append({"observation_id": sequence["observation_id"],
                          "input_sha256": pin_bytes(payload)["sha256"],
                          "output_sha256": pin_bytes(raw)["sha256"],
                          "record": native_record})
        self._arm_checkpoint(before, deadline)
        score = self.executor.score(tuple(outputs), {
            "model_sha256": self.pair[name]["sha256"],
            "domain": clone(self.evaluation_policy["domain"]),
        })
        exact(score, {"ndu_utility_f64_bits", "no_harm"}, "frozen score")
        finite_word(score["ndu_utility_f64_bits"])
        create_bytes(directory / "SCORE.json", json_bytes(score) + b"\n", self.store)
        self.binding.custody()
        stats = {"arm": name, "before": before, "after": self.observe(),
                 "queries": len(calls), "native_calls": calls,
                 "shared_admission": self.admission_observed,
                 "scope": "original configured accounting definition; no provider-wide hard bound"}

        usage = self.executor.account(stats)
        exact(usage, {"queries", "cpu_nanoseconds", "wall_milliseconds",
                      "peak_memory_bytes", "terminal_accounting_complete"}, "accounted usage")
        need(usage["terminal_accounting_complete"] is True and type(usage["queries"]) is int
             and usage["queries"] == len(calls), "HCSN_ACCOUNTING", "Incomplete actual native call accounting")
        lower = accounting_lower_bounds(before, self.observe(), len(calls))
        for field in ("cpu_nanoseconds", "wall_milliseconds", "peak_memory_bytes"):
            uint(usage[field], field)
            need(usage[field] >= lower[field], "HCSN_ACCOUNTING", "Accounting omits observed cost", field=field)
        measure = {
            "model_sha256": self.pair[name]["sha256"], "domain": clone(self.evaluation_policy["domain"]),
            "ndu_definition_sha256": self.evaluation_policy["ndu_definition_sha256"],
            "ndu_units_sha256": self.evaluation_policy["ndu_units_sha256"],
            "ndu_utility_f64_bits": score["ndu_utility_f64_bits"], "no_harm": score["no_harm"],
            "usage": usage,
        }
        measure = measurement(measure, self.evaluation_policy, self.pair[name]["sha256"])
        raw = json.dumps({"measurement": measure, "observed": stats},
                         sort_keys=True, allow_nan=False).encode("utf-8") + b"\n"
        record_pin = create_bytes(directory / "ARM_COMPLETE.json", raw, self.store)
        self._arm_checkpoint(before, deadline)
        final_lower = accounting_lower_bounds(before, self.observe(), len(calls))
        for field in ("cpu_nanoseconds", "wall_milliseconds", "peak_memory_bytes"):
            need(usage[field] >= final_lower[field], "HCSN_ACCOUNTING",
                 "Final evidence cost is outside the frozen accounting result", field=field)
        return measure, record_pin

    def analyze(self, request, request_sha256):
        self._active()
        outer_before = self.observe()
        expected, policy_sha = request_identity(
            request, self.evaluation_policy, self.pair["artifact_id"],
            self.pair["candidate"]["sha256"], self.now_ms())
        need(request_sha256 == expected and policy_sha == self.policy_sha256,
             "HCSN_BINDING", "Internally derived original request binding differs")
        intent_path = self.policy.output / "HCSN_PAIR_INTENT.json"
        need(not intent_path.exists() and not intent_path.is_symlink(),
             "UNKNOWN_OPERATION_STATE", "This paired session has an earlier computation; no replacement or replay")
        create_bytes(intent_path, json_bytes({"request": request, "request_sha256": request_sha256,
                     "policy_sha256": policy_sha, "definition_sha256": self.definition_sha256}) + b"\n", self.store)
        work = self.policy.output / ("hcsn-" + request_sha256)
        work.mkdir(mode=0o700, exist_ok=False)
        deadline = time.monotonic_ns() + request["params"]["timeout_ms"] * 1000000
        completed, evidence = {}, {}
        try:
            self.binding.custody()
            for name in ("baseline", "candidate"):
                completed[name], evidence[name] = self._arm(name, work / name, deadline)
            self.binding.custody()
            self._checkpoint(deadline)
            result = paired_result(
                request, self.evaluation_policy, self.pair["artifact_id"],
                self.pair["candidate"]["sha256"], completed["baseline"], completed["candidate"],
                evidence, self.now_ms())
            evidence_ref = self.store.put_json({
                "schema": "hepta.weight.hcsn-paired-evidence.v1", "report": result.payload,
                "arms": evidence, "definition_sha256": self.definition_sha256,
                "shared_admission_observed": self.admission_observed,
                "pair_observed_through_scoring": {"before": outer_before, "after": self.observe()},
                "original_request_sha256": request_sha256,
                "incumbent_modified": False, "candidate_modified": False,
                "owned_slot_acquired": False, "production_eligible": False,
            }, "hcsn-paired")
            self._checkpoint(deadline)
            closure_observed = {"before": outer_before, "after": self.observe()}
            self._checkpoint(deadline)
            return PairedEvaluationResult(result.payload, {
                "artifact": evidence_ref, "observed_request_closure": closure_observed,
                "scope": "through worker return boundary; durable done/client closure follows; not hard aggregate",
            })
        except BaseException as error:
            try:
                self.store.put_json({
                    "schema": "hepta.weight.hcsn-paired-failure.v1",
                    "original_request_sha256": request_sha256, "completed_arms": completed,
                    "evidence": evidence, "error_type": type(error).__name__,
                    "message": str(error)[:2048], "no_retry": True,
                    "observed": {"before": outer_before, "after": self.observe()},
                }, "hcsn-paired-failure")
            except BaseException:
                pass  # The original pending intent and native files remain authoritative.
            raise

    def dispatch_request(self, request, request_sha256):
        op, params = request["op"], request["params"]
        if op == "open":
            return self.open(params)
        if op == "close":
            return self.close(params)
        self._active()
        if op == "analyze":
            return self.analyze(request, request_sha256)
        if op == "inspect":
            need(not params, "HCSN_SCHEMA", "Paired inspection has no mutable arguments")
            return {"model_id": self.model_id, "backend_id": self.backend_id,
                    "policy_sha256": self.policy_sha256, "native_calls": self.forward_examples,
                    "pair_intent_exists": (self.policy.output / "HCSN_PAIR_INTENT.json").exists(),
                    "production_eligible": False}
        if op == "query":
            exact(params, {"artifact_id"}, "query")
            return {"artifact": self.store.ref(params["artifact_id"]), "historical_evidence": True}
        raise WeightError("UNSUPPORTED_OPERATION", "Dedicated HCSN provider does not implement this operation")

    def close(self, params):
        if self.binding is not None:
            self.binding.close()
        self.provider = None
        self.closed = True
        return {"session_id": self.session_id, "closed": True,
                "forward_examples": self.forward_examples, "patch_candidates": 0,
                "artifacts_retained": self.store is not None}
