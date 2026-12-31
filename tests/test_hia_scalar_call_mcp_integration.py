#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source/consumer-boundary controls; these do not simulate successful MCP work."""
from __future__ import annotations

import ast
import base64
from contextlib import redirect_stderr
from copy import deepcopy
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "tests/hia_scalar_call_mcp_integration.py"
spec = importlib.util.spec_from_file_location("scalar_mcp_qualification_controls", DRIVER)
qualification = importlib.util.module_from_spec(spec)
exec(compile(DRIVER.read_bytes(), str(DRIVER), "exec"), qualification.__dict__)
SELECTED_PAIR = json.loads((ROOT / qualification.SOURCE_PAIR_PATH).read_bytes())


def ref(label):
    return {"id": "a-" + label, "uri": "hia://artifacts/" + label, "sha256": "1" * 64}


def fixture():
    # A boundary fixture, not a Core program or a claimed native observation.
    return {"name": "repeated", "entry": "actual_export", "core_sha256": "2" * 64,
            "cases": [{}, {"expected": {"values": [37]}}]}


def scene():
    return {"slot": "scalar-mcp-repeated",
            "context_result": {"context": {"id": "ctx-original", "sha256": "3" * 64}},
            "built": {"native_artifact": ref("original")}}


def pins():
    return {name + "_sha256": "4" * 64 for name in ("worker", "backend", "catalog")}


def held():
    return {"id": "lease-" + "5" * 32, "slot": "scalar-mcp-repeated",
            "generation": "1", "artifact": ref("original")}


def request(action="acquire"):
    return qualification.consumer_request(fixture(), scene(), pins(), action,
                                         None if action == "acquire" else held())


def arguments():
    return qualification.consumer_start_arguments(request(),
        config={"hia_worker": {"state_root": "/private/worker-state", "artifact_roots": ["/evidence/inputs"]}},
        runtime_source=Path("/source/runtime"), hepta=Path("/source/Hepta"),
        sources={"runtime": {"commit": "a" * 40}, "hepta": {"commit": "b" * 40}},
        private=Path("/private"))


def owner(args):
    # Tests only the identity predicate. Never passed to a real qualification.
    return {"id": "job-original", "host": "loopback", "execution_mode": "operator",
            "executable": args["executable"], "args": args["args"], "cwd": args["cwd"],
            "env_keys": [], "idempotency_key": args["idempotency_key"],
            "request_digest": qualification.request_digest(args)}


class WireControls(unittest.TestCase):
    def test_duplicate_json_is_not_an_original(self):
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            qualification.decode_json('{"complete":false,"complete":true}')

    def test_nonfinite_json_is_rejected_in_both_directions(self):
        for text in ("NaN", "Infinity", "-Infinity"):
            with self.subTest(text=text), self.assertRaisesRegex(RuntimeError, "nonfinite"):
                qualification.decode_json(text)
        with self.assertRaises(ValueError):
            qualification.encoded({"value": float("nan")})

    def test_canonical_unicode_and_newlines_are_data(self):
        value = {"value": "入口\nliteral", "number": 7}
        self.assertEqual(qualification.decode_json(qualification.encoded(value)), value)

    def test_query_inventory_cannot_omit_or_rename_an_obligation(self):
        # Inventory validation precedes any artifact read; no transport stub is needed.
        with self.assertRaisesRegex(RuntimeError, "inventory"):
            qualification.retain_queries(None, [], ["one.smt2"], "proof")
        with self.assertRaisesRegex(RuntimeError, "inventory"):
            qualification.retain_queries(None, [{"name": "other.smt2"}], ["one.smt2"], "proof")


class ConfigurationControls(unittest.TestCase):
    def test_worker_uses_original_explicit_selector_and_launcher(self):
        self.assertEqual(qualification.installation_command("/python"), [
            "/python", "-B", "-E", "-s", "-m", "hepta.hia_agent_worker",
            "--scalar-call-execution-profile", "scalar-call-loaded-execution-v1", "--installation-manifest"])

    def test_operator_configuration_is_exclusive_and_keeps_limits(self):
        config = qualification.runtime_configuration(
            hepta=Path("/Hepta"), runtime_source=Path("/runtime"), output=Path("/output"),
            private=Path("/private"), inputs=Path("/output/inputs"), target="user@localhost:2222",
            pins=pins(), python="/python/bin/python")
        self.assertEqual(config["hosts"]["loopback"]["execution_mode"], "operator")
        self.assertTrue(config["hosts"]["loopback"]["allow_execute"])
        self.assertFalse(config["hosts"]["loopback"]["allow_detached_fallback"])
        worker = config["hia_worker"]
        self.assertEqual(worker[qualification.FIELD], qualification.PROFILE)
        self.assertEqual(worker["timeout_seconds"], 120)
        self.assertEqual(worker["memory_max_bytes"], 1073741824)
        self.assertFalse(any(key.startswith(("selfhost_", "worker_release_", "native_helpers_",
                                            "hosted_scalar_", "typed_scalar_workspace_", "complete_pipeline_source_"))
                             for key in worker))
        self.assertEqual((qualification.CONTEXT_WALL_MS, qualification.NATIVE_WALL_MS,
                          qualification.CHILD_MEMORY_BYTES), (600000, 10000, 536870912))

    def test_no_case_or_relaxed_limit_cli_can_select_a_partial_pass(self):
        parser = qualification.argument_parser()
        common = ["--runtime", "/binary", "--runtime-source", "/source/runtime",
            "--hepta", "/source/Hepta", "--output", "/output", "--expected-runtime-source", "a" * 40,
            "--expected-hepta-source", SELECTED_PAIR["hepta_source_sha"], "--expected-runtime-binary-sha256", "b" * 64]
        for extra in (["--case", "repeated"], ["--timeout-seconds", "600"], ["--validate", "false"]):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(common + extra)
        self.assertEqual(qualification.CASES, ("repeated", "depth4"))


class SourcePairManifestControls(unittest.TestCase):
    def test_same_manifest_drives_source_and_catalog_without_qualification(self):
        selected = qualification.decode_source_pair(json.dumps(SELECTED_PAIR), SELECTED_PAIR["hepta_source_sha"])
        self.assertEqual(selected, SELECTED_PAIR)
        self.assertIs(selected["production_activated"], False)

    def test_wrong_schema_scope_or_ambiguous_identity_is_refused(self):
        for key, value in (("schema", "other"), ("hepta_repository", "other/repo"),
                           ("production_activated", True), ("production_activated", 0),
                           ("tool_count", True), ("tool_count", 11), ("catalog_bytes", True),
                           ("catalog_bytes", 0), ("hepta_source_sha", "main"),
                           ("catalog_sha256", "f" * 63)):
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                qualification.decode_source_pair(json.dumps({**SELECTED_PAIR, key: value}))
        for raw in (b'{"hepta_source_sha":"a","hepta_source_sha":"b"}', b'{"value":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(RuntimeError):
                qualification.decode_source_pair(raw)

    def test_catalog_validation_uses_the_admitted_pair_hash_and_length(self):
        with tempfile.TemporaryDirectory(prefix="hia-scalar-catalog-") as directory:
            root = Path(directory)
            hepta = root / "hepta"
            runtime = root / "runtime"
            (hepta / "docs").mkdir(parents=True)
            (runtime / "src/mcp").mkdir(parents=True)
            raw = (ROOT / "src/mcp/hia_tool_catalog.json").read_bytes()
            (hepta / "docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json").write_bytes(raw)
            (runtime / "src/mcp/hia_tool_catalog.json").write_bytes(raw)
            observed = {**pins(), "catalog_sha256": SELECTED_PAIR["catalog_sha256"]}
            qualification.validate_pins(observed, hepta, runtime, SELECTED_PAIR)
            for key, value in (("catalog_sha256", "0" * 64),
                               ("catalog_bytes", SELECTED_PAIR["catalog_bytes"] + 1)):
                with self.subTest(key=key), self.assertRaises(RuntimeError):
                    qualification.validate_pins(observed, hepta, runtime, {**SELECTED_PAIR, key: value})
            (runtime / "src/mcp/hia_tool_catalog.json").write_bytes(raw + b"\n")
            with self.assertRaises(RuntimeError):
                qualification.validate_pins(observed, hepta, runtime, SELECTED_PAIR)


class CheckedReleaseBindingControls(unittest.TestCase):
    """Retention predicates only; these fixtures do not simulate MCP execution."""
    def binding(self):
        profile = {"id": "hia-checked-release-v1", "sha256": "1" * 64}
        profiles = {key: {"id": key, "sha256": "2" * 64}
                    for key in ("backend", "compiler", "target", "validation", "validation_scalar_calls")}
        profiles["checked_release"] = profile
        resources = {"checked_release": ref("release-profile"),
                     "checked_release_objective": ref("release-objective")}
        manifest = {"profiles": profiles, "resources": resources,
                    "profile_manifests": {"checked_release": resources["checked_release"]}}
        claims = ["core_admission", "behavior_equivalence", "lowering_refinement"]
        description = {"schema": "hepta.hia.agent.checked-release.v1", "profile": profile["id"],
            "available": True, "installation": pins(), "execution_profile": qualification.PROFILE,
            "backend_profile": profiles["backend"], "core_validation_profile": profiles["validation"],
            "native_validation_profile": profiles["validation_scalar_calls"], "required_claims": claims,
            "claims": {"execution_authority_granted": False, "absolute_safety_proved": False,
                       "whole_language_soundness_proved": False},
            "selection": {"tool": "hia_context", "argument": "objective", "resource": "checked_release_objective"}}
        objective = {"schema": "hepta.hia.agent.objective.v1", "required_claims": claims}
        arguments = {"objective": resources["checked_release_objective"],
            "compiler_profile": profiles["compiler"], "target_profile": profiles["target"],
            "baseline_program": ref("baseline"), "workload": ref("workload"),
            "budget": {"max_total_wall_ms": qualification.CONTEXT_WALL_MS}}
        context = {**deepcopy(arguments), "acceptance_profile": profile, "installation": pins(),
            "catalog_sha256": pins()["catalog_sha256"], "context_is_execution_authority": False}
        result = {"context": {"id": "context", "sha256": "1" * 64}, "manifest": ref("context"),
                  "context_is_execution_authority": False}
        return [manifest, description, objective, context, result, arguments, pins()]

    def test_issued_profile_objective_context_binding_is_complete(self):
        qualification.validate_checked_release_binding(*self.binding())

    def test_unavailable_or_weakened_profile_cannot_count_as_release_selection(self):
        for field, value in (("available", False), ("execution_profile", None),
                             ("required_claims", ["core_admission"]), ("native_validation_profile", None)):
            values = self.binding()
            values[1][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "finite proof profile"):
                qualification.validate_checked_release_binding(*values)
        for field in ("execution_authority_granted", "absolute_safety_proved", "whole_language_soundness_proved"):
            values = self.binding()
            values[1]["claims"][field] = True
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "overstated authority"):
                qualification.validate_checked_release_binding(*values)

    def test_context_cannot_replace_the_issued_objective_or_budget(self):
        for field, value in (("objective", ref("reuploaded-objective")), ("acceptance_profile", None),
                             ("budget", {"max_total_wall_ms": qualification.CONTEXT_WALL_MS + 1}),
                             ("context_is_execution_authority", True)):
            values = self.binding()
            values[3][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "original budget"):
                qualification.validate_checked_release_binding(*values)
        values = self.binding()
        values[2]["required_claims"] = ["core_admission"]
        with self.assertRaisesRegex(RuntimeError, "original budget"):
            qualification.validate_checked_release_binding(*values)

    def test_additional_context_owner_retention_does_not_replace_original_cases(self):
        report = {"cases": [{"original_workers": [{"owner": {"id": "case-owner"},
            "capture": {"status": "COMPLETE"}}]}], "checked_release_context": {
                "original_workers": [{"owner": {"id": "release-owner"}, "capture": {"status": "COMPLETE"}},
                    {"owner": {"id": "partial-owner"}, "capture": {"status": "BOUNDED_PREFIX"}}]}}
        self.assertEqual(qualification.retained_owner_ids(report), {"case-owner", "release-owner"})


class CheckedReleaseExecutionRetentionControls(unittest.TestCase):
    """Input-validation controls only; no tool, solver or native execution."""
    def binding(self):
        value = {"receipts": [ref("core"), ref("behavior"), ref("machine")],
            "baseline_build": {"native_artifact": ref("baseline-image")},
            "built": {"native_artifact": ref("candidate-image"), "build_receipt": ref("candidate-build")},
            "evaluated": {"evaluation_receipt": ref("evaluation")}, "required_claim_refusals": []}
        claims = ("core_admission", "behavior_equivalence", "lowering_refinement")
        for index, claim in enumerate(claims):
            for tool in ("hia_evaluate", "hia_adopt"):
                arguments = {"request_key": tool + "/" + claim,
                    "candidate_artifact": value["built"]["native_artifact"],
                    "verification_receipts": value["receipts"][:index] + value["receipts"][index + 1:]}
                if tool == "hia_evaluate":
                    arguments.update(baseline_artifact=value["baseline_build"]["native_artifact"],
                                     build_receipt=value["built"]["build_receipt"])
                else:
                    arguments.update(target_slot="scalar-checked-release-missing-" + claim,
                        expected_current={"generation": "0", "epoch": "0"},
                        evaluation_receipt=value["evaluated"]["evaluation_receipt"])
                value["required_claim_refusals"].append({"claim": claim, "tool": tool,
                    "arguments": arguments, "response": {"status": "rejected",
                        "error": {"code": "E_HIA_CLAIM_REQUIRED", "message": "missing " + claim}}})
        return value

    def test_all_three_omissions_are_required_at_both_boundaries(self):
        value = self.binding()
        qualification.validate_checked_release_omissions(value)
        for index in range(6):
            changed = deepcopy(value)
            changed["required_claim_refusals"].pop(index)
            with self.subTest(index=index), self.assertRaisesRegex(RuntimeError, "required claim or business boundary"):
                qualification.validate_checked_release_omissions(changed)
        changed = self.binding()
        changed["required_claim_refusals"].reverse()
        with self.assertRaisesRegex(RuntimeError, "required claim or business boundary"):
            qualification.validate_checked_release_omissions(changed)

    def test_unrelated_failure_unknown_or_success_cannot_replace_a_claim_refusal(self):
        for field, value in (("status", "completed"), ("status", "unknown"),
                             ("code", "E_HIA_BUDGET"), ("message", "missing unrelated proof")):
            changed = self.binding()
            response = changed["required_claim_refusals"][0]["response"]
            (response if field == "status" else response["error"])[field] = value
            with self.subTest(field=field, value=value), self.assertRaisesRegex(RuntimeError, "candidate, proof subset or refusal"):
                qualification.validate_checked_release_omissions(changed)

    def test_omissions_cannot_substitute_a_different_candidate_or_proof_subset(self):
        for field, value in (("candidate_artifact", ref("other")), ("verification_receipts", [])):
            changed = self.binding()
            changed["required_claim_refusals"][0]["arguments"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "candidate, proof subset or refusal"):
                qualification.validate_checked_release_omissions(changed)
        for field in ("baseline_artifact", "build_receipt"):
            changed = self.binding()
            changed["required_claim_refusals"][0]["arguments"][field] = ref("other")
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "different baseline or build"):
                qualification.validate_checked_release_omissions(changed)

    def test_adoption_refusals_retain_the_original_slot_evaluation_and_version(self):
        for field, value in (("evaluation_receipt", ref("other")), ("target_slot", "other-slot"),
                             ("expected_current", {"generation": "1", "epoch": "1"})):
            changed = self.binding()
            changed["required_claim_refusals"][1]["arguments"][field] = value
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "adoption boundary"):
                qualification.validate_checked_release_omissions(changed)
        changed = self.binding()
        changed["required_claim_refusals"][1]["arguments"]["request_key"] = (
            changed["required_claim_refusals"][0]["arguments"]["request_key"])
        with self.assertRaisesRegex(RuntimeError, "six distinct original requests"):
            qualification.validate_checked_release_omissions(changed)

    def test_release_execution_owners_join_the_original_failure_reconciliation(self):
        report = {"cases": [], "checked_release_context": {"original_workers": [
            {"owner": {"id": "context-original"}, "capture": {"status": "COMPLETE"}}]},
            "checked_release_execution": {"original_workers": [
                {"owner": {"id": "release-original"}, "capture": {"status": "COMPLETE"}},
                {"owner": {"id": "release-partial"}, "capture": {"status": "BOUNDED_PREFIX"}}]}}
        self.assertEqual(qualification.retained_owner_ids(report), {"context-original", "release-original"})


class CoreEquivalenceRetentionControls(unittest.TestCase):
    """Identity and byte predicates only; no synthetic evidence qualifies MCP."""
    def binding(self):
        baseline, candidate = ref("baseline"), {**ref("candidate"), "sha256": "2" * 64}
        context = {"id": "context", "sha256": "3" * 64}
        profile = {"id": "validation", "sha256": "4" * 64}
        target = {"id": "target", "sha256": "5" * 64}
        bindings = {"baseline": baseline, "candidate": candidate, "context": context,
                    "profile": profile, "target_profile": target, "pins": pins()}
        check = {"claim": "behavior_equivalence", "status": "proved",
            "subject": {"kind": "core", "candidate": candidate, "candidate_core_sha256": candidate["sha256"],
                "base_program": baseline, "base_core_sha256": baseline["sha256"],
                "context": context, "target_profile": target},
            "profile": profile, "validator": profile, "property": {"id": "behavior_equivalence"},
            "checker": {"method": qualification.CORE_EQ_METHOD, "name": qualification.CORE_EQ_CHECKER,
                        "installation": pins()},
            "global_safety_proved": False, "execution_authority_granted": False}
        result = {"candidate": candidate, "subject": {"kind": "core"}, "checks": [check], "adopted": False}
        receipt = {"schema": "hepta.hia.agent.verification.v1", "installation": pins(),
            "context": context, "candidate": candidate, "candidate_core_sha256": candidate["sha256"],
            "base_program": baseline, "base_core_sha256": baseline["sha256"],
            "validation_profile": profile, "subject": {"kind": "core"}, "checks": deepcopy([check])}
        # No evidence/assumptions or solver facts: this cannot pass the real retainer.
        return result, receipt, bindings

    def queries(self):
        rows = []
        for index, (name, expected) in enumerate(qualification.CORE_EQ_OBLIGATIONS):
            text = f"; retention-boundary bytes {index}\n; preserve this newline\n"
            raw = text.encode("utf-8")
            rows.append({"name": name, "expected": expected, "result": expected,
                "query_file": f"{index:02d}-{name}.smt2", "query_bytes": len(raw),
                "query_sha256": qualification.digest(raw), "smt2": text})
        return {"queries": rows}

    def test_each_actual_program_reference_and_core_digest_is_bound(self):
        result, receipt, bindings = self.binding()
        qualification.validate_core_equivalence_binding(result, receipt, **bindings)
        for field in ("baseline", "candidate"):
            changed = deepcopy(bindings)
            changed[field]["sha256"] = "9" * 64
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "baseline, candidate"):
                qualification.validate_core_equivalence_binding(result, receipt, **changed)
        for field in ("base_program", "base_core_sha256", "candidate", "candidate_core_sha256"):
            changed = deepcopy(receipt)
            changed[field] = None
            with self.subTest(field=field), self.assertRaisesRegex(RuntimeError, "baseline, candidate"):
                qualification.validate_core_equivalence_binding(result, changed, **bindings)
        changed = deepcopy(result)
        changed["checks"][0]["checker"]["method"] = "canonical_core_identity"
        with self.assertRaisesRegex(RuntimeError, "baseline, candidate"):
            qualification.validate_core_equivalence_binding(changed, receipt, **bindings)

    def test_all_three_inline_originals_are_saved_without_reencoding(self):
        evidence = self.queries()
        with tempfile.TemporaryDirectory(prefix="hia-core-equivalence-bytes-") as name:
            directory = Path(name)
            retained = qualification.retain_core_equivalence_queries(evidence, directory)
            self.assertEqual(len(retained), 3)
            for row, record in zip(evidence["queries"], retained):
                raw = (directory / record["path"]).read_bytes()
                self.assertEqual(raw, row["smt2"].encode("utf-8"))
                self.assertEqual(record["sha256"], qualification.digest(raw))
            with self.assertRaises(FileExistsError):
                qualification.retain_core_equivalence_queries(evidence, directory)

    def test_modified_raw_query_order_or_coverage_is_refused(self):
        variants = []
        changed = self.queries()
        changed["queries"][0]["smt2"] += "\n"
        variants.append(changed)
        changed = self.queries()
        changed["queries"].reverse()
        variants.append(changed)
        changed = self.queries()
        changed["queries"].pop()
        variants.append(changed)
        for index, evidence in enumerate(variants):
            with self.subTest(index=index), self.assertRaises(RuntimeError):
                qualification.core_equivalence_query_bytes(evidence)

    def test_retained_business_owner_binds_original_key_and_exact_raw_bytes(self):
        original = {"tool": "hia_verify", "arguments": {"request_key": "original-core-equivalence"}}
        record = {"id": "job-original", "host": "loopback", "request_digest": "a" * 64,
            "idempotency_key": "hia-agent-" + qualification.digest(qualification.encoded({
                "tool": original["tool"], "key": original["arguments"]["request_key"]}))}
        raw = qualification.encoded(record)
        sha = qualification.validate_business_owner_bytes(raw, record, original)
        self.assertEqual(sha, qualification.digest(raw))
        with self.assertRaisesRegex(RuntimeError, "bytes changed"):
            qualification.validate_business_owner_bytes(raw + b"\n", record, original, expected_sha256=sha)
        changed = {**record, "id": "job-other"}
        with self.assertRaisesRegex(RuntimeError, "identity or request key"):
            qualification.validate_business_owner_bytes(qualification.encoded(changed), record, original)
        for changed in ({"tool": "hia_candidate", "arguments": original["arguments"]},
                        {"tool": "hia_verify", "arguments": {"request_key": "replacement"}}):
            with self.subTest(original=changed), self.assertRaisesRegex(RuntimeError, "identity or request key"):
                qualification.validate_business_owner_bytes(raw, record, changed)


class ConsumerBoundaryControls(unittest.TestCase):
    def test_all_four_actions_bind_one_original_generation(self):
        for action in qualification.CONSUMER_ACTIONS:
            with self.subTest(action=action):
                qualification.validate_consumer_request(request(action), fixture())

    def test_wrong_export_context_slot_or_case_cannot_change_invocation(self):
        for key, value in (("function", "identity"), ("slot", "other-slot"), ("case", "depth4"),
                           ("core_sha256", "0" * 64), ("arguments", [36]), ("expected_values", [38]),
                           ("current", {"generation": "2", "epoch": "1"}),
                           ("execution_profile", "selfhost-scalar-shared-execution-v1")):
            changed = request()
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                qualification.validate_consumer_request(changed, fixture())

    def test_extra_request_fields_are_refused(self):
        changed = request()
        changed["skip_checks"] = True
        with self.assertRaisesRegex(RuntimeError, "schema"):
            qualification.validate_consumer_request(changed, fixture())

    def test_acquire_and_retained_actions_are_not_interchangeable(self):
        for action, lease in (("acquire", held()), ("invoke", None), ("release", None), ("released-invoke", None)):
            with self.subTest(action=action), self.assertRaises(RuntimeError):
                qualification.consumer_request(fixture(), scene(), pins(), action, lease)

    def test_lease_cannot_change_after_acquisition(self):
        for key, value in (("generation", "2"), ("slot", "other-slot"), ("artifact", ref("other"))):
            changed = request("invoke")
            changed["lease"][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                qualification.validate_consumer_request(changed, fixture())

    def test_real_command_has_original_source_pins_and_supervisor_limits(self):
        args = arguments()
        self.assertEqual(args["args"][:4], ["-I", "-B", "/source/runtime/" + qualification.DRIVER, "--consumer"])
        self.assertEqual(args["env"], {})
        self.assertEqual((args["timeout_seconds"], args["memory_max_bytes"], args["cpu_quota_percent"], args["nice"]),
                         (120, 1073741824, 100, 0))
        self.assertEqual(args["idempotency_key"], "scalar-mcp/repeated/lease-acquire")
        self.assertEqual(qualification.decode_json(args["stdin"]), request())
        self.assertIn("a" * 40, args["args"])
        self.assertIn("b" * 40, args["args"])

    def test_entire_request_binding_controls_the_durable_owner(self):
        original = arguments()
        record = owner(original)
        qualification.validate_consumer_owner(record, original)
        changes = {"args": original["args"] + ["changed"], "cpu_quota_percent": 101, "cwd": "/other",
            "env": {"CHANGED": "1"}, "executable": "/other/python", "host": "other",
            "memory_max_bytes": 1073741825, "nice": 1, "stdin": original["stdin"] + " ",
            "timeout_seconds": 121, "idempotency_key": original["idempotency_key"] + "/new"}
        for key, value in changes.items():
            changed = deepcopy(original)
            changed[key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                qualification.validate_consumer_owner(record, changed)

    def test_omitted_optional_process_fields_do_not_change_digest_semantics(self):
        args = arguments()
        for key in ("env", "cwd", "stdin", "nice"):
            changed = deepcopy(args)
            del changed[key]
            with self.subTest(key=key), self.assertRaisesRegex(RuntimeError, "fields"):
                qualification.request_digest(changed)

    def test_terminal_success_requires_exact_integer_zero_and_publication(self):
        positive = {"job_id": "job-original", "state": "succeeded", "exit_code": 0,
                    "terminal_publication_confirmed": True}
        qualification.validate_terminal(positive, "job-original")
        for key, value in (("job_id", "other"), ("state", "launch_unknown"),
                           ("exit_code", False), ("exit_code", 1), ("terminal_publication_confirmed", False)):
            changed = {**positive, key: value}
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                qualification.validate_terminal(changed, "job-original")

    def test_snapshot_retains_context_and_lease_count(self):
        positive = {"target_slot": "scalar-mcp-repeated", "current": {"generation": "1", "epoch": "1"},
            "active_artifact": ref("original"), "context": "ctx-original", "in_flight_leases": 1,
            "snapshot_is_adoption_authority": False}
        qualification.validate_snapshot(positive, request("invoke"), 1)
        for key, value in (("context", "ctx-other"), ("in_flight_leases", 0),
                           ("in_flight_leases", True), ("snapshot_is_adoption_authority", True)):
            with self.subTest(key=key, value=value), self.assertRaises(RuntimeError):
                qualification.validate_snapshot({**positive, key: value}, request("invoke"), 1)

    def test_unknown_or_budget_error_cannot_stand_in_for_released_lease_refusal(self):
        positive = {"rejected": "E_HIA_LEASE", "phase": "admission", "message": "lease is released, unknown or modified"}
        qualification.validate_consumer_result(positive, request("released-invoke"))
        for key, value in (("rejected", "E_HIA_BUDGET"), ("phase", "execution"),
                           ("message", "unknown deadline")):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                qualification.validate_consumer_result({**positive, key: value}, request("released-invoke"))

    def test_returned_values_without_original_receipt_and_profile_are_insufficient(self):
        positive = {"status": "returned", "values": [37], "termination_confirmed": True,
            "generation": "1", "artifact": ref("original"), "execution_receipt": ref("lease-execution"),
            qualification.FIELD: qualification.PROFILE}
        qualification.validate_consumer_result(positive, request("invoke"))
        for key in ("execution_receipt", qualification.FIELD, "termination_confirmed"):
            changed = deepcopy(positive)
            del changed[key]
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                qualification.validate_consumer_result(changed, request("invoke"))

    def test_unknown_successful_owner_still_needs_complete_original_streams(self):
        report = {"cases": [{"original_workers": [
            {"owner": {"id": "complete-original"}, "capture": {"status": "COMPLETE"}},
            {"owner": {"id": "partial-original"}, "capture": {"status": "BOUNDED_PREFIX"}}],
            "consumers": {"invoke": {"owner": {"id": "consumer-original"},
                                      "capture": {"status": "COMPLETE"}}}}]}
        self.assertEqual(qualification.retained_owner_ids(report), {"complete-original", "consumer-original"})
        self.assertNotIn("succeeded-but-RPC-lost", qualification.retained_owner_ids(report))


class SourceAdmissionControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="hia-scalar-mcp-source-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        for name in (qualification.DRIVER, qualification.SUPPORT, qualification.COMMON,
                     qualification.SOURCE_PAIR_PATH):
            source = ROOT / name
            self.assertTrue(source.is_file(), "control requires the existing real support source: " + name)
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "tests", "config"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=HIA source controls",
                        "-c", "user.email=source-controls@invalid.example", "commit", "-qm", "source fixture"], check=True)
        self.head = subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()
        path = self.root / qualification.DRIVER
        spec = importlib.util.spec_from_file_location("scalar_mcp_real_source_control", path)
        self.module = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), self.module.__dict__)

    def test_exact_driver_and_two_real_helpers_are_admitted(self):
        support, common, identities, pair = self.module.load_reviewed_support(self.root, self.head)
        self.assertEqual(set(identities), {qualification.DRIVER, qualification.SUPPORT, qualification.COMMON, qualification.SOURCE_PAIR_PATH})
        self.assertEqual(pair, SELECTED_PAIR)
        self.assertEqual(identities[qualification.SOURCE_PAIR_PATH],
                         qualification.digest((self.root / qualification.SOURCE_PAIR_PATH).read_bytes()))
        self.assertTrue(callable(support.retain_selected_worker_report))
        self.assertTrue(callable(common.ToolReadback))

    def test_assume_unchanged_current_pair_bytes_are_rejected_before_helper_import(self):
        path = self.root / qualification.SOURCE_PAIR_PATH
        subprocess.run(["git", "-C", str(self.root), "update-index", "--assume-unchanged",
                        qualification.SOURCE_PAIR_PATH], check=True)
        value = json.loads(path.read_bytes())
        value["qualification"] = "locally changed current declaration"
        path.write_text(json.dumps(value))
        self.assertEqual(subprocess.check_output(
            ["git", "-C", str(self.root), "status", "--porcelain"]), b"")
        driver = self.root / qualification.DRIVER
        selected = importlib.util.module_from_spec(
            importlib.util.spec_from_file_location("scalar_reopened_pair_bytes_control", driver))
        exec(compile(driver.read_bytes(), str(driver), "exec"), selected.__dict__)
        with patch.object(selected.importlib.util, "module_from_spec",
                          wraps=selected.importlib.util.module_from_spec) as imported:
            with self.assertRaisesRegex(RuntimeError, "qualification source differs from Git: config/hia-source-pair.json"):
                selected.load_reviewed_support(self.root, self.head)
            imported.assert_not_called()

    def test_assume_unchanged_current_pair_mode_is_rejected_before_helper_import(self):
        path = self.root / qualification.SOURCE_PAIR_PATH
        subprocess.run(["git", "-C", str(self.root), "update-index", "--assume-unchanged",
                        qualification.SOURCE_PAIR_PATH], check=True)
        path.chmod(0o755)
        self.assertEqual(subprocess.check_output(
            ["git", "-C", str(self.root), "status", "--porcelain"]), b"")
        with patch.object(self.module.importlib.util, "module_from_spec",
                          wraps=self.module.importlib.util.module_from_spec) as imported:
            with self.assertRaisesRegex(RuntimeError, "qualification source differs from Git: config/hia-source-pair.json"):
                self.module.load_reviewed_support(self.root, self.head)
            imported.assert_not_called()

    def test_changed_helper_is_refused_before_import(self):
        path = self.root / qualification.SUPPORT
        path.write_bytes(path.read_bytes() + b"\n# changed source\n")
        with self.assertRaisesRegex(RuntimeError, "differs from Git"):
            self.module.load_reviewed_support(self.root, self.head)

    def test_manifest_edit_or_symlink_is_refused_before_loading_support(self):
        path = self.root / qualification.SOURCE_PAIR_PATH
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        with self.assertRaisesRegex(RuntimeError, "differs from Git"):
            self.module.load_reviewed_support(self.root, self.head)
        path.unlink()
        target = self.root / "original-pair.json"
        target.write_bytes(original)
        path.symlink_to(target)
        with self.assertRaisesRegex(RuntimeError, "canonical nonsymlink file|ordinary file"):
            self.module.load_reviewed_support(self.root, self.head)

    def test_caller_cannot_select_another_hepta_commit(self):
        _, _, _, pair = self.module.load_reviewed_support(self.root, self.head,
            expected_hepta_source=SELECTED_PAIR["hepta_source_sha"])
        self.assertEqual(pair, SELECTED_PAIR)
        for selected in ("0" * 40, "main", ""):
            with self.subTest(selected=selected), self.assertRaisesRegex(RuntimeError, "exact paired Hepta"):
                self.module.load_reviewed_support(self.root, self.head, expected_hepta_source=selected)

    def test_wrong_commit_is_refused(self):
        with self.assertRaisesRegex(RuntimeError, "frozen commit"):
            self.module.load_reviewed_support(self.root, "0" * 40)

    def child_commit(self):
        (self.root / "additional.txt").write_text("independent source descendant\n")
        subprocess.run(["git", "-C", str(self.root), "add", "additional.txt"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=HIA source controls",
                        "-c", "user.email=source-controls@invalid.example", "commit", "-qm", "child fixture"], check=True)
        return subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()

    def test_locally_present_product_ancestry_is_required(self):
        child = self.child_commit()
        observed = self.module.require_product_ancestry(self.root, child, base=self.head)
        self.assertEqual(observed, {"base": self.head, "selected": child, "ancestry_observed": True})

    def test_depth_one_checkout_does_not_guess_missing_product_ancestry(self):
        child = self.child_commit()
        with tempfile.TemporaryDirectory(prefix="hia-scalar-mcp-shallow-") as directory:
            shallow = Path(directory) / "checkout"
            subprocess.run(["git", "clone", "-q", "--depth", "1", self.root.as_uri(), str(shallow)], check=True)
            with self.assertRaisesRegex(RuntimeError, "depth-one checkout"):
                self.module.require_product_ancestry(shallow, child, base=self.head)

    def test_helper_symlink_is_refused(self):
        path = self.root / qualification.COMMON
        original = self.root / "original"
        path.rename(original)
        path.symlink_to(original)
        with self.assertRaisesRegex(RuntimeError, "ordinary file"):
            self.module.load_reviewed_support(self.root, self.head)

    def test_inherited_even_empty_producer_manifest_is_preserved_as_a_refusal(self):
        _, common, _, _ = self.module.load_reviewed_support(self.root, self.head)
        with self.assertRaisesRegex(RuntimeError, "manifest"):
            common.preserved_environment({"PATH": "/usr/bin", "HEPTA_HIA_NATIVE_HELPERS_MANIFEST": ""})


    def workspace_arguments(self, **changes):
        values = dict(environment_profile=qualification.PRIVATE_LOCAL_ENVIRONMENT,
            allow_disposable_sshd=False, existing_dev_root=None, existing_dev_ssh_target=None,
            allow_private_local_sshd=True, private_local_root=self.root)
        values.update(changes)
        return SimpleNamespace(**values)

    def test_private_environment_is_explicit_and_keeps_the_original_cli_default(self):
        parser = self.module.argument_parser()
        common_args = ["--runtime", "/binary", "--runtime-source", "/source/runtime",
            "--hepta", "/source/Hepta", "--output", "/output", "--expected-runtime-source", "a" * 40,
            "--expected-hepta-source", SELECTED_PAIR["hepta_source_sha"], "--expected-runtime-binary-sha256", "b" * 64]
        original = parser.parse_args(common_args)
        self.assertEqual(original.environment_profile, qualification.GITHUB_ENVIRONMENT)
        self.assertFalse(original.allow_private_local_sshd)
        self.assertIsNone(original.private_local_root)
        selected = parser.parse_args(common_args + ["--environment-profile", qualification.PRIVATE_LOCAL_ENVIRONMENT,
            "--allow-private-local-sshd", "--private-local-root", str(self.root)])
        self.assertTrue(selected.allow_private_local_sshd)
        self.assertEqual(selected.private_local_root, self.root)
        support, common, _, _ = self.module.load_reviewed_support(self.root, self.head)
        selected.allow_private_local_sshd = False
        with self.assertRaisesRegex(RuntimeError, "explicit profile and authorization"):
            self.module.environment_workspace(selected, {}, support, common)

    def test_private_fields_cannot_change_either_existing_environment(self):
        support, common, _, _ = self.module.load_reviewed_support(self.root, self.head)
        for profile in (qualification.GITHUB_ENVIRONMENT, qualification.EXISTING_DEV_ENVIRONMENT):
            for flag, root in ((True, None), (False, self.root), (True, self.root)):
                args = self.workspace_arguments(environment_profile=profile,
                    allow_private_local_sshd=flag, private_local_root=root)
                with self.subTest(profile=profile, flag=flag, root=root), self.assertRaisesRegex(
                        RuntimeError, "private local fields require"):
                    self.module.environment_workspace(args, {}, support, common)
        args = self.workspace_arguments(environment_profile=qualification.GITHUB_ENVIRONMENT,
            allow_private_local_sshd=False, private_local_root=None, allow_disposable_sshd=True)
        environment = {"GITHUB_ACTIONS": "true", "RUNNER_ENVIRONMENT": "github-hosted",
                       "RUNNER_TEMP": str(self.root)}
        self.assertEqual(self.module.environment_workspace(args, environment, support, common), self.root)

    def test_private_environment_refuses_mixed_authority_and_inherited_selectors(self):
        support, common, _, _ = self.module.load_reviewed_support(self.root, self.head)
        for changes in ({"allow_disposable_sshd": True}, {"existing_dev_root": self.root},
                        {"existing_dev_ssh_target": "ssh://user@127.0.0.1:22"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "other SSH selections"):
                self.module.environment_workspace(self.workspace_arguments(**changes), {}, support, common)
        for name in ("HEPTA_HIA_NATIVE_HELPERS_MANIFEST", "HIA_TRANSPORT_CONFIGURATION"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "inherited producer overrides"):
                self.module.environment_workspace(self.workspace_arguments(), {name: ""}, support, common)
        self.assertFalse((self.root / "ssh").exists())

    def test_private_workspace_retains_actual_owner_mode_and_canonical_path_checks(self):
        support, common, _, _ = self.module.load_reviewed_support(self.root, self.head)
        directory = self.root / "private-workspace"
        directory.mkdir(mode=0o700)
        args = self.workspace_arguments(private_local_root=directory)
        if os.getuid() == 0:
            with self.assertRaisesRegex(RuntimeError, "non-root user"):
                self.module.environment_workspace(args, {}, support, common)
        else:
            self.assertEqual(self.module.environment_workspace(args, {}, support, common), directory)
        alias = self.root / "workspace-alias"
        alias.symlink_to(directory, target_is_directory=True)
        ordinary = self.root / "ordinary-file"
        ordinary.write_bytes(b"workspace control\n")
        for path in (alias, ordinary, Path("relative-workspace")):
            with self.subTest(path=path), self.assertRaisesRegex(RuntimeError, "canonical directory"):
                self.module.environment_workspace(self.workspace_arguments(private_local_root=path),
                                                  {}, support, common)
        directory.chmod(0o722)
        with self.assertRaisesRegex(RuntimeError, "without other writers"):
            self.module.environment_workspace(args, {}, support, common)


class SourceFlowControls(unittest.TestCase):
    def test_controller_has_no_direct_service_business_path(self):
        tree = ast.parse(DRIVER.read_bytes())
        locations = []
        for function in [node for node in tree.body if isinstance(node, ast.FunctionDef)]:
            for node in ast.walk(function):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "HIAAgentService":
                    locations.append(function.name)
        self.assertEqual(locations, ["consumer_main"])
        self.assertNotIn("validate=False", DRIVER.read_text())

    def test_completed_budgets_cannot_be_claimed_before_real_qualification(self):
        text = DRIVER.read_text()
        self.assertIn('"runtime_mcp_qualified": False', text)
        self.assertIn('report["runtime_mcp_qualified"] = report["status"] == "PASS"', text)
        self.assertIn('report["status"] = "HOLD"', text)
        self.assertIn('for name in CASES:', text)



class ProductAncestryEvidenceControls(unittest.TestCase):
    """Actual raw Git objects and normal local repositories; no product execution."""

    @staticmethod
    def raw_commit(parents=(), message="source fixture", tree="1" * 40):
        raw = ("tree " + tree + "\n" + "".join("parent " + parent + "\n" for parent in parents)
               + "author Source Control <control@invalid.example> 1700000000 +0000\n"
               + "committer Source Control <control@invalid.example> 1700000000 +0000\n\n"
               + message + "\n").encode()
        return qualification.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest(), raw

    @staticmethod
    def row(oid, raw):
        return {"oid": oid, "bytes": len(raw), "sha256": qualification.digest(raw),
                "raw_commit_base64": base64.b64encode(raw).decode("ascii")}

    def evidence(self):
        base, base_raw = self.raw_commit(message="fixed product base")
        anchor, anchor_raw = self.raw_commit([base], "real source parent")
        head, head_raw = self.raw_commit([anchor], "tracked witness child")
        value = {"schema": qualification.PRODUCT_ANCESTRY_SCHEMA, "anchor_commit": anchor,
                 "required_ancestor": base,
                 "commits": [self.row(anchor, anchor_raw), self.row(base, base_raw)]}
        return value, head, head_raw, base

    def decode(self, value=None, *, raw=None, head=None, head_raw=None, base=None, deadline=None):
        original, actual_head, actual_raw, actual_base = self.evidence()
        return qualification.decode_product_ancestry(
            qualification.encoded(original if value is None else value) if raw is None else raw,
            expected=actual_head if head is None else head,
            head_raw=actual_raw if head_raw is None else head_raw,
            base=actual_base if base is None else base,
            deadline=qualification.time.monotonic() + 5 if deadline is None else deadline)

    def test_complete_raw_path_accepts_only_head_or_real_direct_parent(self):
        value, head, raw, base = self.evidence()
        observed = self.decode(value)
        self.assertEqual((observed["base"], observed["selected"], observed["nodes"]), (base, head, 2))
        self.assertFalse(observed["complete_git_history_claimed"])
        self.assertEqual(observed["method"], "bounded_raw_commit_parent_path")
        anchor = value["anchor_commit"]
        anchor_raw = base64.b64decode(value["commits"][0]["raw_commit_base64"])
        self.decode(value, head=anchor, head_raw=anchor_raw)
        merge, merge_raw = self.raw_commit(["2" * 40, anchor], "actual second parent")
        self.decode(value, head=merge, head_raw=merge_raw)
        unrelated, unrelated_raw = self.raw_commit(["2" * 40], "not linked")
        with self.assertRaisesRegex(RuntimeError, "not current HEAD or its direct parent"):
            self.decode(value, head=unrelated, head_raw=unrelated_raw)
        with self.assertRaisesRegex(RuntimeError, "raw bytes differ from OID"):
            self.decode(value, head="0" * 40)

    def test_closed_json_duplicate_unknown_nonfinite_and_extra_document_refuse(self):
        value, _, _, _ = self.evidence()
        for changed in ({**value, "extra": True},
                        {**value, "schema": "other"},
                        {**value, "commits": [{**value["commits"][0], "extra": True},
                                             value["commits"][1]]}):
            with self.subTest(changed=changed), self.assertRaisesRegex(RuntimeError, "closed"):
                self.decode(changed)
        raw = qualification.encoded(value)
        with self.assertRaisesRegex(RuntimeError, "duplicate"):
            self.decode(raw=raw[:-1] + b',"schema":"duplicate"}')
        with self.assertRaisesRegex(RuntimeError, "nonfinite"):
            self.decode(raw=raw.replace(b'"bytes":', b'"bytes":NaN,"unused":', 1))
        with self.assertRaisesRegex(json.JSONDecodeError, "Extra data"):
            self.decode(raw=raw + b"\n{}\n")

    def test_empty_duplicate_reordered_and_extra_nodes_refuse(self):
        value, _, _, _ = self.evidence()
        for rows, reason in (([], "node bound"),
                             ([value["commits"][0], *value["commits"]], "duplicate product ancestry"),
                             (list(reversed(value["commits"])), "endpoints"),
                             ([*value["commits"], value["commits"][0]], "duplicate product ancestry")):
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                self.decode({**value, "commits": rows})
        other, raw = self.raw_commit(message="extra unrelated row")
        with self.assertRaisesRegex(RuntimeError, "parent edge"):
            self.decode({**value, "commits": [value["commits"][0], self.row(other, raw), value["commits"][1]]})

    def test_parent_edges_and_fixed_endpoints_are_required_after_rehash(self):
        value, _, _, base = self.evidence()
        bad, bad_raw = self.raw_commit(["2" * 40], "rehashed missing edge")
        head, head_raw = self.raw_commit([bad], "actual child of mutated anchor")
        changed = {**value, "anchor_commit": bad,
                   "commits": [self.row(bad, bad_raw), value["commits"][1]]}
        with self.assertRaisesRegex(RuntimeError, "parent edge"):
            self.decode(changed, head=head, head_raw=head_raw)
        with self.assertRaisesRegex(RuntimeError, "base differs"):
            self.decode({**value, "required_ancestor": "2" * 40})
        with self.assertRaisesRegex(RuntimeError, "endpoints"):
            self.decode({**value, "anchor_commit": base})
        with self.assertRaisesRegex(RuntimeError, "invalid product ancestry anchor"):
            self.decode({**value, "anchor_commit": "A" * 40})

    def test_content_oid_and_canonical_encoding_are_independently_bound(self):
        value, _, _, _ = self.evidence()
        mutations = (("oid", "0" * 40, "raw bytes differ from OID"),
                     ("oid", "x" * 40, "invalid product commit OID"),
                     ("bytes", True, "size or encoding"),
                     ("bytes", value["commits"][0]["bytes"] + 1, "content differs"),
                     ("sha256", "0" * 64, "content differs"),
                     ("raw_commit_base64", "!!", "base64"),
                     ("raw_commit_base64", value["commits"][0]["raw_commit_base64"] + "\n", "base64"))
        for key, data, reason in mutations:
            changed = deepcopy(value)
            changed["commits"][0][key] = data
            with self.subTest(key=key, data=data), self.assertRaisesRegex(RuntimeError, reason):
                self.decode(changed)
        changed = deepcopy(value)
        raw = base64.b64decode(changed["commits"][0]["raw_commit_base64"]) + b"changed\n"
        changed["commits"][0] = self.row(changed["commits"][0]["oid"], raw)
        with self.assertRaisesRegex(RuntimeError, "raw bytes differ from OID"):
            self.decode(changed)

    def test_each_node_total_bytes_json_and_shared_deadline_have_finite_bounds(self):
        value, _, _, _ = self.evidence()
        with self.assertRaisesRegex(RuntimeError, "node bound"):
            self.decode({**value, "commits": value["commits"] * 129})
        with patch.object(qualification, "PRODUCT_ANCESTRY_MAX_COMMIT_BYTES", 16):
            with self.assertRaisesRegex(RuntimeError, "size or encoding"):
                self.decode(value)
        with patch.object(qualification, "PRODUCT_ANCESTRY_MAX_RAW_BYTES", value["commits"][0]["bytes"]):
            with self.assertRaisesRegex(RuntimeError, "total byte bound"):
                self.decode(value)
        with patch.object(qualification, "PRODUCT_ANCESTRY_MAX_JSON_BYTES", 16):
            with self.assertRaisesRegex(RuntimeError, "bounded product ancestry JSON"):
                self.decode(value)
        with self.assertRaisesRegex(RuntimeError, "deadline expired"):
            self.decode(value, deadline=qualification.time.monotonic() - 1)
        calls = [0] * 3 + [1000] * 100
        with patch.object(qualification.time, "monotonic", side_effect=calls):
            with self.assertRaisesRegex(RuntimeError, "deadline expired"):
                self.decode(value, deadline=100)

    def test_parent_after_author_headers_cannot_supply_a_git_parent_edge(self):
        value, _, _, base = self.evidence()
        for insertion in ("after-author", "after-committer"):
            raw = self.raw_commit(message="late parent")[1]
            if insertion == "after-author":
                raw = raw.replace(b"\ncommitter ", b"\nparent " + base.encode() + b"\ncommitter ", 1)
            else:
                raw = raw.replace(b"\n\n", b"\nparent " + base.encode() + b"\n\n", 1)
            oid = qualification.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            child, child_raw = self.raw_commit([oid], "real direct edge to malformed header")
            changed = {**value, "anchor_commit": oid,
                       "commits": [self.row(oid, raw), value["commits"][1]]}
            with self.subTest(insertion=insertion), self.assertRaisesRegex(RuntimeError, "parent after contiguous prefix"):
                self.decode(changed, head=child, head_raw=child_raw)
        value, _, _, _ = self.evidence()
        current_raw = self.raw_commit(message="late HEAD parent")[1].replace(
            b"\n\n", b"\nparent " + value["anchor_commit"].encode() + b"\n\n", 1)
        current = qualification.sha1(
            b"commit " + str(len(current_raw)).encode() + b"\0" + current_raw).hexdigest()
        with self.assertRaisesRegex(RuntimeError, "parent after contiguous prefix"):
            self.decode(value, head=current, head_raw=current_raw)
        raw = self.raw_commit(message="duplicate tree")[1].replace(b"\n\n", b"\ntree " + b"2" * 40 + b"\n\n", 1)
        oid = qualification.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        with self.assertRaisesRegex(RuntimeError, "duplicate product commit tree"):
            qualification.product_commit(raw, oid, qualification.time.monotonic() + 5)

    def test_invalid_raw_header_and_duplicate_parent_refuse_even_matching_oid(self):
        for raw, reason in ((b"not a commit\n", "header separator"),
                            (b"tree " + b"1" * 40 + b"\n\nbody\n", "author and committer"),
                            (self.raw_commit(["2" * 40, "2" * 40])[1], "duplicate product commit parent")):
            oid = qualification.sha1(b"commit " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
            with self.subTest(reason=reason), self.assertRaisesRegex(RuntimeError, reason):
                qualification.product_commit(raw, oid, qualification.time.monotonic() + 5)

    def test_read_requires_original_regular_single_link_mode_and_nine_fields(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-file-") as temporary:
            root = Path(temporary).resolve()
            path = root / "witness.json"
            raw = qualification.encoded(self.evidence()[0])
            path.write_bytes(raw)
            original = qualification.read_product_ancestry(path, qualification.time.monotonic() + 5)
            self.assertEqual(original[0], raw)
            self.assertEqual(len(original[1]["physical"]), 9)
            alias = root / "alias"
            alias.symlink_to(path)
            with self.assertRaisesRegex(RuntimeError, "canonical without symlinks"):
                qualification.read_product_ancestry(alias, qualification.time.monotonic() + 5)
            alias.unlink()
            os.link(path, alias)
            with self.assertRaisesRegex(RuntimeError, "one bounded owned regular file"):
                qualification.read_product_ancestry(path, qualification.time.monotonic() + 5)
            alias.unlink()
            path.chmod(0o666)
            with self.assertRaisesRegex(RuntimeError, "one bounded owned regular file"):
                qualification.read_product_ancestry(path, qualification.time.monotonic() + 5)
            path.chmod(0o644)
            # Allocate a distinct live inode before replacing the original name;
            # same-byte writes need not advance either filesystem timestamp.
            replacement = root / "replacement.json"
            replacement.write_bytes(raw)
            replacement.chmod(0o644)
            replaced = replacement.stat()
            replacement_identity = (replaced.st_dev, replaced.st_ino)
            self.assertNotEqual(replacement_identity, original[1]["physical"][:2])
            os.replace(replacement, path)
            current = qualification.read_product_ancestry(path, qualification.time.monotonic() + 5)
            self.assertEqual(current[0], original[0])
            self.assertEqual(current[1]["sha256"], original[1]["sha256"])
            self.assertEqual(current[1]["physical"][:2], replacement_identity)
            self.assertNotEqual(current[1]["physical"], original[1]["physical"])

    @staticmethod
    def git(root, *arguments):
        result = subprocess.run(["git", "--no-replace-objects", "-C", str(root), *arguments],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=5)
        return result.stdout

    def actual_repository(self, directory):
        root = Path(directory).resolve() / "source"
        root.mkdir()
        self.git(root, "init", "-q")
        self.git(root, "config", "user.name", "HIA source control")
        self.git(root, "config", "user.email", "source-control@invalid.example")
        (root / "payload.txt").write_text("original current source\n")
        self.git(root, "add", "payload.txt")
        self.git(root, "commit", "-qm", "original product base")
        base = self.git(root, "rev-parse", "HEAD").decode().strip()
        base_raw = self.git(root, "cat-file", "commit", base)
        value = {"schema": qualification.PRODUCT_ANCESTRY_SCHEMA, "anchor_commit": base,
                 "required_ancestor": base, "commits": [self.row(base, base_raw)]}
        path = root / qualification.PRODUCT_ANCESTRY_PATH
        path.parent.mkdir()
        path.write_bytes(qualification.encoded(value))
        path.chmod(0o644)
        self.git(root, "add", qualification.PRODUCT_ANCESTRY_PATH)
        self.git(root, "commit", "-qm", "tracked parent witness")
        head = self.git(root, "rev-parse", "HEAD").decode().strip()
        return root, path, head, base

    def select_actual(self, root, path, head, base):
        with patch.object(qualification, "PRODUCT_BASE", base):
            return qualification.recorded_product_ancestry(root, head, path, base=base)

    def test_actual_shallow_checkout_uses_raw_path_without_fetch_or_history_changes(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-local-") as directory:
            root, _, head, base = self.actual_repository(directory)
            shallow = Path(directory).resolve() / "shallow"
            subprocess.run(["git", "clone", "-q", "--depth=1", root.as_uri(), str(shallow)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            before = (shallow / ".git/shallow").read_bytes()
            with self.assertRaisesRegex(RuntimeError, "depth-one checkout is insufficient"):
                qualification.require_product_ancestry(shallow, head, base=base)
            result, raw, custody = self.select_actual(shallow, shallow / qualification.PRODUCT_ANCESTRY_PATH, head, base)
            self.assertEqual(result["original_git_returncode"], 128)
            self.assertTrue(result["is_shallow_repository"])
            self.assertFalse(result["complete_git_history_claimed"])
            self.assertEqual((shallow / ".git/shallow").read_bytes(), before)
            self.assertEqual(custody["sha256"], qualification.digest(raw))
            self.assertEqual(self.git(shallow, "status", "--porcelain"), b"")
            missing = self.git(shallow, "cat-file", "--batch-check",
                               "--batch-all-objects")
            self.assertNotIn(base.encode() + b" commit ", missing)

    def test_present_but_shallow_cut_base_is_distinct_from_an_unrelated_git_error(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-cut-") as directory:
            root, _, head, base = self.actual_repository(directory)
            shallow = Path(directory).resolve() / "shallow"
            subprocess.run(["git", "clone", "-q", "--depth=1", root.as_uri(), str(shallow)],
                           check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            self.git(shallow, "fetch", "--no-tags", "origin", base)
            path = shallow / qualification.PRODUCT_ANCESTRY_PATH
            result, _, _ = self.select_actual(shallow, path, head, base)
            self.assertEqual(result["original_git_returncode"], 1)
            self.assertTrue(result["is_shallow_repository"])
            self.assertEqual(self.git(shallow, "cat-file", "-t", base), b"commit\n")
            real_run = subprocess.run
            def unrelated_error(command, **kwargs):
                if "merge-base" in command:
                    return subprocess.CompletedProcess(command, 128, b"", b"unrelated command failure")
                return real_run(command, **kwargs)
            with patch.object(subprocess, "run", unrelated_error):
                with self.assertRaisesRegex(RuntimeError, "not an unavailable shallow ancestor"):
                    self.select_actual(shallow, path, head, base)

    def test_explicit_evidence_is_checked_even_when_original_git_succeeds(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-known-") as directory:
            root, path, head, base = self.actual_repository(directory)
            result, _, _ = self.select_actual(root, path, head, base)
            self.assertEqual(result["original_git_returncode"], 0)
            value = qualification.decode_json(path.read_bytes())
            value["commits"][0]["sha256"] = "0" * 64
            path.write_bytes(qualification.encoded(value))
            self.assertEqual(self.git(root, "merge-base", "--is-ancestor", base, head), b"")
            with self.assertRaisesRegex(RuntimeError, "commit content differs"):
                self.select_actual(root, path, head, base)

    def test_exact_head_evidence_blob_and_mode_remain_required(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-tracked-") as directory:
            root, path, head, base = self.actual_repository(directory)
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            with self.assertRaisesRegex(RuntimeError, "differs from exact HEAD source"):
                self.select_actual(root, path, head, base)
            path.write_bytes(original)
            path.chmod(0o755)
            with self.assertRaisesRegex(RuntimeError, "differs from exact HEAD source"):
                self.select_actual(root, path, head, base)
            path.chmod(0o644)
            with self.assertRaisesRegex(RuntimeError, "declared tracked evidence path"):
                self.select_actual(root, path.parent / "other.json", head, base)
            with self.assertRaisesRegex(RuntimeError, "Runtime HEAD differs"):
                self.select_actual(root, path, base, base)

    def test_timeout_and_nonshallow_or_unrelated_git_errors_cannot_become_ancestry(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-errors-") as directory:
            root, path, head, base = self.actual_repository(directory)
            self.select_actual(root, path, head, base)
            real_run = subprocess.run
            def selected_response(command, **kwargs):
                if "merge-base" in command:
                    return subprocess.CompletedProcess(command, returncode, b"", b"original command refusal")
                return real_run(command, **kwargs)
            for returncode, reason in ((1, "nonshallow rejection"), (128, "nonshallow rejection"),
                                       (7, "original product ancestry command failed")):
                with self.subTest(returncode=returncode), patch.object(subprocess, "run", selected_response):
                    with self.assertRaisesRegex(RuntimeError, reason):
                        self.select_actual(root, path, head, base)
            def timed_out(command, **kwargs):
                if "merge-base" in command:
                    raise subprocess.TimeoutExpired(command, kwargs["timeout"])
                return real_run(command, **kwargs)
            with patch.object(subprocess, "run", timed_out):
                with self.assertRaises(subprocess.TimeoutExpired):
                    self.select_actual(root, path, head, base)

    def test_partial_promisor_and_filter_configuration_are_never_hidden(self):
        qualification.refuse_product_promisor(b"core.repositoryformatversion\n0\0remote.origin.url\nfile:///source\0")
        for raw in (b"extensions.partialclone\norigin\0", b"remote.origin.promisor\nfalse\0",
                    b"remote.other.partialclonefilter\nblob:none\0"):
            with self.subTest(raw=raw), self.assertRaisesRegex(RuntimeError, "partial or promisor"):
                qualification.refuse_product_promisor(raw)
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-config-") as directory:
            root, path, head, base = self.actual_repository(directory)
            self.git(root, "config", "remote.origin.promisor", "false")
            with self.assertRaisesRegex(RuntimeError, "partial or promisor"):
                self.select_actual(root, path, head, base)

    def test_explicit_cli_has_no_authority_to_change_the_fixed_base_or_budget(self):
        parser = qualification.argument_parser()
        args = ["--runtime", "/binary", "--runtime-source", "/source", "--hepta", "/core", "--output", "/output",
                "--expected-runtime-source", "1" * 40, "--expected-runtime-binary-sha256", "2" * 64,
                "--expected-hepta-source", qualification.HEPTA_SOURCE]
        self.assertIsNone(parser.parse_args(args).ancestry_evidence)
        self.assertEqual(parser.parse_args(args + ["--ancestry-evidence", "/source/config/hia-product-ancestry.json"])
                         .ancestry_evidence, Path("/source/config/hia-product-ancestry.json"))
        for extra in (["--ancestry-base", "2" * 40], ["--ancestry-timeout", "60"]):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(args + extra)
        with self.assertRaisesRegex(RuntimeError, "different product base"):
            qualification.recorded_product_ancestry(Path("/source"), "1" * 40,
                                                    Path("/source/config/hia-product-ancestry.json"), base="2" * 40)

    def test_generator_writes_checks_and_reuses_only_real_parent_prefix(self):
        with tempfile.TemporaryDirectory(prefix="hia-ancestry-author-") as directory:
            root, path, head, base = self.actual_repository(directory)
            driver = root / qualification.DRIVER
            driver.parent.mkdir()
            original = DRIVER.read_text()
            old = 'PRODUCT_BASE = "' + qualification.PRODUCT_BASE + '"'
            self.assertEqual(original.count(old), 1)
            driver.write_text(original.replace(old, 'PRODUCT_BASE = "' + base + '"'))
            pair = root / qualification.SOURCE_PAIR_PATH
            shutil.copyfile(ROOT / qualification.SOURCE_PAIR_PATH, pair)
            script = ROOT / "scripts/generate_hia_product_ancestry.py"
            def author(mode):
                return subprocess.run([sys.executable, "-I", "-B", str(script), "--runtime-source", str(root), mode],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True, timeout=5)
            author("--write")
            first = path.read_bytes()
            value = qualification.decode_json(first)
            self.assertEqual(value["anchor_commit"], head)
            self.assertEqual([row["oid"] for row in value["commits"]], [head, base])
            before = path.stat()
            author("--write")
            self.assertEqual((path.stat().st_ino, path.stat().st_mtime_ns), (before.st_ino, before.st_mtime_ns))
            author("--check")
            self.git(root, "add", qualification.PRODUCT_ANCESTRY_PATH)
            self.git(root, "commit", "-qm", "new tracked witness child")
            child = self.git(root, "rev-parse", "HEAD").decode().strip()
            author("--check")
            author("--write")
            self.assertEqual(qualification.decode_json(path.read_bytes())["anchor_commit"], child)
            changed = qualification.decode_json(path.read_bytes())
            changed["commits"][0]["sha256"] = "0" * 64
            path.write_bytes(qualification.encoded(changed))
            rejected = subprocess.run([sys.executable, "-I", "-B", str(script), "--runtime-source", str(root), "--check"],
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertIn(b"commit content differs", rejected.stderr)

if __name__ == "__main__":
    unittest.main()

