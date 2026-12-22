#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Source/consumer-boundary controls; these do not simulate successful MCP work."""
from __future__ import annotations

import ast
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
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
DRIVER = ROOT / "tests/hia_scalar_call_mcp_integration.py"
spec = importlib.util.spec_from_file_location("scalar_mcp_qualification_controls", DRIVER)
qualification = importlib.util.module_from_spec(spec)
exec(compile(DRIVER.read_bytes(), str(DRIVER), "exec"), qualification.__dict__)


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
            "--expected-hepta-source", qualification.HEPTA_SOURCE, "--expected-runtime-binary-sha256", "b" * 64]
        for extra in (["--case", "repeated"], ["--timeout-seconds", "600"], ["--validate", "false"]):
            with self.subTest(extra=extra), redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                parser.parse_args(common + extra)
        self.assertEqual(qualification.CASES, ("repeated", "depth4"))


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
        for name in (qualification.DRIVER, qualification.SUPPORT, qualification.COMMON):
            source = ROOT / name
            self.assertTrue(source.is_file(), "control requires the existing real support source: " + name)
            target = self.root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        subprocess.run(["git", "init", "-q", str(self.root)], check=True)
        subprocess.run(["git", "-C", str(self.root), "add", "tests"], check=True)
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=HIA source controls",
                        "-c", "user.email=source-controls@invalid.example", "commit", "-qm", "source fixture"], check=True)
        self.head = subprocess.check_output(["git", "-C", str(self.root), "rev-parse", "HEAD"], text=True).strip()
        path = self.root / qualification.DRIVER
        spec = importlib.util.spec_from_file_location("scalar_mcp_real_source_control", path)
        self.module = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), self.module.__dict__)

    def test_exact_driver_and_two_real_helpers_are_admitted(self):
        support, common, identities = self.module.load_reviewed_support(self.root, self.head)
        self.assertEqual(set(identities), {qualification.DRIVER, qualification.SUPPORT, qualification.COMMON})
        self.assertTrue(callable(support.retain_selected_worker_report))
        self.assertTrue(callable(common.ToolReadback))

    def test_changed_helper_is_refused_before_import(self):
        path = self.root / qualification.SUPPORT
        path.write_bytes(path.read_bytes() + b"\n# changed source\n")
        with self.assertRaisesRegex(RuntimeError, "differs from Git"):
            self.module.load_reviewed_support(self.root, self.head)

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
        _, common, _ = self.module.load_reviewed_support(self.root, self.head)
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
            "--expected-hepta-source", qualification.HEPTA_SOURCE, "--expected-runtime-binary-sha256", "b" * 64]
        original = parser.parse_args(common_args)
        self.assertEqual(original.environment_profile, qualification.GITHUB_ENVIRONMENT)
        self.assertFalse(original.allow_private_local_sshd)
        self.assertIsNone(original.private_local_root)
        selected = parser.parse_args(common_args + ["--environment-profile", qualification.PRIVATE_LOCAL_ENVIRONMENT,
            "--allow-private-local-sshd", "--private-local-root", str(self.root)])
        self.assertTrue(selected.allow_private_local_sshd)
        self.assertEqual(selected.private_local_root, self.root)
        support, common, _ = self.module.load_reviewed_support(self.root, self.head)
        selected.allow_private_local_sshd = False
        with self.assertRaisesRegex(RuntimeError, "explicit profile and authorization"):
            self.module.environment_workspace(selected, {}, support, common)

    def test_private_fields_cannot_change_either_existing_environment(self):
        support, common, _ = self.module.load_reviewed_support(self.root, self.head)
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
        support, common, _ = self.module.load_reviewed_support(self.root, self.head)
        for changes in ({"allow_disposable_sshd": True}, {"existing_dev_root": self.root},
                        {"existing_dev_ssh_target": "ssh://user@127.0.0.1:22"}):
            with self.subTest(changes=changes), self.assertRaisesRegex(RuntimeError, "other SSH selections"):
                self.module.environment_workspace(self.workspace_arguments(**changes), {}, support, common)
        for name in ("HEPTA_HIA_NATIVE_HELPERS_MANIFEST", "HIA_TRANSPORT_CONFIGURATION"):
            with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, "inherited producer overrides"):
                self.module.environment_workspace(self.workspace_arguments(), {name: ""}, support, common)
        self.assertFalse((self.root / "ssh").exists())

    def test_private_workspace_retains_actual_owner_mode_and_canonical_path_checks(self):
        support, common, _ = self.module.load_reviewed_support(self.root, self.head)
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


class ScalarOriginalCustodyControls(unittest.TestCase):
    """Inert actual files and metadata, never a real Worker or product call."""

    def worker(self, tool="hia_verify", response=None):
        path = ROOT / "tests/test_hia_native_helper_mcp_integration.py"
        spec = importlib.util.spec_from_file_location("scalar_custody_inert_originals", path)
        module = importlib.util.module_from_spec(spec)
        exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
        value = module.NativeWorkerOriginalCustodyControls()
        value.setUp(); self.addCleanup(value.doCleanups)
        del value.pins["native_helpers_sha256"]
        del value.profile["native_helpers_sha256"]
        del value.profile["native_helpers_manifest"]
        value.profile["scalar_call_execution_profile"] = qualification.PROFILE
        value.extra_args = ["--scalar-call-execution-profile", qualification.PROFILE]
        value.original["tool"] = tool
        if response is not None: value.original["response"] = response
        value.build_originals()
        value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
        return value

    def keep(self, value):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no product process")):
            return value.custody.retain_scalar_worker(value.config, value.original, value.pins,
                value.captured, value.output, existing_owner_raw=value.owner_path.read_bytes())

    def observe(self, value, phase, status):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no product process")):
            return value.custody.observe_scalar_worker(value.config, value.original, value.pins,
                value.captured, value.output, phase=phase, actual_terminal=status)

    def lease(self, action="acquire"):
        value = self.worker()
        value.runtime, value.private = value.root / "runtime", value.root / "private"
        value.runtime.mkdir(mode=0o700); value.private.mkdir(mode=0o700)
        value.output = value.root / "case" / ("consumer-" + action)
        value.output.mkdir(mode=0o700, parents=True)
        value.profile["python_executable"] = sys.executable
        value.request = qualification.consumer_request(fixture(), scene(), value.pins, action,
                                                       None if action == "acquire" else held())
        sources = {"runtime": {"commit": "a" * 40, "tree": "b" * 40},
                   "hepta": {"commit": "c" * 40, "tree": "d" * 40}}
        value.arguments = qualification.consumer_start_arguments(value.request,
            config=value.config, runtime_source=value.runtime,
            hepta=Path(value.profile["working_directory"]), sources=sources, private=value.private)
        for name in ("executable", "args", "cwd"):
            value.owner[name] = deepcopy(value.arguments[name])
            value.process[name] = deepcopy(value.arguments[name])
        value.owner["idempotency_key"] = value.arguments["idempotency_key"]
        value.owner["env_keys"] = []; value.process["env"] = {}
        value.rebind_process()
        value.worker = {"schema": qualification.CONSUMER_SCHEMA, "complete": True,
            "process_job_id": value.owner["id"], "request_sha256": qualification.digest(qualification.encoded(value.request)),
            "execution_profile": qualification.PROFILE, "action": action, "installation": value.pins,
            "sources": sources, "sources_after": deepcopy(sources),
            "native_worker_release_claimed": False, "retained_receipt_authorizes_execution": False}
        size = len(value.wire(value.worker))
        value.status["log_bytes"]["stdout"] = {"seen": size, "stored": size}
        value.captured = {"owner": value.owner, "status": value.status, "report": value.worker,
            "capture": {"job_id": value.owner["id"], "status": "COMPLETE", "streams": {
                "stdout": {"path": "original.stdout", "retained_bytes": size,
                           "sha256": qualification.digest(value.wire(value.worker))},
                "stderr": {"path": "original.stderr", "retained_bytes": 0,
                           "sha256": qualification.digest(b"")}}}}
        value.write_originals(); value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
        return value

    def keep_lease(self, value, replay=None):
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("no product process")):
            return value.custody.retain_scalar_lease_consumer(value.config, value.arguments,
                value.request, value.captured, value.output, existing_owner_raw=value.owner_path.read_bytes(),
                runtime_source=value.runtime, private=value.private, replay_original=replay)

    def test_all_seven_keyed_tools_keep_existing_owner_and_exact_original_bytes(self):
        for tool in ("hia_artifact", "hia_context", "hia_candidate", "hia_verify", "hia_emit", "hia_evaluate", "hia_adopt"):
            with self.subTest(tool=tool):
                value = self.worker(tool); before = (value.output / "owner-record.json").stat()
                selected = self.keep(value)
                for name, original in (("owner-record.json", value.owner_path),
                        ("request.stdin.bin", value.remote / "stdin.bin"),
                        ("process-request.json", value.remote / "request.json")):
                    self.assertEqual((value.output / name).read_bytes(), original.read_bytes())
                    self.assertEqual(selected["files"][name]["sha256"], qualification.digest(original.read_bytes()))
                self.assertEqual((value.output / "owner-record.json").stat().st_ino, before.st_ino)
                self.assertEqual((value.output / "terminal-observation.json").read_bytes(), value.wire(value.status))
                self.assertFalse((value.output / "terminal-after-restart.json").exists())
                self.assertFalse(selected["retained_receipt_authorizes_execution"])
                with self.assertRaises(FileExistsError): self.keep(value)

    def test_both_object_refusals_and_six_missing_claim_refusals_keep_exact_rejected_results(self):
        rows = [("hia_emit", "E_HIA_EXECUTION_PROFILE", case) for case in ("repeated", "depth4")]
        rows += [(tool, "E_HIA_CLAIM_REQUIRED", claim)
                 for claim in ("core_admission", "behavior_equivalence", "lowering_refinement")
                 for tool in ("hia_evaluate", "hia_adopt")]
        for tool, code, reason in rows:
            with self.subTest(tool=tool, reason=reason):
                value = self.worker(tool, {"status": "rejected", "error": {"code": code, "message": reason}})
                self.keep(value)
                self.assertEqual(json.loads((value.output / "original.stdout").read_bytes())["response"],
                                 value.original["response"])
                self.assertEqual(value.status["exit_code"], 0)

    def test_scalar_selection_key_and_generic_five_tool_boundary_are_not_widened(self):
        for tool in ("hia_artifact", "hia_context", "hia_evaluate", "hia_adopt"):
            value = self.worker(tool)
            with self.subTest(generic=tool), self.assertRaises(RuntimeError):
                value.custody._validate_module_worker(value.config, value.original, value.pins, value.owner,
                    (value.remote / "stdin.bin").read_bytes(), (value.remote / "request.json").read_bytes(),
                    (value.output / "original.stdout").read_bytes())
        for change in ("wrong-profile", "extra-selector", "missing-key", "readonly", "wrong-pin"):
            value = self.worker()
            if change == "wrong-profile": value.profile["scalar_call_execution_profile"] = "other"
            elif change == "extra-selector": value.profile["selfhost_module_profile"] = "other"
            elif change == "missing-key": del value.original["arguments"]["request_key"]
            elif change == "readonly": value.original["tool"] = "hia_describe"
            else: value.pins["backend_sha256"] = "9" * 64
            value.build_originals(); value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
            with self.subTest(change=change), self.assertRaises(RuntimeError): self.keep(value)
            self.assertFalse((value.output / "request.stdin.bin").exists())

    def test_rehashed_process_cannot_change_scalar_command_environment_or_budgets(self):
        changes = {"args": ["-c", "not original"], "env": {}, "timeout_seconds": 121,
                   "memory_max_bytes": 1073741825, "nice": 1, "cpu_quota_percent": 101,
                   "cwd": "/other", "terminal_publication_protocol": True, "extra": True}
        for key, changed in changes.items():
            value = self.worker(); value.process[key] = changed
            if key in {"args", "cwd"}: value.owner[key] = changed
            if key == "env": value.owner["env_keys"] = []
            value.rebind_process(); value.write_originals()
            value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
            with self.subTest(key=key), self.assertRaises(RuntimeError): self.keep(value)
            self.assertFalse((value.output / "request.stdin.bin").exists())

    def test_missing_changed_linked_or_writable_original_files_are_refused(self):
        for kind in ("missing-stdin", "changed-stdin", "owner-copy", "symlink", "hardlink", "writable"):
            value = self.worker(); path = value.remote / "stdin.bin"
            if kind == "missing-stdin": path.unlink()
            elif kind == "changed-stdin": path.write_bytes(path.read_bytes() + b" ")
            elif kind == "owner-copy": (value.output / "owner-record.json").write_bytes(b"{}\n")
            elif kind == "symlink":
                other = value.root / "other"; path.rename(other); path.symlink_to(other)
            elif kind == "hardlink": os.link(path, value.root / "other-link")
            else: path.chmod(0o620)
            with self.subTest(kind=kind), self.assertRaises((RuntimeError, FileNotFoundError)): self.keep(value)
            self.assertFalse((value.output / "process-request.json").exists())


    def test_original_nonce_and_all_terminal_stream_metadata_remain_mandatory(self):
        changes = {"launch_nonce": "6" * 32, "output_complete": False, "output_durable": False,
                   "terminal_publication_protocol": True, "exit_code": False, "automatic_retry": True,
                   "log_bytes": {"stdout": {"seen": True, "stored": True}, "stderr": {"seen": 0, "stored": 0}}}
        for key, changed in changes.items():
            value = self.worker(); value.status[key] = changed
            with self.subTest(key=key), self.assertRaises(RuntimeError): self.keep(value)
            self.assertFalse((value.output / "request.stdin.bin").exists())

    def test_actual_same_key_and_runtime_restart_observations_keep_initial_bytes(self):
        value = self.worker(); self.keep(value)
        initial = (value.output / "terminal-observation.json").read_bytes()
        for phase, name in (("same-key", "terminal-same-key-replay.json"),
                            ("runtime-restart", "terminal-after-restart.json")):
            status = {**value.status, "observation_fixture": phase}
            self.observe(value, phase, status)
            self.assertEqual((value.output / name).read_bytes(), value.wire(status))
            self.assertEqual((value.output / "terminal-observation.json").read_bytes(), initial)
        with self.assertRaises(FileExistsError): self.observe(value, "runtime-restart", value.status)

    def test_replay_needs_original_capture_and_refuses_later_owner_or_request_change(self):
        value = self.worker()
        with self.assertRaises(FileNotFoundError): self.observe(value, "runtime-restart", value.status)
        self.assertFalse((value.output / "terminal-after-restart.json").exists())
        for change in ("owner", "request", "nonce", "phase"):
            value = self.worker(); self.keep(value)
            if change == "owner": value.owner_path.write_bytes(b"{}\n")
            elif change == "request": (value.remote / "request.json").write_bytes(b"{}\n")
            status = {**value.status, "launch_nonce": "6" * 32} if change == "nonce" else value.status
            with self.subTest(change=change), self.assertRaises(RuntimeError):
                self.observe(value, "unknown" if change == "phase" else "runtime-restart", status)
            self.assertFalse((value.output / "terminal-after-restart.json").exists())

    def test_worker_stdin_keeps_original_512k_boundary_and_lease_uses_its_64k_domain(self):
        for extra in (0, 1):
            value = self.worker("hia_artifact")
            value.original["arguments"]["source"] = {"kind": "utf8", "text": ""}
            value.build_originals()
            room = (512 << 10) - len(value.wire(value.request))
            value.original["arguments"]["source"]["text"] = "x" * (room + extra)
            value.build_originals(); value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
            self.assertEqual((value.remote / "stdin.bin").stat().st_size, (512 << 10) + extra)
            if extra:
                with self.assertRaises(RuntimeError): self.keep(value)
            else:
                self.keep(value)
                self.assertEqual((value.output / "request.stdin.bin").stat().st_size, 512 << 10)
        value = self.lease(); (value.remote / "stdin.bin").write_bytes(b"x" * 65537)
        with self.assertRaises(RuntimeError): self.keep_lease(value)
        self.assertFalse((value.output / "process-request.json").exists())

    def test_all_four_lease_actions_use_the_separate_actual_process_schema(self):
        for action in ("acquire", "invoke", "release", "released-invoke"):
            with self.subTest(action=action):
                value = self.lease(action); selected = self.keep_lease(value)
                self.assertEqual(selected["kind"], "lease-consumer")
                self.assertEqual((value.output / "request.stdin.bin").read_bytes(), value.wire(value.request))
                process = json.loads((value.output / "process-request.json").read_bytes())
                self.assertEqual(process["args"][:2], ["-I", "-B"])
                self.assertEqual(process["env"], {})
                self.assertEqual((process["timeout_seconds"], process["memory_max_bytes"]), (120, 1073741824))
                self.assertFalse((value.output / "terminal-after-restart.json").exists())

    def test_lease_rehashed_command_environment_limits_and_worker_schema_substitution_are_refused(self):
        for key, changed in (("args", ["-c", "other"]), ("env", {"EXTRA": "1"}),
                             ("timeout_seconds", 121), ("memory_max_bytes", 1073741825), ("cwd", "/other")):
            value = self.lease(); value.arguments[key] = changed; value.process[key] = changed
            if key in {"args", "cwd"}: value.owner[key] = changed
            if key == "env": value.owner["env_keys"] = ["EXTRA"]
            value.rebind_process(); value.write_originals()
            value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
            with self.subTest(key=key), self.assertRaises(RuntimeError): self.keep_lease(value)
        value = self.lease(); value.worker["schema"] = "hia-agent-worker-report-v1"; value.write_originals()
        with self.assertRaises(RuntimeError): self.keep_lease(value)

    def test_lease_request_digest_source_or_nonce_change_cannot_be_repinned_as_success(self):
        for change in ("request", "process-digest", "source", "nonce", "owner-copy"):
            value = self.lease()
            if change == "request": (value.remote / "stdin.bin").write_bytes(value.wire({**value.request, "arguments": [36]}))
            elif change == "process-digest": value.process["request_digest"] = "0" * 64; value.write_originals()
            elif change == "source": value.worker["sources_after"]["runtime"]["commit"] = "e" * 40; value.write_originals()
            elif change == "nonce": value.status["launch_nonce"] = "6" * 32
            else: (value.output / "owner-record.json").write_bytes(b"{}\n")
            with self.subTest(change=change), self.assertRaises(RuntimeError): self.keep_lease(value)

    def test_actual_acquire_replay_keeps_previous_originals_and_cannot_substitute_another_owner(self):
        value = self.lease(); first = self.keep_lease(value); previous = value.output
        value.output = previous.with_name("consumer-acquire-restart-replay"); value.output.mkdir(mode=0o700)
        value.write_originals(); value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
        repeated = self.keep_lease(value, first)
        self.assertTrue(repeated["observed_runtime_restart_reuse"])
        for name in ("owner-record.json", "request.stdin.bin", "process-request.json"):
            self.assertEqual((value.output / name).read_bytes(), (previous / name).read_bytes())
        value = self.lease(); first = self.keep_lease(value); previous = value.output
        value.output = previous.with_name("consumer-acquire-restart-replay"); value.output.mkdir(mode=0o700)
        value.write_originals(); value.put(value.output / "owner-record.json", value.owner_path.read_bytes())
        (previous / "process-request.json").write_bytes(b"{}\n")
        with self.assertRaises(RuntimeError): self.keep_lease(value, first)
        self.assertFalse((value.output / "request.stdin.bin").exists())

    def test_business_hook_and_replay_consume_only_the_existing_original_calls(self):
        value = self.worker(); output = value.root / "case"; output.mkdir(mode=0o700)
        directory = output / "worker-00-hia_verify"
        value.output.rename(directory); value.output = directory; (directory / "owner-record.json").unlink()
        support = SimpleNamespace(retain_selected_worker_report=mock.Mock(return_value=value.captured),
            job_ids=mock.Mock(return_value=[value.owner["id"]]), generic_call=mock.Mock(return_value=value.status))
        with mock.patch.object(qualification, "retain_bytes", wraps=qualification.retain_bytes) as copy_owner:
            captures = qualification.capture_business_owners(support, None, value.config, [value.original],
                value.pins, output, None, "worker", custody=value.custody)
        self.assertEqual(copy_owner.call_count, 1)
        self.assertEqual(support.retain_selected_worker_report.call_count, 1)
        self.assertNotIn("custody", support.retain_selected_worker_report.call_args.kwargs)
        client = SimpleNamespace(call=mock.Mock(return_value=value.original["response"]))
        for phase in ("same-key", "runtime-restart"):
            result = qualification.replay_business(support, None, client, [value.original], captures,
                None, config=value.config, custody=value.custody, phase=phase)
            self.assertEqual(len(result["original_raw_custody"]), 1)
        self.assertEqual(client.call.call_count, 2)
        self.assertEqual(support.generic_call.call_count, 2)
        self.assertEqual(support.job_ids.call_count, 4)


if __name__ == "__main__":
    unittest.main()

