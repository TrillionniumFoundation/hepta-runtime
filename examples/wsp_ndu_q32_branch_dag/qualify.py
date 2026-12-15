"""One fixed synthetic DAG qualification; never builds, loads data, or calls a model."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import resource
import sys
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from durable import append_json, new_directory, sha, write_json
from integrity import verify_build, verify_sources


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("target", type=Path)
    p.add_argument("--source-protocol", required=True, type=Path)
    p.add_argument("--protocol-sha256", required=True)
    p.add_argument("--build-binding", required=True, type=Path)
    p.add_argument("--binding-sha256", required=True)
    p.add_argument("--out", required=True, type=Path)
    args = p.parse_args()
    out = new_directory(args.out)
    started = time.monotonic()
    native = None
    intents = completed_operations = reference_intents = reference_returned = 0
    results, refusals = [], []
    try:
        write_json(out/"ATTEMPT.json", {
            "schema": "wsp-ndu-q32-branch-dag-qualification-attempt-v1",
            "started_utc": datetime.now(timezone.utc).isoformat(),
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "maximum_native_call_intents": 78, "maximum_reference_dp_intents": 66,
            "no_retry": True, "compiler_calls": 0, "model_calls": 0,
            "solver_calls": 0, "checkpoint_reads": 0, "parameter_writes": 0})
        protocol = verify_sources(args.source_protocol, args.protocol_sha256)
        collisions = {"contract", "api", "cases", "reference"}.intersection(sys.modules)
        if collisions:
            raise ValueError("qualification module-name collision")
        import contract as c
        import api
        import cases
        import reference
        budget = c.QUALIFICATION_BUDGET
        if (protocol["qualification_budget"] != budget
                or protocol["integer_contract"] != c.HIA_CONSTANTS
                or protocol["support_sha256"] != c.SUPPORT_PINS
                or protocol["compiler_source_sha256"] != c.COMPILER_PINS
                or cases.MAX_NATIVE_CALLS != budget["maximum_native_call_intents"]
                or (cases.VALID_CASES, cases.INVALID_NATIVE_CASES,
                    cases.ALIAS_NATIVE_CASES, cases.HOST_REFUSALS) != (33, 43, 2, 10)):
            raise ValueError("fixed synthetic qualification contract differs")
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
        resource.setrlimit(resource.RLIMIT_AS, (budget["address_space_bytes"],)*2)
        resource.setrlimit(resource.RLIMIT_CPU, (budget["cpu_seconds"],)*2)

        def deadline():
            if time.monotonic() - started > budget["cooperative_acceptance_seconds"]:
                raise TimeoutError("qualification cooperative acceptance deadline exceeded")

        binding, build = verify_build(args.target, args.build_binding,
            args.binding_sha256, args.protocol_sha256, protocol)
        valid = cases.valid_cases()
        invalid = cases.invalid_native_cases()
        host = cases.host_refusals()
        if (len(valid), len(invalid), len(host)) != (33, 43, 10):
            raise ValueError("fixed matrix cardinality differs")
        for name, graph in host:
            refused = False
            try:
                api.encode_graph(graph)
            except (ValueError, TypeError) as exc:
                refused = True
                refusals.append({"case": name, "error_type": type(exc).__name__})
            if not refused or native is not None:
                raise AssertionError("host rejection failed or image loaded too early")
        write_json(out/"HOST_REFUSALS.json", {
            "count": len(refusals), "results": refusals,
            "native_image_loaded": False, "native_calls": 0})
        deadline()
        native = api.NativeQ32DAG(args.target, binding)
        ledger = out/"CALL_LEDGER.jsonl"
        reference_ledger = out/"REFERENCE_LEDGER.jsonl"
        transcripts = out/"TRANSCRIPTS.jsonl"

        def ref_call(name, graph, rounded):
            nonlocal reference_intents, reference_returned
            deadline()
            if reference_intents >= budget["maximum_reference_dp_intents"]:
                raise ValueError("reference DP budget exceeded")
            reference_intents += 1
            append_json(reference_ledger, {
                "phase": "intent", "index": reference_intents, "case": name,
                "kind": "rounded_fraction_oracle" if rounded else "ideal_stored_fraction_dp",
                "possible_dp_calls_after_intent": reference_intents})
            value = reference.evaluate(graph, rounded=rounded)
            reference_returned += 1
            append_json(reference_ledger, {
                "phase": "returned", "index": reference_intents,
                "reference_dp_calls_returned": reference_returned})
            return value

        def call(name, kind, input_sha256, operation):
            nonlocal intents, completed_operations
            deadline()
            if (intents >= budget["maximum_native_call_intents"]
                    or native.attempted_calls != completed_operations
                    or native.returned_calls != completed_operations):
                raise ValueError("native budget or prior-operation counters differ")
            intents += 1
            append_json(ledger, {
                "phase": "intent", "index": intents, "case": name, "kind": kind,
                "input_sha256": input_sha256, "possible_native_calls_after_intent": intents})
            result = operation()
            if native.attempted_calls != intents or native.returned_calls != intents:
                raise AssertionError("native wrapper counters differ")
            completed_operations += 1
            append_json(ledger, {
                "phase": "returned_and_operation_completed", "index": intents,
                "native_calls_returned": native.returned_calls,
                "completed_operations": completed_operations})
            return result

        for name, graph in valid:
            expected = ref_call(name, graph, True)
            ideal = ref_call(name, graph, False)
            packet = api.encode_graph(graph)
            observed, returned_packet, raw = call(
                name, "valid", sha(packet), lambda graph=graph: native.evaluate(graph))
            expected_summary = {k: v for k, v in expected.items() if k != "action_values_raw"}
            if returned_packet != packet or observed != expected_summary:
                raise AssertionError("native and independent rounded oracle differ: " + name)
            expected_raw = api.encode_output(
                graph, expected["values_raw"], expected["chosen_action_rows"])
            if raw != expected_raw:
                raise AssertionError("native output bytes differ: " + name)
            error = reference.check_error(graph, observed, ideal)
            if name == "integer_and_ideal_argmax_differ":
                if (observed["chosen_action_rows"][0] != 0
                        or ideal["chosen_action_rows"][0] != 1
                        or error["ideal_action_disagreement_states"] != [0]):
                    raise AssertionError("registered ideal/integer disagreement fixture differs")
            if name == "duplicate_edges_round_separately":
                if observed["values_raw"][0] != 0 or ideal["values_raw"][0] != 1:
                    raise AssertionError("registered duplicate-edge semantics differ")
            if name == "all_global_extents_maximum":
                if len(packet) != c.MAX_INPUT_BYTES or len(raw) != c.MAX_OUTPUT_BYTES:
                    raise AssertionError("registered maximum extent fixture differs")
            append_json(transcripts, {
                "case": name, "kind": "valid", "input_hex": packet.hex(),
                "output_hex": raw.hex(), "reference_output_sha256": sha(expected_raw)})
            results.append({
                "case": name, "kind": "valid", "states": observed["states"],
                "actions": observed["actions"], "edges": observed["edges"],
                "input_sha256": sha(packet), "output_sha256": sha(raw),
                "fraction_oracle_equal": True,
                "ideal_root_raw_exact": str(ideal["values_raw"][0]),
                "integer_root_raw": observed["values_raw"][0], **error})

        for name, packet, output_size, expected_status in invalid:
            status, raw, unchanged = call(name, "invalid", sha(packet),
                lambda packet=packet, output_size=output_size:
                    native.raw(packet, output_size))
            if status != expected_status or not unchanged:
                raise AssertionError("invalid status or full output sentinel differs: " + name)
            append_json(transcripts, {
                "case": name, "kind": "invalid", "input_hex": packet.hex(),
                "output_size": output_size, "status": status,
                "output_sha256": sha(raw), "full_output_allocation_unchanged": True})
            results.append({
                "case": name, "kind": "invalid", "status": status,
                "expected_status": expected_status, "sentinel_unchanged": True,
                "input_sha256": sha(packet), "output_sha256": sha(raw)})

        alias_packet = api.encode_graph(cases.base_graph())
        alias_size = api.output_bytes(3)
        for offset in (0, 8):
            name = "allocated_alias_offset_" + str(offset)
            status = call(name, "alias", sha(alias_packet),
                lambda offset=offset: native.aliased(alias_packet, offset, alias_size))
            if status != c.ABI_ALIAS:
                raise AssertionError("foreign ABI alias status differs")
            append_json(transcripts, {
                "case": name, "kind": "alias", "input_hex": alias_packet.hex(),
                "output_offset": offset, "output_size": alias_size,
                "status": status, "full_shared_allocation_unchanged": True})
            results.append({
                "case": name, "kind": "alias", "status": status,
                "expected_status": c.ABI_ALIAS, "source_unchanged": True})

        deadline()
        counters = (intents, native.attempted_calls, native.returned_calls,
                    completed_operations, len(results), len(refusals),
                    reference_intents, reference_returned)
        if counters != (78, 78, 78, 78, 78, 10, 66, 66):
            raise AssertionError("final fixed qualification counters differ")
        files = {}
        for name in ("ATTEMPT.json", "HOST_REFUSALS.json", "CALL_LEDGER.jsonl",
                     "REFERENCE_LEDGER.jsonl", "TRANSCRIPTS.jsonl"):
            raw = (out/name).read_bytes()
            files[name] = {"bytes": len(raw), "sha256": sha(raw)}
        result = {
            "schema": "wsp-ndu-q32-branch-dag-qualification-v1",
            "status": "PASS_FIXED_SYNTHETIC_MATRIX",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "native_image_sha256": binding["native_image_sha256"],
            "compiler_repository": build["compiler_repository"],
            "compiler_commit": build["compiler_commit"], "budget": budget,
            "native_call_intents": intents,
            "native_wrapper_attempted_calls": native.attempted_calls,
            "native_calls_returned": native.returned_calls,
            "completed_operations": completed_operations,
            "reference_dp_intents": reference_intents,
            "reference_dp_calls_returned": reference_returned,
            "host_refusals": refusals, "cases": results, "files": files,
            "python": platform.python_version(), "platform": platform.platform(),
            "cpu_affinity": sorted(os.sched_getaffinity(0)),
            "wall_seconds": time.monotonic()-started,
            "compiler_calls": 0, "model_calls": 0, "solver_calls": 0,
            "checkpoint_reads": 0, "parameter_writes": 0,
            "uniform_same_stored_input_error_bound_raw": c.ERROR_RAW_UNIFORM,
            "uniform_same_stored_input_error_bound_physical": "1/131072",
            "ideal_action_identity_claim": False,
            "scope": "synthetic stored Q32 branching max-DP arithmetic, not model efficacy or real-law accuracy"}
        write_json(out/"RESULT.json", result)
        result_raw = (out/"RESULT.json").read_bytes()
        deadline()
        write_json(out/"COMPLETE.json", {
            "schema": "wsp-ndu-q32-branch-dag-qualification-complete-v1",
            "status": "PASS_FIXED_SYNTHETIC_MATRIX",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "result": {"bytes": len(result_raw), "sha256": sha(result_raw)},
            "accepted_before_cooperative_deadline": True,
            "acceptance_elapsed_seconds": time.monotonic()-started,
            "native_calls_returned": native.returned_calls,
            "reference_dp_calls_returned": reference_returned})
        print(json.dumps({
            "status": "PASS_FIXED_SYNTHETIC_MATRIX", "native_calls": native.returned_calls,
            "reference_dp_calls": reference_returned, "host_refusals": len(refusals),
            "result_sha256": sha(result_raw)}, sort_keys=True))
    except BaseException as exc:
        failure = {
            "schema": "wsp-ndu-q32-branch-dag-qualification-failure-v1",
            "source_protocol_sha256": args.protocol_sha256,
            "build_binding_sha256": args.binding_sha256,
            "error_type": type(exc).__name__, "error": str(exc)[:4096],
            "native_call_intent_upper_bound": intents,
            "native_wrapper_attempted_calls": native.attempted_calls if native else 0,
            "native_calls_returned": native.returned_calls if native else 0,
            "completed_operations": completed_operations,
            "reference_dp_intent_upper_bound": reference_intents,
            "reference_dp_calls_returned": reference_returned,
            "validated_results": len(results), "host_refusals": len(refusals),
            "wall_seconds": time.monotonic()-started,
            "compiler_calls": 0, "model_calls": 0, "solver_calls": 0,
            "checkpoint_reads": 0, "parameter_writes": 0, "no_retry": True}
        try:
            write_json(out/"FAILURE.json", failure)
        except BaseException:
            pass
        raise


if __name__ == "__main__":
    main()
