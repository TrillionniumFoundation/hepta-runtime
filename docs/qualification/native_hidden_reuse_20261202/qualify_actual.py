#!/usr/bin/env python3
"""Frozen old/new native transaction regression, not a new quality experiment."""
import copy
import hashlib
import json
import pathlib
import resource
import statistics
import struct
import subprocess
import sys
import time

BASE_BINARY = "77e14d2eb9e4110ba66810ace14a8843b83ccadb42f986f500d6b2ddc1b61f21"
NEW_BINARY = "355e00b254891d42012c8ae027b8fd5bff2bf422fbf3cf309417aa38be5a998b"
PROTOCOL = "c34378b473102261e53ee78ea6236a5bff3ce04827a0cde574f9d617cb1c1816"
KEEP = "cce6d9e9a1b9a2f17c2fbe3668fedccdaba6de3499d32bb3bd737c656efd9c1b"
COUNTERS = (
    "hidden_forwards", "native_hidden_preactivation_words",
    "compatible_tanh_fused_words", "discarded_tanh_unfused_diagnostic_words",
)
ADDED = ("candidate_hidden_reused_from_current_parent", "hidden_reuse_scope")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def framed(domain, parts):
    domain = domain.encode()
    h = hashlib.sha256(struct.pack("<Q", len(domain)) + domain + struct.pack("<Q", len(parts)))
    for part in parts:
        h.update(struct.pack("<Q", len(part)))
        h.update(part)
    return h.hexdigest()


def write_new(path, raw):
    with path.open("xb") as f:
        f.write(raw)


def pin(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": sha(raw)}


def invoke(binary, request, directory, label, timeout):
    # The same serialized request is passed to old/new processes. The timed
    # region includes spawn, stdin write, full transaction and stdout read.
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    start = time.perf_counter()
    process = subprocess.run([str(binary)], input=request, capture_output=True, timeout=timeout)
    wall = time.perf_counter() - start
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    cpu = after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime
    write_new(directory / (label + ".stdout.json"), process.stdout)
    write_new(directory / (label + ".stderr"), process.stderr)
    row = {"label": label, "exit_code": process.returncode, "wall_seconds": wall,
           "child_CPU_seconds": cpu, "request_sha256": sha(request),
           "raw_response_sha256": sha(process.stdout), "binary_sha256": sha(binary.read_bytes())}
    write_new(directory / (label + ".cost.json"), encode(row) + b"\n")
    assert process.returncode == 0, row
    assert not process.stderr, process.stderr
    response = json.loads(process.stdout)
    payload = copy.deepcopy(response)
    payload_hash = payload.pop("complete_result_payload_sha256")
    assert sha(encode(payload)) == payload_hash, "complete payload hash mismatch"
    assert response["request_sha256"] == sha(request)
    return response, row


def prepare(root):
    source = root / "inputs"
    out = root / "actual_v1"
    out.mkdir(exist_ok=False)
    assert sha((source / "PROTOCOL_v2.json").read_bytes()) == PROTOCOL
    assert sha((root / "baseline_native").read_bytes()) == BASE_BINARY
    assert sha((root / "candidate_native_v3").read_bytes()) == NEW_BINARY
    parent = (source / "original_keep.json").read_bytes()
    assert sha(parent) == KEEP
    inspection, cost = invoke(root / "baseline_native", (source / "inspect_request.json").read_bytes(),
                              out, "inspect_parent_no_forward", 15)
    assert inspection["hidden_forward_verified_here"] is False
    assert inspection["serialize_readmit_parameters_identical"] is True
    assert inspection["serialize_readmit_noneditable_semantics_identical"] is True
    assert inspection["complete_source_sha256"] == KEEP
    fixed = inspection["fixed_noneditable_model_semantics_sha256"]
    graph = (source / "graph.hndag").read_bytes()
    features = (source / "features.f64le").read_bytes()
    ids = json.loads((source / "state_ids.json").read_bytes())
    assert len(ids) == 803 and len(features) == 803 * 85 * 8
    state_order = framed("hepta.weight.state-sequence.v1", [x.encode() for x in ids])
    binding = framed("hepta.weight.native-full-hidden-x85.v1", [
        b"hepta.renewal.bound-supplied-x85.native-hidden.v1", KEEP.encode(), KEEP.encode(),
        fixed.encode(), sha(graph).encode(), state_order.encode(), sha(features).encode(),
        struct.pack("<Q", len(ids)),
    ])
    gate = {"graph_wire_hex": graph.hex(), "graph_sha256": sha(graph),
            "feature_f64_le_hex": features.hex(), "feature_sha256": sha(features),
            "state_ids": ids, "state_order_sha256": state_order,
            "feature_binding_sha256": binding, "minimum_gain_word": "0000000000000000",
            "require_all_states_nondecreasing": True}
    programs = {
        "KEEP_NOOP": [{"target": "readout", "rect": [0, 4, 0, 49],
                       "operation": {"opcode": "scale", "factor_word": "3ff0000000000000"}}],
        "ORIGINAL_SEALED_DIRECT": json.loads((source / "direct_program.json").read_bytes()),
    }
    requests = {}
    checkpoint = {"sha256": KEEP, "bytes_hex": parent.hex()}
    for case, program in programs.items():
        request = {"operation": "transact_neuron_charge244", "parent": checkpoint,
                   "anchor": checkpoint, "program": program, "gate": gate}
        path = out / (case + ".request.json")
        write_new(path, encode(request))
        requests[case] = pin(path)
    record = {"schema": "hepta.hidden-reuse.bound-request-pins.v1",
              "protocol_sha256": PROTOCOL, "baseline_binary_sha256": BASE_BINARY,
              "candidate_binary_sha256": NEW_BINARY, "native_inspection_no_forward": cost,
              "fixed_noneditable_model_semantics_sha256": fixed,
              "graph_sha256": sha(graph), "feature_sha256": sha(features),
              "state_order_sha256": state_order, "feature_binding_sha256": binding,
              "requests": requests, "model_evaluations": 0, "DP_evaluations": 0}
    write_new(out / "BOUND_REQUEST_PINS.json", encode(record) + b"\n")
    print(json.dumps(record), flush=True)


def normalize(response):
    value = copy.deepcopy(response)
    for key in ("named_source_binding_sha256", "complete_result_payload_sha256"):
        value.pop(key)
    for key in COUNTERS + ADDED:
        value["gate"].pop(key, None)
    return value


def check_retained(response, expectations, case, parent):
    gate = response["gate"]
    assert gate is not None, response.get("error")
    assert response["anchor_budget_pass"] is True
    for which, name in (("parent", "KEEP_NOOP"), ("candidate", case)):
        assert gate[which + "_hidden_f64_le_sha256"] == expectations["hidden_f64_le_sha256"]
        actions = b"".join(struct.pack("<q", a) for a in gate[which + "_actions"])
        assert sha(actions) == expectations[name]["action_i64le_sha256"], which + " actions differ"
        assert gate[which + "_logit_score_trace_sha256"] == expectations[name]["logit_score_trace_sha256"], which + " trace differs"
    assert gate["head_forwards"] == 1606 and gate["exact_policy_evaluations"] == 2
    assert gate["model_gradients"] == 0 and gate["new_worlds_generated"] == 0
    assert response["source_modified"] is False and response["live_pointer_changed"] is False
    if response["accepted"] is False:
        assert response["rollback_words_verified"] is True
        assert response["rollback_complete_source_bytes_verified"] is True
        assert bytes.fromhex(response["final_checkpoint_hex"]) == parent
        assert response["final_sha256"] == KEEP


def benchmark(root):
    source, out = root / "inputs", root / "actual_v1"
    assert not (out / "BENCHMARK_STARTED.json").exists(), "single execution only"
    protocol = json.loads((source / "PROTOCOL_v2.json").read_bytes())
    assert sha((source / "PROTOCOL_v2.json").read_bytes()) == PROTOCOL
    bindings = json.loads((out / "BOUND_REQUEST_PINS.json").read_bytes())
    expectations = json.loads((source / "RETAINED_EXPECTATIONS.json").read_bytes())
    parent = (source / "original_keep.json").read_bytes()
    binaries = {"baseline": root / "baseline_native", "candidate": root / "candidate_native_v3"}
    source_pins = {"baseline": sha((root / "baseline/SOURCE_BINDING.json").read_bytes()),
                   "candidate": sha((root / "candidate_v3/SOURCE_BINDING.json").read_bytes())}
    assert sha(binaries["baseline"].read_bytes()) == BASE_BINARY
    assert sha(binaries["candidate"].read_bytes()) == NEW_BINARY
    write_new(out / "BENCHMARK_STARTED.json", encode({"protocol_sha256": PROTOCOL,
              "harness_sha256": sha(pathlib.Path(__file__).read_bytes()),
              "retained_expectations": pin(source / "RETAINED_EXPECTATIONS.json"),
              "bound_requests": pin(out / "BOUND_REQUEST_PINS.json")}) + b"\n")
    rows, case_results = [], {}
    started = time.perf_counter()
    for case in protocol["request_cases"]:
        request = (out / (case + ".request.json")).read_bytes()
        assert {"bytes": len(request), "sha256": sha(request)} == bindings["requests"][case]
        reference = None
        for index, kind in enumerate(protocol["order"]):
            assert time.perf_counter() - started < protocol["budget"]["wall_seconds"]
            assert sum(row["child_CPU_seconds"] for row in rows) < protocol["budget"]["CPU_seconds"]
            response, row = invoke(binaries[kind], request, out, f"{case}_{index:02}_{kind}", 15)
            row.update(case=case, implementation=kind, pair=index // 2)
            rows.append(row)
            (out / "ROWS.json").write_bytes(encode(rows) + b"\n")
            assert response["named_source_binding_sha256"] == source_pins[kind]
            check_retained(response, expectations, case, parent)
            if case == "KEEP_NOOP":
                assert response["accepted"] is False and response["gate"]["root_relation"] == "equal"
            count = 803 if kind == "candidate" else 1606
            assert response["gate"]["hidden_forwards"] == count
            for key in COUNTERS[1:]:
                assert response["gate"][key] == count * 48
            if kind == "candidate":
                assert response["gate"][ADDED[0]] is True
                assert isinstance(response["gate"][ADDED[1]], str)
            else:
                assert all(key not in response["gate"] for key in ADDED)
            normalized = normalize(response)
            if reference is None:
                reference = normalized
            else:
                assert normalized == reference, "unpermitted complete result difference"
            print(json.dumps({**row, "accepted": response["accepted"],
                  "hidden_forwards": count, "retained_words_and_actions_match": True}), flush=True)
        gate = reference["gate"]
        case_rows = [row for row in rows if row["case"] == case]
        statistics_by_kind = {}
        for kind in binaries:
            group = [r for r in case_rows if r["implementation"] == kind]
            statistics_by_kind[kind] = {metric: {"median": statistics.median(r[metric] for r in group),
                                               "min": min(r[metric] for r in group),
                                               "max": max(r[metric] for r in group),
                                               "sum": sum(r[metric] for r in group)}
                                        for metric in ("wall_seconds", "child_CPU_seconds")}
        pairs = []
        for pair in range(5):
            group = {r["implementation"]: r for r in case_rows if r["pair"] == pair}
            pairs.append({metric + "_candidate_over_baseline": group["candidate"][metric] / group["baseline"][metric]
                          for metric in ("wall_seconds", "child_CPU_seconds")})
        case_results[case] = {"accepted": reference["accepted"], "outcome": reference["outcome"],
                              "root_relation": gate["root_relation"], "root_gain": gate["root_gain"],
                              "positive_states": gate["positive_states"], "equal_states": gate["equal_states"],
                              "negative_states": len(gate["negative_states"]),
                              "candidate_sha256": reference["candidate_sha256"],
                              "final_sha256": reference["final_sha256"],
                              "normalized_result_sha256": sha(encode(reference)),
                              "complete_result_equivalence": True,
                              "retained_H_actions_logits_scores_exact": True,
                              "statistics": statistics_by_kind, "paired_ratios": pairs}
    result = {"schema": "hepta.hidden-reuse.actual-native-regression.v1", "status": "PASS",
              "protocol_sha256": PROTOCOL, "cases": case_results, "executed_transactions": len(rows),
              "complete_transaction_child_CPU_seconds": sum(row["child_CPU_seconds"] for row in rows),
              "sum_transaction_wall_seconds": sum(row["wall_seconds"] for row in rows),
              "harness_elapsed_wall_seconds": time.perf_counter() - started,
              "new_worlds": 0, "new_quality_independence_claimed": False,
              "new_weight_search": 0, "gradients": 0}
    assert result["complete_transaction_child_CPU_seconds"] <= protocol["budget"]["CPU_seconds"]
    assert result["harness_elapsed_wall_seconds"] <= protocol["budget"]["wall_seconds"]
    write_new(out / "RESULTS.json", encode(result) + b"\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    {"prepare": prepare, "benchmark": benchmark}[sys.argv[1]](pathlib.Path(sys.argv[2]))
