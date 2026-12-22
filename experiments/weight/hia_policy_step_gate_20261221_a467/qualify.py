# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
import argparse
from fractions import Fraction
import gzip
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time
from contract import MAX_ROWS, MAX_START, OUT_BYTES, TARGET, pack, reference
from generate import source_text
from native_buffers import Native

ARMS = ("utility_minimum_norm_read49", "cost_minimum_norm_read49", "utility_dual2000_read49", "cost_dual2000_read49")


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def save(path, value):
    raw = value if isinstance(value, bytes) else (json.dumps(value, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()
    with path.open("xb") as f:
        f.write(raw)
    if path.read_bytes() != raw:
        raise RuntimeError("readback mismatch")


def load_outputs(root):
    raw = (root/"OUTPUT_MANIFEST.json").read_bytes()
    files = {item["name"]: {k: item[k] for k in ("bytes", "sha256")} for item in json.loads(raw)}
    def read(name):
        data = (root/name).read_bytes()
        if pin(data) != files[name]:
            raise ValueError("frozen output changed: "+name)
        return data
    return read, pin(raw)


def frozen_cases(study):
    cases = []
    def add(name, wire, kind, outlen=OUT_BYTES):
        status, expected = reference(wire, outlen)
        cases.append({"name": name, "wire": wire, "kind": kind, "status": status, "expected": expected})
    data, data_manifest = load_outputs(study/"data")
    fit, fit_manifest = load_outputs(study/"fit_padded")
    records_raw = data("STATE_RECORDS.json.gz")
    records = json.loads(gzip.decompress(records_raw))
    parent_raw = data("E6_MODEL.json.gz")
    parent = json.loads(gzip.decompress(parent_raw))
    fit_result = json.loads(fit("RESULT.json"))
    if fit_result["completed"] is not True or len(records) != 12656:
        raise ValueError("required completed actual READ-legal dataset absent")
    signs = []
    for row in records:
        values = [Fraction(row[part][law]) for part in ("utility_advantages", "call_advantages") for law in ("learned", "independent")]
        signs.append([0 if value < 0 else 2 if value > 0 else 1 for value in values])
    identity = {"data_manifest": data_manifest, "fit_manifest": fit_manifest,
                "records": pin(records_raw), "parent_model": pin(parent_raw),
                "fit_protocol": pin((study/"FIT_PROTOCOL_PADDED.json").read_bytes()), "arms": {}}
    for arm in ARMS:
        model_raw = fit(arm+"/PROPOSED_MODEL.json")
        model = json.loads(model_raw)
        n0, n1 = parent["network"], model["network"]
        if n0["w1"] != n1["w1"] or n0["b1"] != n1["b1"]:
            raise ValueError("hidden representation changed")
        for j in (0, 2, 3):
            if n0["w2"][j] != n1["w2"][j] or n0["b2"][j] != n1["b2"][j]:
                raise ValueError("nonREAD output changed")
        actions = fit(arm+"/READ_LEGAL_ACTIONS.u8")
        if len(actions) != len(records):
            raise ValueError("actual action vector incomplete")
        rows = []
        for ordinal, (row, action, sign) in enumerate(zip(records, actions, signs)):
            if action not in (row["parent"], row["alternative"]):
                raise ValueError("action outside the declared READ/nonREAD family")
            legal = sum(1 << a for a, value in enumerate(row["mask"]) if value)
            rows.append([ordinal, legal, row["parent"], action]+(sign if action != row["parent"] else [1, 1, 1, 1]))
        for start in range(0, len(rows), MAX_ROWS):
            add(arm+"_"+str(start), pack(rows[start:start+MAX_ROWS], start), "actual_saved_proposed_model")
        identity["arms"][arm] = {"proposed_model": pin(model_raw), "saved_actual_actions": pin(actions),
                                  "full_development_admission": fit_result["arms"][arm]["admitted"]}
    good = [[0, 63, 1, 2, 2, 2, 1, 1], [1, 63, 1, 1, 1, 1, 1, 1]]
    valid = pack(good)
    add("positive_both_laws_no_extra_calls", valid, "functional")
    add("no_action_changes_nonregression_only", pack([[0, 63, 1, 1, 1, 1, 1, 1]]), "functional")
    add("utility_pass_cost_fails", pack([[0, 63, 1, 2, 2, 2, 2, 1]]), "functional")
    add("one_law_utility_fails", pack([[0, 63, 1, 2, 0, 2, 1, 1]]), "functional")
    for name, offset, word in (("magic", 0, 0), ("version", 8, 2), ("zero_rows", 16, 0),
                               ("too_many_rows", 16, MAX_ROWS+1), ("start_overflow", 24, MAX_START+1),
                               ("reserved_header", 56, 1), ("last_state_gap", 128, 3),
                               ("last_bad_mask", 136, 64), ("last_illegal_old", 144, 8),
                               ("last_illegal_new", 152, 8), ("last_bad_sign", 160, 3),
                               ("unchanged_nonzero_advantage", 160, 0)):
        wire = bytearray(valid)
        struct.pack_into("<Q", wire, offset, word)
        add(name, bytes(wire), "refusal")
    add("masked_out_action", pack([[0, 2, 1, 2, 2, 2, 1, 1]]), "refusal")
    for name, wire, outlen in (("short_header", valid[:63], OUT_BYTES), ("short_body", valid[:-1], OUT_BYTES),
                               ("long_body", valid+b"\0", OUT_BYTES), ("short_output", valid, OUT_BYTES-1)):
        add(name, wire, "refusal", outlen)
    add("maximum_rows_and_state_ids", pack([[MAX_START+i, 63, 1, 2, 2, 2, 0, 1] for i in range(MAX_ROWS)], MAX_START), "boundary")
    return cases, identity


def main():
    parser = argparse.ArgumentParser()
    for name in ("study", "compiler", "output"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    started, cpu = time.monotonic_ns(), time.process_time_ns()
    cases, identity = frozen_cases(args.study)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    own = Path(__file__).resolve().parent
    source = source_text().encode()
    if source != (own/"step_gate.hepta").read_bytes():
        raise ValueError("generated HIA source changed")
    sources = {name: pin((own/name).read_bytes()) for name in
               ("contract.py", "generate.py", "native_buffers.py", "qualify.py", "step_gate.hepta")}
    save(output/"PROTOCOL.json", {"schema": "hepta.policy-step-sign-native-gate.v1", "inputs": identity,
         "sources": sources, "cases": len(cases), "new_model_forwards": 0,
         "interpretation": "Sufficient fixed-DAG nonregression checks from exact host-derived signs; not global NDU or new-world proof",
         "production_adoption": False, "live_MCP_deployment": False})
    frozen = []
    for i, case in enumerate(cases):
        save(output/("%02d.input.bin" % i), case["wire"])
        save(output/("%02d.expected.bin" % i), case["expected"])
        frozen.append({"name": case["name"], "kind": case["kind"], "expected_status": case["status"],
                       "wire": pin(case["wire"]), "expected": pin(case["expected"])})
    save(output/"FROZEN_CASES.json", frozen)
    save(output/"SOURCE.hepta", source)
    sys.path.insert(0, str(args.compiler.resolve()))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_native import emit_program_machine, compile_program_machine
    program = assemble_program(source)
    machine = emit_program_machine(program, foreign_buffer_exports=((TARGET, 1 << 20),))
    save(output/"CORE.json", program.canonical_bytes)
    save(output/"MACHINE.o", machine.object_bytes)
    commands = []
    build = compile_program_machine(machine, program=program, output=output/"gate.so", linker="/usr/bin/ld",
                                    timeout_seconds=30, command_log=commands)
    save(output/"BUILD.json", build)
    save(output/"LINK_COMMANDS.json", commands)
    if set(build["binary_inventory"]["unresolved_imports"]) - {"abort"}:
        raise RuntimeError("unexpected native import")
    native = Native(output/"gate.so", TARGET)
    calls = []
    for case in cases:
        observed = native.call(case["wire"], case["expected"])
        passed = (observed["return_u64"] == case["status"] and observed["abi_high_word"] == 0 and
                  observed["input_unchanged"] and observed["complete_output_and_canaries_match"])
        record = {"name": case["name"], "kind": case["kind"], "passed": passed, **observed}
        if case["status"] == 0:
            record["verified_output_words"] = list(struct.unpack("<10Q", case["expected"]))
        calls.append(record)
        if not passed:
            save(output/"FAILED_CALLS.json", calls)
            raise RuntimeError("native gate mismatch: "+case["name"])
    save(output/"CALLS.json", calls)
    actual = {}
    for arm in ARMS:
        matching = [r for r in calls if r["name"].startswith(arm+"_")]
        totals = [sum(r["verified_output_words"][i] for r in matching) for i in range(2, 9)]
        n, changes, u0, u1, c0, c1, positive = totals
        if n != 12656:
            raise RuntimeError("incomplete actual state coverage")
        actual[arm] = {"READ_legal_states": n, "actual_action_changes": changes,
                       "negative_utility_advantage_learned": u0, "negative_utility_advantage_independent": u1,
                       "positive_call_advantage_learned": c0, "positive_call_advantage_independent": c1,
                       "positive_utility_both_laws_states": positive,
                       "utility_nonregression_sufficient_condition": u0 == 0 and u1 == 0,
                       "utility_and_call_sufficient_condition": u0 == 0 and u1 == 0 and c0 == 0 and c1 == 0}
    compiler_root = args.compiler.resolve()
    loaded = {}
    for name, module in tuple(sys.modules.items()):
        file = getattr(module, "__file__", None)
        if file and (name == "hepta" or name.startswith("hepta.")):
            file = Path(file).resolve()
            loaded[str(file.relative_to(compiler_root))] = pin(file.read_bytes())
    compiler_commit = subprocess.run(["git", "-C", str(compiler_root), "rev-parse", "HEAD"],
                                     capture_output=True, text=True, check=True).stdout.strip()
    result = {"passed": True, "cases": len(cases), "refusal_cases": sum(c["status"] != 0 for c in cases),
              "actual_models": actual, "actual_state_rows_across_models": 4*12656,
              "artifact": {"bytes": build["artifact_bytes"], "sha256": build["artifact_sha256"]},
              "compiler_commit_observed": compiler_commit, "loaded_compiler_sources": loaded,
              "inputs": identity, "new_model_forward_calls": 0, "new_BP_steps": 0,
              "native_call_wall_ns": sum(r["call_wall_ns"] for r in calls),
              "whole_wall_ns": time.monotonic_ns()-started, "driver_CPU_ns": time.process_time_ns()-cpu,
              "production_adoption": False, "live_MCP_deployment": False,
              "scope": "Exact sign scan in HIA; rational DAG computation and model/source authenticity remain host responsibilities"}
    save(output/"RESULT.json", result)
    print(json.dumps({k: result[k] for k in ("passed", "cases", "refusal_cases", "actual_models", "artifact", "whole_wall_ns")}, sort_keys=True))


if __name__ == "__main__":
    main()
