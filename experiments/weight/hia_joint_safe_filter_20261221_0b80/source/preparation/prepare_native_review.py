"""Metadata-only assembly: no compiler, generator, reference or harness imports."""
from pathlib import Path
import ast
import hashlib
import json

HERE = Path(__file__).parent
REMOTE = "/home/qian-qi/wsp0b80-hia-joint-safe-filter-v1"


def enc(x):
    return (json.dumps(x, sort_keys=True, indent=2, allow_nan=False)+"\n").encode()


def pin(path, remote):
    raw = path.read_bytes()
    return {"path": remote, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def constant(node):
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [constant(x) for x in node.elts]
    if isinstance(node, ast.Dict):
        return {constant(k): constant(v) for k, v in zip(node.keys, node.values)}
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.LShift):
        return constant(node.left) << constant(node.right)
    raise ValueError("literal-only resource AST")


def main():
    prep = json.loads((HERE/"PREPARATION_PROTOCOL_FROZEN.json").read_text())
    manifests = json.loads((HERE/"prepared_inputs/OUTPUT_MANIFEST.json").read_text())
    cases = json.loads((HERE/"prepared_inputs/CASES_FROZEN.json").read_text())
    host = json.loads((HERE/"prepared_inputs/HOST_AND_LINKER.json").read_text())
    sources = []
    for name in ["run_qualification.py", "qualification_io.py", "qualification_build.py", "native_filter.py"]:
        ast.parse((HERE/name).read_bytes())
        sources.append(pin(HERE/name, REMOTE+"/"+name))
    tree = ast.parse((HERE/"run_qualification.py").read_bytes())
    rn = next(n.value for n in tree.body if isinstance(n, ast.Assign) and
              any(isinstance(t, ast.Name) and t.id == "RESOURCES" for t in n.targets))
    prepared = [{"path": REMOTE+"/prepared_inputs/"+x["name"],
                 "bytes": x["bytes"], "sha256": x["sha256"]} for x in manifests]
    prepared.append(pin(HERE/"prepared_inputs/OUTPUT_MANIFEST.json",
                        REMOTE+"/prepared_inputs/OUTPUT_MANIFEST.json"))
    by_name = {Path(x["path"]).name: x for x in prepared}
    assert len(cases) == 40 and sum(x["status"] == 0 for x in cases) == 12
    assert len(prep["compiler"]) == 52 and len(prepared) == 87
    for case in cases:
        for role in ("input", "expected"):
            x = case[role]
            assert {k: by_name[x["name"]][k] for k in ("bytes", "sha256")} == {
                k: x[k] for k in ("bytes", "sha256")}
    values = json.loads((HERE/"PREPARATION_H_TERMINAL_RECOVERY_RAW.json").read_text())
    def tool_json(record):
        value = record["value"]
        return value.get("structuredContent") or json.loads(next(x["text"] for x in value["content"]
                                                                 if x["type"] == "text"))
    state, streams = map(tool_json, values)
    assert state["job_id"] == "1a29d6b2cde-d253-9b11" and state["exit_code"] == 0
    assert state["output_durable"] and state["output_complete"] and state["terminal_publication_confirmed"]
    terminal = json.loads(streams["stdout"]["text"].splitlines()[-1])["terminal"]
    assert terminal["resource_pass"] and terminal["post_fsync_post_summary_flush"]
    protocol = {"schema": "hepta.joint-safe-filter.native-protocol.v1",
        "status": "DRAFT_NOT_AUTHORIZED", "execution_authorized": False,
        "native_authority": {"native_load_authorized": False,
                             "basis": "explicit_reviewed_operator_event", "max_calls": 40},
        "key": "wsp0b80-hia-joint-safe-filter-native-reviewed-once-v1", "target": "hia_joint_safe_filter_v1",
        "root": REMOTE, "output_root": REMOTE+"/native_once", "claim": REMOTE+"/NATIVE_CLAIM.json",
        "host": host, "resources": constant(rn), "runner_sources": sources,
        "compiler_sources": prep["compiler"], "prepared_pins": prepared,
        "compiler_implementation_sha256": "1bce6bd84adb214e8b26a4a0ca0cb842f9c174eaff04faf0b016634162bd4275",
        "cases": by_name["CASES_FROZEN.json"], "generated_hia": by_name["joint_safe_filter.hia"],
        "preparation_result": by_name["RESULT.json"],
        "preparation_protocol_sha256": "321e5fe68572d76d9eb09d6aceca45d31699c1bc92e4f7c7dc6d099f392dfa09",
        "preparation_evidence": {"job_id": state["job_id"], "durable_exit_code": 0,
            "raw_terminal_record": pin(HERE/"PREPARATION_H_TERMINAL_RECOVERY_RAW.json",
                                       str(HERE/"PREPARATION_H_TERMINAL_RECOVERY_RAW.json")),
            "actual_cost": terminal, "authority_scope": "outer reviewed evidence; not server-enforced by this harness"},
        "fixed_counts": {"cases": 40, "actual_axes": 8, "actual_states_each": 76984,
            "actual_wire_records": 615872, "synthetic_cases": 32, "success_cases": 12,
            "rejection_cases": 28, "compile_calls": 1, "ELF_loads": 1, "native_calls": 40,
            "mappings_created_and_closed": 80, "linker_processes": 2,
            "new_reference_generator_model_optimizer_DP_PMF_calls": 0},
        "numeric_scope": {"program_schema": "hepta.hia.program.v9", "word_semantics": "integers and bytes only",
            "max_N": 131072, "input_stride": 4, "header_bytes": 64,
            "native_qualification": "fixed byte-function and canary checks, no whole-backend proof",
            "external_gate_authenticity": "pinned upstream source/results, not inferred inside HIA",
            "borrowed_ABI": "live nonoverlapping input/output mappings; immutable input and exclusive output during call",
            "alias_guard": "host checks complete address intervals disjoint; input whole mapping mprotect read-only",
            "overlapping_raw_pointers_qualified": False,
            "live_v8_export": False, "automatic_model_adoption": False},
        "resource_scope": {"CPU_per_process_not_aggregate_hard": True,
            "aggregate_CPU_le_50_is_completion_acceptance": True,
            "H75_and_CPUQuota100_cover_process_group_wall_and_concurrency": True,
            "read_cap_is_harness_pin_and_readback_meter_not_loader_or_compiler_internal_I_O": True,
            "output_cap_prewrite_includes_linker_three_logical_file_reservation": True,
            "retained_partial_failure_may_be_incomplete_after_abort_SIGKILL_or_host_loss": True},
        "route_basis": "reuse fixed isolated ROG CPU/compiler and local GNU ld; no Rust build or GPU; original cloud UNKNOWN untouched",
        "completion_gate": "40 byte/status/canary passes + resource checks after final stdout flush + H durable exit 0 + complete logs",
        "nonclaims": ["no new risk DP or distribution computation", "no new model weights or forward",
                      "no inference that a safe filter improves score", "no native generation of risk masks",
                      "not live v8 buffer export", "not production deployment", "not all-input backend refinement"]}
    for filename, value in [("NATIVE_PROTOCOL_DRAFT.json", protocol), ("CALL_TABLE_FROZEN.json", cases)]:
        target = HERE/filename
        assert not target.exists(), filename
        target.write_bytes(enc(value))
    request = {"host": "rog", "executable": "/usr/bin/python3", "args": ["-I", "-S", "-B",
        REMOTE+"/run_qualification.py", "REPLACE_ONLY_WITH_REVIEWED_FROZEN_PROTOCOL_SHA256"],
        "cwd": REMOTE, "idempotency_key": protocol["key"], "cpu_quota_percent": 100,
        "memory_max_bytes": 512 << 20, "nice": 15, "timeout_seconds": 75}
    (HERE/"PREPARED_NATIVE_LAUNCH_DRAFT.json").write_bytes(enc(request))
    print(json.dumps({"draft": pin(HERE/"NATIVE_PROTOCOL_DRAFT.json", str(HERE/"NATIVE_PROTOCOL_DRAFT.json")),
                      "runner_sources": sources, "compiler_files": 52, "prepared_files": len(prepared),
                      "new_compile_native_calls": 0}, sort_keys=True))


if __name__ == "__main__":
    main()
