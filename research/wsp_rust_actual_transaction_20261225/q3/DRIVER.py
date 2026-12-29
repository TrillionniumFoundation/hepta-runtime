"""Fixed actual-data qualification for the published v3 native controller.

All 48 original inputs are admitted by unchanged validate_cache/validate_v2.
No fixture hooks, model forward, gradient step, live model slot or checkpoint
write is used. The route uses the official HIA service through the real
Rust MCP/socket transport is qualified here in a fresh private service.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import resource
import signal
import sys
import time
import traceback


def pin(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def read_pinned(desc):
    p = Path(desc["path"])
    assert p.is_absolute() and not p.is_symlink() and ".." not in p.parts
    raw = p.read_bytes()
    assert pin(raw) == {k: desc[k] for k in ("bytes", "sha256")}, str(p)
    return raw


def save(path, value):
    raw = value if type(value) is bytes else (json.dumps(value, sort_keys=True, indent=2) + "\n").encode()
    with path.open("xb") as f:
        f.write(raw)
        f.flush()
        os.fsync(f.fileno())
    return {"path": str(path), **pin(raw)}


def source_closure(protocol, original):
    """Re-admit the exact compiler package and its historical support closure."""
    from weight_runtime.native_factory import hepta_source_identity
    numerical = json.loads(read_pinned(original["original_numerical_protocol"]))
    assert original["hepta_source"] == protocol["hepta_source"]
    assert original["hepta_package_sha256"] == numerical["hepta_package_sha256"]
    source = Path(protocol["hepta_source"])
    assert hepta_source_identity(source) == original["hepta_package_sha256"]
    watched = {}
    for name, identity in numerical["hepta_support_sources"].items():
        desc = {"path": str(source / name), **identity}
        read_pinned(desc)
        watched[desc["path"]] = identity
    dependencies = original["dependencies"]
    assert dependencies["root"] == numerical["dependencies"]["root"] == protocol["dependency_provenance"]["historical_root"]
    assert protocol["dependencies"] == str(Path(__file__).resolve().parent / "dependencies")
    assert dependencies["active_files"] == numerical["dependencies"]["active_files"]
    inventory = json.loads(read_pinned(dependencies["inventory"]))
    root = Path(protocol["dependencies"])
    actual = sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())
    assert actual == sorted(dependencies["active_files"])
    for name in actual:
        path = root / name
        assert path.resolve(strict=True) == path
        identity = {k: inventory["files"][name][k] for k in ("bytes", "sha256")}
        read_pinned({"path": str(path), **identity})
        watched[str(path)] = identity
    for desc in protocol["implementation_files"].values():
        read_pinned(desc)
        watched[desc["path"]] = {k: desc[k] for k in ("bytes", "sha256")}
    read_pinned(protocol["runtime_binary"])
    watched[protocol["runtime_binary"]["path"]] = {k:protocol["runtime_binary"][k] for k in ("bytes","sha256")}
    return {"hepta_package_sha256": original["hepta_package_sha256"], "support_files": watched}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", required=True, type=Path)
    parser.add_argument("--protocol-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    assert sys.flags.isolated and sys.flags.no_site and sys.version_info[:3]==(3,14,4)
    sys.dont_write_bytecode = True
    protocol_raw = args.protocol.read_bytes()
    assert pin(protocol_raw)["sha256"] == args.protocol_sha256
    protocol = json.loads(protocol_raw)
    assert protocol["schema"] == "hepta.weight.actual-native-rust-transaction-qualification.v1"
    assert protocol["max_owned_calls"] == 218 and protocol["max_admission_native_calls"] == 4
    assert protocol["max_admission_Core_calls"] == 4
    assert read_pinned(protocol["driver"]) == Path(__file__).read_bytes()
    for desc in protocol["implementation_files"].values():
        read_pinned(desc)
    original = json.loads(read_pinned(protocol["original_quality_protocol"]))
    assert len(original["input_files"]) == 48
    output = Path(protocol["output"])
    assert output.is_absolute() and not output.exists()
    output.mkdir(mode=0o700, parents=False, exist_ok=False)
    wall, cpu = time.monotonic(), time.process_time()
    for key in list(os.environ):
        if key.startswith("HEPTA_"):
            del os.environ[key]
    sys.path[:0] = [str(Path(__file__).resolve().parent), protocol["hepta_source"], protocol["worker_source"], protocol["dependencies"]]
    from weight_runtime.transport import package_identity
    from rust_route import run as run_rust_route
    from weight_runtime.artifacts import PathPolicy
    from weight_runtime.errors import canonical, digest, loads, WeightError
    from weight_runtime.native_lifecycle import NativeOwnedSession, TRANSACTION_SCHEMA
    from weight_runtime.native_quality import (
        CONTRACT_SCHEMA as QUALITY_CONTRACT_SCHEMA, CANDIDATE_KIND, PROFILES, FUNCTION,
        ADAPTER_INPUT, FIXED_GATES, ORIGINAL_INPUTS, CACHE_INPUTS, candidate_metadata,
        candidate_key, read_bound, validate_cache, validate_v2,
    )
    from weight_runtime.native_transaction import (
        NativeEditTransaction, CONTRACT_SCHEMA, ANALYSIS_KIND, PATCH_FUNCTION, _patch,
    )
    policy = PathPolicy(protocol["input_roots"] + [str(output)], str(output))
    journal = (output / "tool_calls.jsonl").open("xb")
    service = native = None
    result = {"passed": False, "phase": "actual_scientific_admission", "protocol": pin(protocol_raw),
              "actual_original_72_data": True, "actual_checkpoint_slice": True,
              "scientific_cache_admission_fixture": False, "Rust_MCP_route_qualified": False,
              "live_model_write": False, "production_adopt": False, "whole_model_forwards": 0,
              "backward_steps": 0, "published_controller_commit": protocol["runtime_commit"]}

    def record(value):
        journal.write(canonical(value) + b"\n")
        journal.flush()
        os.fsync(journal.fileno())

    def expired(*_):
        raise TimeoutError("fixed actual-data native transaction qualification deadline")

    signal.signal(signal.SIGALRM, expired)
    signal.alarm(540)
    try:
        source_before = source_closure(protocol, original)
        save(output / "SOURCE_CLOSURE_BEFORE.json", source_before)
        original_files = original["input_files"]
        files = original_files
        assert set(files) == set(ORIGINAL_INPUTS) | set(CACHE_INPUTS)
        raw = {name: read_bound(policy, desc) for name, desc in files.items()}
        capture, qualified = loads(raw["capture_result"]), loads(raw["qualified_result"])
        quality_contract = {"schema": QUALITY_CONTRACT_SCHEMA, "input_files": files,
                            "function_cache_key_sha256": digest(capture["function_cache_key"]),
                            "decision_evidence_key_sha256": digest(qualified["decision_evidence_key"]),
                            "gates": FIXED_GATES, "candidates": {}}
        bound = validate_cache(raw, quality_contract)
        labels, records = validate_v2(raw, bound)
        assert len(labels) == 72 and set(records) == set(PROFILES)
        (output / "admin_inputs").mkdir(mode=0o700)
        files = {name:save(output / "admin_inputs" / (name+".private.bin"),value) for name,value in raw.items()}
        quality_contract["input_files"] = files
        save(output / "ACTUAL_INPUTS_BEFORE.json", {k: pin(v) for k, v in raw.items()})
        save(output / "SOURCE_ADAPTER.safetensors", raw["source_adapter"])
        save(output / "EXPECTED_STAGE.safetensors", raw["stage_adapter"])
        patch_source = read_bound(policy, protocol["patch_source"])
        patch_descriptor = save(output / "admin_inputs/P321.hia", patch_source)
        assert pin(raw["kernel_source"]) == protocol["quality_kernel"]
        save(output / "SCIENTIFIC_ADMISSION.json", {
            "passed": True, "input_roles": len(raw), "rows": len(labels),
            "function_cache_key_sha256": quality_contract["function_cache_key_sha256"],
            "decision_evidence_key_sha256": quality_contract["decision_evidence_key_sha256"],
            "original_native_image": qualified["native_image"],
            "adapters": {n: pin(raw[ADAPTER_INPUT[n]]) for n in PROFILES},
            "native_calls": 0, "model_forwards": 0, "v2_recomputed": 0,
        })
        # Importing the service happens only after the actual scientific inputs
        # pass the complete production provenance and historical-v2 predicates.
        from hepta.hia_agent_service import HIAAgentService
        from tools.hia_agent_native_qualification import Session, ToolClient
        result["phase"] = "native_kernel_admission"
        service = HIAAgentService(output / "service", artifact_roots=(str(output),))
        client = ToolClient(service.call, validate=True, journal=record)
        builds = {}
        admission_counts = {"Core":0,"native":0}
        parent, stage = raw["source_adapter"], raw["stage_adapter"]
        patch_input = _patch(parent[472:], stage[472:])
        quality_input = raw["BASE"][:8] + raw["T"][:4] + parent[728:736]
        admissions = (
            ("patch", patch_source, PATCH_FUNCTION, [patch_input, parent[472:]], stage[472:]),
            ("quality", raw["kernel_source"], FUNCTION, [quality_input, bytes(8)], raw["baseline_logits"][:8]),
        )
        for name, source, function, inputs, expected_output in admissions:
            sess = Session(client, prefix="actual-transaction/" + name)
            expected_buffers = [
                {"argument": i, "kind": "readbuf" if i == 0 else "mutbuf", "byte_length": len(b),
                 "sha256": pin(b)["sha256"]}
                for i, b in enumerate((inputs[0], expected_output))
            ]
            workload = {"schema": "hepta.hia.agent.workload.v2",
                        "foreign_buffer_exports": [{"function": function, "max_buffer_bytes": 128 if name == "quality" else 131072}],
                        "cases": [{"function": function, "arguments": [{"bytes_hex": x.hex()} for x in inputs],
                                   "expected": {"status": "returned", "values": [0], "buffers": expected_buffers}}],
                        "warmup_iterations": 0, "repetitions": 1}
            sess.freeze(workload, budget={"max_candidates": 2, "max_total_wall_ms": 90000, "max_native_wall_ms": 10000})
            candidate = sess.import_program(source.decode(), format="hia-asm.v1")
            core = sess.verify(candidate)
            build = sess.emit(candidate, receipts=[core["verification_receipt"]])
            encoding = sess.encoding(candidate, build)
            assert all(x["status"] == "proved" for x in encoding["checks"])
            image, metadata = service.store.get(build["native_artifact"], kind="native")
            if name == "quality":
                assert pin(image) == qualified["native_image"], "fresh image differs from original numerical qualification"
            assert pin(image) == protocol["expected_native_images"][name], "image differs from previous actual-data qualification"
            receipts = [core["verification_receipt"], encoding["verification_receipt"]]
            evaluation = sess.evaluate(build, build, receipts=receipts)
            assert evaluation["outcome"] == "unchanged" and evaluation["termination_confirmed"] is True
            assert evaluation["planned_workload_complete"] is True
            measurements = loads(service.store.get(evaluation["measurements"],kind="measurements")[0])
            for side in ("baseline","candidate"):
                for kind,entry in (("Core",measurements["reference_runs"][side]),("native",measurements["native_runs"][side]["normal"])):
                    assert entry["termination_confirmed"] is True and entry["report"]["complete"] is True
                    assert entry["report"]["completed_cases"]==1 and entry["report"]["warmup"]==0
                    admission_counts[kind]+=1
            slot = "actual-transaction/" + name
            adoption = client.result("hia_adopt", sess.arguments(
                target_slot=slot, expected_current={"generation": "0", "epoch": "0"},
                candidate_artifact=build["native_artifact"], evaluation_receipt=evaluation["evaluation_receipt"],
                verification_receipts=receipts))
            builds[name] = {"source": pin(source), "image": pin(image), "metadata": metadata,
                            "artifact": build["native_artifact"], "generation": adoption["current"]["generation"],
                            "slot": slot, "core": core, "build": build, "encoding": encoding,
                            "evaluation": evaluation, "adoption": adoption}
            save(output / (name + "_admission.json"), builds[name])
        assert admission_counts == {"Core":4,"native":4}
        save(output / "ADMISSION_COUNTS.json", admission_counts)
        result["phase"] = "bind_actual_transaction"
        for name in PROFILES:
            metadata = candidate_metadata(name, bound["pins"])
            artifact = service.store.put(raw[ADAPTER_INPUT[name]], CANDIDATE_KIND, metadata)
            quality_contract["candidates"][name] = {"key": candidate_key(name, artifact, metadata),
                                                     "artifact": artifact, "metadata": metadata}
        q, p = builds["quality"], builds["patch"]
        quality_contract["kernel"] = {"function": FUNCTION, "source_sha256": q["source"]["sha256"],
                                      "native_image": q["image"], "signature": q["metadata"]["signatures"][FUNCTION],
                                      "abi_sha256": digest(q["metadata"]["signatures"])}
        quality_descriptor = save(output / "admin_inputs/quality_contract.json", canonical(quality_contract))
        contract = {"schema": CONTRACT_SCHEMA, "quality_contract_sha256": quality_descriptor["sha256"],
                    "candidates": {n: quality_contract["candidates"][n]["key"] for n in PROFILES},
                    "kernel_source": patch_descriptor, "allowed_words": [64, 65],
                    "patch_kernel": {"function": PATCH_FUNCTION, "source_sha256": p["source"]["sha256"],
                                     "native_image": p["image"], "signature": p["metadata"]["signatures"][PATCH_FUNCTION],
                                     "abi_sha256": digest(p["metadata"]["signatures"]),
                                     "metadata_sha256": digest(p["metadata"])}}
        descriptor = save(output / "admin_inputs/transaction_contract.json", canonical(contract))
        profile = {"schema": TRANSACTION_SCHEMA,
                   "worker_package_sha256": package_identity(Path(protocol["worker_entry"]["path"]))["package_sha256"],
                   "program_manifest_sha256": q["source"]["sha256"],
                   "control_profile_sha256": bound["decision_key"]["profile_id"],
                   "evidence_sha256": bound["pins"]["qualified_result"]["sha256"],
                   "parameter_sha256": bound["pins"]["source_adapter"]["sha256"],
                   "quality_contract_sha256": quality_descriptor["sha256"],
                   "transaction_contract_sha256": descriptor["sha256"],
                   "services": {"s": {"state_root": str(service.store.root), "implementation": service.identities}},
                   "roles": {n: {"service": "s", "target_slot": b["slot"], "expected_generation": b["generation"],
                                  "expected_artifact": b["artifact"], "functions": [PATCH_FUNCTION if n == "patch" else FUNCTION]}
                             for n, b in builds.items()},
                   "max_native_invocations": 218, "max_cleanup_attempts": 1}
        save(output / "TYPED_PROFILE.json", profile)
        service.close(); service = None
        result["phase"] = "actual_Rust_MCP_transaction"
        route = run_rust_route(output,protocol,profile,contract,descriptor,quality_descriptor,parent,stage)
        assert route["passed"] is True
        answer = route["answer"]
        after = {name:read_bound(policy,desc) for name,desc in original_files.items()}
        assert after == raw and {name:read_bound(policy,desc) for name,desc in files.items()} == raw
        save(output / "ACTUAL_INPUTS_AFTER.json", {k:pin(v) for k,v in after.items()})
        source_after = source_closure(protocol,original)
        assert source_after == source_before
        save(output / "SOURCE_CLOSURE_AFTER.json",source_after)
        assert "torch" not in sys.modules and "numpy" not in sys.modules
        result.update(passed=True,phase="complete",Rust_MCP_route_qualified=True,
                      native_owned_calls=218,admission_calls=admission_counts,total_native_calls=222,
                      baseline_decision=answer["baseline_quality"]["decision"],stage_decision=answer["stage_quality"]["decision"],
                      inverse_decision=answer["inverse_quality"]["decision"],transaction_status=answer["status"],
                      full_adapter_restored=True,restored_adapter_bytes=len(parent),actual_input_roles=48,actual_72_rows=True,
                      full_inputs_before_after_equal=True,complete_source_closure_before_after_equal=True,
                      leases_released=2,active_leases=0,pending_calls=0,replay_additional_calls=0,
                      changed_content_rejected=True,scientific_quality_improvement_claimed=False,
                      rust_runtime_commit=protocol["rust_runtime_commit"],rust_binary=protocol["runtime_binary"],
                      native_journal=route["native_root"],worker_terminal=route["worker_terminal"],
                      resource_scope="separately supervised coordinator/worker/Rust clients; not a single whole-host cap")
    except BaseException as e:
        result.update(passed=False, error_type=type(e).__name__, error_message=str(e)[:2048])
        save(output / "FAILURE.txt", traceback.format_exc().encode())
    finally:
        signal.alarm(0)
        if service is not None:
            try:
                states = service.store.db.execute("SELECT state, count(*) AS n FROM hia_owned_lease_calls_v1 GROUP BY state").fetchall()
                result["observed_owned_call_states"] = {row["state"]: row["n"] for row in states}
            except Exception as counter_error:
                result["call_counter_unavailable"] = str(counter_error)[:256]
        # UNKNOWN is retained. This finalizer does not create another owner,
        # replay a failed call or issue cleanup after an unresolved operation.
        if native is not None:
            native.detach()
        if service is not None:
            service.close()
        journal.close()
        result.update(wall_seconds=time.monotonic() - wall, coordinator_cpu_seconds=time.process_time() - cpu,
                      children_user_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_utime,
                      children_system_seconds=resource.getrusage(resource.RUSAGE_CHILDREN).ru_stime)
        save(output / "RESULT.json", result)
        print(json.dumps({k: result.get(k) for k in ("passed", "phase", "error_type", "error_message", "native_owned_calls", "wall_seconds")}))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
