# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Stage both actual frozen residual heads, reject, and restore the fixed parent."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
from parameter_contract import *
from quality_contract import recover, SCOPE


def save(path, value):
    raw = value if type(value) is bytes else canonical(value)
    with Path(path).open("xb") as handle:
        handle.write(raw)
        handle.flush()
        os.fsync(handle.fileno())
    return pin(raw)


def main():
    wall, cpu = time.monotonic(), time.process_time()
    child0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    p = argparse.ArgumentParser()
    for name in ("compiler","compiler-identity","r2-root","runtime-root","science","fit",
                 "evaluation-root","private-output","receipt-output"):
        p.add_argument("--"+name,type=Path,required=True)
    args = p.parse_args()
    args.private_output.mkdir(parents=True,exist_ok=False)
    args.receipt_output.mkdir(parents=True,exist_ok=False)
    inputs = args.private_output/"inputs"
    inputs.mkdir()
    here = Path(__file__).resolve().parent
    record = dict(schema="hepta.wsp.risk159.owner-qualification.v1",scope=SCOPE,completed=False,
        new_Actor_calls=0,new_residual_head_forwards=0,new_teacher_DPs=0,new_worlds=0,
        new_weight_fits=0,gradient_steps=0,production_applied=False)
    save(args.receipt_output/"PRECHECK_INTENT.json",record)
    compiler_manifest = json.loads(args.compiler_identity.read_bytes())
    for name,expected in compiler_manifest["files"].items():
        assert pin((args.compiler/name).read_bytes()) == {k:expected[k] for k in ("bytes","sha256")}
    reused = json.loads((args.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    for name,expected in reused.items():
        assert pin((args.r2_root/name).read_bytes())["sha256"] == expected
    sys.path[:0] = [str(args.compiler.resolve()),str(args.r2_root/"owner"),str(args.r2_root/"ndu_budget")]
    from admitted_runtime import Runtime
    from profile_owner import FixedRisk159Owner, CONTROL_SHA, NAMESPACE
    from quality_gate import Risk159QualityGate, native_input
    from wsp_parameter_owner import OwnerRejected, wire
    from word_patch import TARGET as PATCH_TARGET, pack as patch_pack
    from generate_ndu_hia import TARGET as BUDGET_TARGET, source_text as budget_source
    from budget_contract import OUT_HEADER, OUT_ROW, reference
    profile_raw = (here/"parameter_freeze_v1/CONTROL_PROFILE.json").read_bytes()
    profile = json.loads(profile_raw)
    assert pin(profile_raw)["sha256"] == CONTROL_SHA
    policy,evidence = recover(args.science,args.evaluation_root,profile)
    assert canonical(policy) == (here/"parameter_freeze_v1/QUALITY_POLICY.json").read_bytes()
    assert canonical(evidence) == (here/"parameter_freeze_v1/FROZEN_EVIDENCE.json").read_bytes()
    candidates,plans,patch_cases = {},{},[]
    zeros = struct.unpack("<159Q",PARENT_BYTES)
    for label,(name,expected_sha) in PARAMETERS.items():
        raw = (args.fit/name).read_bytes()
        info = parameter_info(raw,expected_sha)
        assert info["changed_positive_zero_words"] == 159
        words = struct.unpack("<159Q",raw)
        edits = [[i,old,new] for i,(old,new) in enumerate(zip(zeros,words)) if old != new]
        inverse = [[i,new,old] for i,old,new in edits]
        candidates[label],plans[label] = raw,edits
        patch_cases += [(patch_pack(zeros,zeros,edits),1272),(patch_pack(words,words,inverse),1272)]
    budget_cases = [(native_input(policy,evidence,label,comparator,law)[0],OUT_HEADER+OUT_ROW)
        for label in PARAMETERS for comparator in policy["comparator_labels"] for law in policy["law_names"]]
    assert all(reference(raw,extent)[0] == 0 for raw,extent in budget_cases)
    record.update(control_profile_sha256=CONTROL_SHA,policy=policy,evidence=evidence,
        policy_sha256=digest(policy),evidence_sha256=digest(evidence),
        original_parameter_freeze=pin((here/"parameter_freeze_v1/FROZEN_PARAMETER_IDENTITIES.json").read_bytes()),
        compiler_manifest=pin(args.compiler_identity.read_bytes()),reused_sources=reused,
        planned_admission_native_calls=24,planned_owner_native_calls=12,
        source_pins={p.name:pin(p.read_bytes()) for p in here.glob("*.py")})
    save(args.receipt_output/"INTENT.json",record)
    save(inputs/"CONTROL_PROFILE.json",profile)
    save(inputs/"FROZEN_EVIDENCE.json",evidence)
    save(inputs/"word_plans.private.json",plans)
    runtime,owners,transactions = None,[],[]
    try:
        runtime = Runtime(args.compiler,args.private_output,inputs,save)
        patch_slot = runtime.admit("word-patch",(args.r2_root/"owner/word_patch.hepta").read_text(),PATCH_TARGET,patch_cases)
        budget_slot = runtime.admit("finite-budget",budget_source(),BUDGET_TARGET,budget_cases)
        patch_lease,budget_lease = runtime.open_service((patch_slot,budget_slot))
        parent_ref = runtime.capture("parent.private.f64le",PARENT_BYTES)
        def missing(_):
            raise RuntimeError("trusted quality validator is not installed")
        owner = FixedRisk159Owner(args.private_output/"owner.private.sqlite3",runtime,
            quality_validator=missing,control_profile=profile)
        owners.append(owner)
        holder = {"owner":owner}
        identity = owner.identity()
        binding = dict(schema="hepta.wsp.risk159.owner-binding.v1",namespace=NAMESPACE,
            parameter_owner=identity,control_profile=profile,control_profile_sha256=CONTROL_SHA,
            parameter_words=159,mutable_domain=list(range(159)),initial_parent_sha256=PARENT_SHA,
            policy_sha256=digest(policy),evidence_sha256=digest(evidence),
            patch_lease=patch_lease,selection_lease=budget_lease)
        save(args.private_output/"OWNER_BINDING.private.json",binding)
        observations = []
        def sink(label,comparator,law,raw,decoded,invocation):
            name=label+"-"+comparator+"-"+law
            save(args.private_output/(name+".input.private.bin"),raw)
            observations.append(dict(candidate=label,comparator=comparator,law=law,
                input=pin(raw),selection=decoded,invocation=invocation))
        gate = Risk159QualityGate(backend=runtime,selection_lease=budget_lease,owner_binding=binding,
            policy=policy,evidence=evidence,current_head=lambda:holder["owner"].inspect(),observation_sink=sink)
        owner.quality_validator = gate
        initial = owner.initialize(parent_ref)
        refusals = []
        def refused(label,call,codes):
            before = runtime.attempts,runtime.reads
            try:
                call()
                raise AssertionError("unbound request was accepted: "+label)
            except OwnerRejected as exc:
                assert exc.code in codes and before == (runtime.attempts,runtime.reads)
                refusals.append(dict(case=label,code=exc.code,native_calls=0,backend_reads=0))
        bad_profile = deepcopy(profile)
        bad_profile["posterior_source"] = "original E6 learned Belief head"
        refused("different-control-profile",lambda:FixedRisk159Owner(args.private_output/"must-not-exist.sqlite3",
            runtime,quality_validator=missing,control_profile=bad_profile),{"E_RISK159_PROFILE"})
        assert not (args.private_output/"must-not-exist.sqlite3").exists()
        refused("stage-control-profile-switch",lambda:owner.stage("invalid-profile",initial,patch_lease,
            plans["direct159"],candidate_sha256=PARAMETERS["direct159"][1],control_profile_sha256="0"*64),
            {"E_RISK159_PROFILE"})
        other = FixedRisk159Owner(args.private_output/"other.private.sqlite3",runtime,
            quality_validator=missing,control_profile=profile)
        owners.append(other)
        assert other.identity() != identity and other.identity()["namespace"] == NAMESPACE
        other.initialize(parent_ref)
        wrong_gate = Risk159QualityGate(backend=runtime,selection_lease=budget_lease,owner_binding=binding,
            policy=policy,evidence=evidence,current_head=other.inspect)
        for label in PARAMETERS:
            before = owner.inspect()
            assert owner.combined_policy(before) == policy_identity(profile,PARENT_SHA)
            stage = owner.stage(label+"-stage",before,patch_lease,plans[label],
                candidate_sha256=PARAMETERS[label][1],control_profile_sha256=CONTROL_SHA)
            assert stage["status"] == "staged" and runtime.read(stage["head"]["artifact"]) == candidates[label]
            request = gate.request(stage["head"],candidate_label=label)
            for key in ("owner_sha256","policy_sha256","evidence_sha256","selection_lease_sha256",
                        "control_profile_sha256","parent_sha256","candidate_sha256"):
                wrong = deepcopy(request)
                wrong[key] = "1"*64
                refused(label+":"+key,lambda wrong=wrong:gate(wire(wrong)),{"E_RISK159_BINDING"})
            for mutation in ("agent-accepted","stale-generation","parent-is-E6","wrong-policy-tensor"):
                wrong = deepcopy(request)
                if mutation == "agent-accepted": wrong["accepted"] = True
                elif mutation == "stale-generation": wrong["expected_stage"]["generation"] -= 1
                elif mutation == "parent-is-E6": wrong["parent_label"] = "e6"
                else: wrong["candidate_policy"]["residual_tensor_sha256"] = PARENT_SHA
                refused(label+":"+mutation,lambda wrong=wrong:gate(wire(wrong)),{"E_RISK159_BINDING"})
            refused(label+":same-profile-foreign-database",lambda:wrong_gate(wire(request)),{"E_RISK159_OWNER"})
            decision_ref = runtime.capture(label+"-decision.private.json",request)
            decision = owner.decide(label+"-reject",stage["head"],decision_ref)
            assert decision["status"] == "quality_rejected_rolled_back" and decision["complete_parent_restored"]
            after = owner.inspect()
            assert runtime.read(after["artifact"]) == PARENT_BYTES
            assert after["state"] == "ready" and after["reservation"] is None and after["pending_stage"] is None
            assert owner.combined_policy(after) == policy_identity(profile,PARENT_SHA)
            report = gate.reports[-1]
            assert report["accepted"] is False and report["candidate_label"] == label
            for comparator in policy["comparator_labels"]:
                for law in policy["law_names"]:
                    selected = report["comparator_results"][comparator][law]["selection"]
                    r = selected["rows"][0]
                    assert selected["selected_index"] == 0 and selected["eligible_count"] == 0
                    assert r["rejection_bits"] == 30
                    assert r["mean_delta_lower_q32"] < 0 and r["risk_delta_upper_q32"] > 0
                    assert r["calls_delta_upper_q32"] > 0 and r["score_lower_q32"] < 0
            transactions.append((label,before,stage,decision_ref,decision))
        final = owner.inspect()
        assert final["generation"] == final["epoch"] == 4
        save(args.private_output/"TRANSACTIONS.private.json",transactions)
        save(args.receipt_output/"DECISIONS.json",gate.reports)
        for instance in owners[:]:
            assert instance.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            assert instance.db.execute("SELECT COUNT(*) FROM operations WHERE phase!='complete'").fetchone()[0] == 0
            assert instance.inspect()["state"] == "ready"
            instance.close()
            owners.remove(instance)
        counters = runtime.attempts,runtime.reads,gate.calls,gate.native_calls
        runtime.unavailable = True
        cold = FixedRisk159Owner(args.private_output/"owner.private.sqlite3",runtime,
            quality_validator=gate,control_profile=profile)
        owners.append(cold)
        holder["owner"] = cold
        assert cold.identity() == identity and cold.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        for label,before,stage,decision_ref,decision in transactions:
            assert cold.stage(label+"-stage",before,patch_lease,plans[label],
                candidate_sha256=PARAMETERS[label][1],control_profile_sha256=CONTROL_SHA) == stage
            assert cold.decide(label+"-reject",stage["head"],decision_ref) == decision
        assert wire(cold.inspect()) == wire(final)
        assert counters == (runtime.attempts,runtime.reads,gate.calls,gate.native_calls)
        cold.close()
        owners.remove(cold)
        runtime.unavailable = False
        runtime.release_all()
        assert runtime.admission_native_completed == 24 and runtime.attempts == 12
        record.update(completed=True,installation=runtime.installation,adoptions=runtime.adoptions,
            formal_worker_calls=runtime.worker.sequence,admission_native_calls=runtime.admission_native_completed,
            owner_backend_native_calls=runtime.attempts,native_calls_by_function=runtime.functions,
            actual_native_calls_total=36,owner_parameter_patch_calls=4,admission_parameter_patch_calls=8,
            existing_candidate_word_assignments=12*159,owner_word_assignments=4*159,
            isolated_stages_completed=2,model_quality_promotions=0,production_parameter_commits=0,
            parent_label="analytic_terminal_only",original_e6_policy_restored=False,
            final_generation=final["generation"],final_epoch=final["epoch"],final_head_sha256=PARENT_SHA,
            whole_parent_tensor_bit_exactly_restored=True,control_profile_identity_unchanged=True,
            combined_parent_policy=policy_identity(profile,PARENT_SHA),incomplete_operations=0,
            quality_pending_owners=0,refusals=refusals,same_namespace_distinct_database_refused=True,
            cold_completed_replays=4,cold_added_native_calls=0,cold_added_backend_reads=0,
            cold_added_quality_callbacks=0,cold_replay_includes_durable_journal_read_and_integrity_check=True,
            both_leases_released=True,population_coverage_verified=False,observations=observations)
        for name,expected in compiler_manifest["files"].items():
            assert pin((args.compiler/name).read_bytes()) == {k:expected[k] for k in ("bytes","sha256")}
        for name,expected in record["source_pins"].items():
            assert pin((here/name).read_bytes()) == expected
    except Exception as exc:
        record.update(error_type=type(exc).__name__,error_code=getattr(exc,"code",None),error=str(exc)[:1600],
            formal_worker_calls=0 if runtime is None else runtime.worker.sequence,
            owner_native_attempts=0 if runtime is None else runtime.attempts,
            completed_admission_native_calls=0 if runtime is None else runtime.admission_native_completed,
            admission_may_be_in_flight=False if runtime is None else runtime.admission_may_be_in_flight,
            active_leases_not_falsely_closed=0 if runtime is None else len(runtime.leases),
            reservations_not_falsely_released=True)
    finally:
        for owner in owners:
            owner.close()
        if runtime is not None:
            runtime.close()
        child1 = resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,
            child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime)
        save(args.receipt_output/"RESULT.json",record)
        print(json.dumps({k:v for k,v in record.items() if k not in
            ("policy","evidence","source_pins","reused_sources","observations","adoptions")},sort_keys=True))
    if not record["completed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
