# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One actual endpoint edit, one qualified native dot, mandatory quality rejection."""
import argparse
from copy import deepcopy
import json
import os
from pathlib import Path
import resource
import struct
import subprocess
import sys
import time
from manifest_contract import *
from generation_owner import GenerationOwner
from quality_gates import ActualNumericalProbeGate
from endpoint_codec import encode,decode

SOURCE_PIN=dict(bytes=96569,sha256="1b69a8464f0de9910b469c5585a5604f85569b54564f629a6f62c5f3cd383254")
QUALIFIED_PUBLIC_PIN=dict(bytes=7155,sha256="2a3b6f331c6cbbf6e7f0ddff592bb531e83d465d3b51cafbca0fc101eba9f2c9")


def pin(body):return dict(bytes=len(body),sha256=sha(body))


def save(path,value):
    body=value if type(value) is bytes else canonical(value)
    with path.open("xb") as stream:
        stream.write(body);stream.flush();os.fsync(stream.fileno())
    descriptor=os.open(path.parent,os.O_RDONLY)
    try:os.fsync(descriptor)
    finally:os.close(descriptor)
    return pin(body)


def read(path,expected):
    raw=path.read_bytes();assert pin(raw)==expected
    return raw


def main(options):
    start,cpu=time.monotonic(),time.process_time()
    before_child=resource.getrusage(resource.RUSAGE_CHILDREN)
    options.private_output.mkdir(parents=True,exist_ok=False)
    options.receipt_output.mkdir(parents=True,exist_ok=False)
    inputs=options.private_output/"inputs";inputs.mkdir()
    record=dict(schema="hepta.wsp.actual-generation-transaction-qualification.v1",completed=False,
        scope="isolated actual alpha33 endpoint edit; numerical probe and mandatory quality rejection",
        original_Actor_calls=0,new_teacher_DPs=0,new_alpha_compilations=0,new_worlds=0,gradient_calls=0,
        original_E6_weight_updates=0,production_applied=False,atomic_multi_database_update=False,
        planned_native_calls=1,planned_native_vector_dots=1,new_formal_admission_calls=0,new_compilations=0)
    save(options.receipt_output/"PRECHECK_INTENT.json",record)
    source_raw=read(options.source/"SOURCE_BINDING.private.json",SOURCE_PIN);source=json.loads(source_raw)
    qualified_raw=read(options.qualified_public,QUALIFIED_PUBLIC_PIN);qualified=json.loads(qualified_raw)
    assert qualified["completed"] and qualified["code_lease_released"] and not qualified["code_lease_retained"]
    original_binding_raw=read(options.source_owner/"OWNER_BINDING.private.json",qualified["owner_binding"])
    original_binding=json.loads(original_binding_raw)
    old_lease=json.loads((options.source_owner/"LEASE.private.json").read_bytes())
    assert sha(canonical(old_lease))==original_binding["lease_sha256"]
    assert old_lease["artifact"]["sha256"]==qualified["native_artifact"]["sha256"]
    compiler_pin=pin(options.compiler_identity.read_bytes())
    assert compiler_pin==qualified["compiler_manifest"]
    compiler=json.loads(options.compiler_identity.read_bytes())
    for name,expected in compiler["files"].items():
        assert pin((options.compiler/name).read_bytes())=={key:expected[key] for key in ("bytes","sha256")}
    for name,expected in qualified["reused_R2_sources"].items():assert sha((options.r2_root/name).read_bytes())==expected
    prior_source=Path(__file__).resolve().parents[1]/"maxaffine_native_v1"
    for name,expected in qualified["source_pins"].items():assert pin((prior_source/name).read_bytes())==expected
    layout=[dict(id=chunk["id"],**{name:chunk["specification"][name] for name in
        ("root","node","action","first_vector","vectors")}) for chunk in source["chunks"]]
    assert len(layout)==25 and layout[0]["root"]==layout[0]["action"]==0 and layout[0]["vectors"]==1
    quality_contract=dict(schema="hepta.wsp.actual-generation-probe-quality-contract.v1",
        numerical_requirement="one actual STOP vertex-zero interval shifted exactly one Q48 unit",
        quality_requirement="complete policy/quality evidence is separate from numerical correctness",
        supplied_end_to_end_quality_evidence=False,decision="reject",production_authority="DENY_ALL",
        no_new_worlds=True,no_original_Actor_or_teacher_calls=True)
    validator_sha=sha(Path(__file__).with_name("quality_gates.py").read_bytes())
    contract=dict(schema="hepta.wsp.alpha48-generation-contract.v1",namespace="wsp-alpha48-generation-7b12-v1",
        native_profile_sha256=PROFILE_SHA,native_artifact_sha256=qualified["native_artifact"]["sha256"],
        lineage_source_binding_sha256=SOURCE_PIN["sha256"],lineage_source_owners_sha256=sha(original_binding_raw),
        control_sha256=sha(canonical(source["control"])),model_sha256=source["model"]["sha256"],
        dataset_sha256=source["dataset"]["sha256"],scientific_protocol_sha256=source["scientific_protocol"]["sha256"],
        quality_contract_sha256=sha(canonical(quality_contract)),validator_sha256=validator_sha,
        layout=layout,layout_sha256=sha(canonical(layout)),scope="isolated-actual-transaction-probe")
    validate_contract(contract)
    save(options.private_output/"CONTRACT.private.json",contract)
    save(options.receipt_output/"QUALITY_CONTRACT.json",quality_contract)
    record.update(source_binding=SOURCE_PIN,qualified_parent_observation=QUALIFIED_PUBLIC_PIN,
        original_owner_binding=pin(original_binding_raw),compiler_manifest=compiler_pin,
        reused_R2_sources=qualified["reused_R2_sources"],contract_sha256=sha(canonical(contract)),
        quality_contract_sha256=sha(canonical(quality_contract)),source_pins={path.name:pin(path.read_bytes())
            for path in Path(__file__).parent.glob("*.py")})
    save(options.receipt_output/"INTENT.json",record)
    sys.path[:0]=[str(options.compiler.resolve()),str(options.r2_root/"owner")]
    from lease_backend import LeaseBackend
    from chunk_owner import ReadonlyChunkOwner
    runtime=None;original_owners=[];owner=None;gate=None
    try:
        runtime=LeaseBackend(options.compiler,options.private_output,inputs,options.source_owner/"hia-state",old_lease,save)
        bodies=[];chunks=[]
        for chunk,binding in zip(source["chunks"],original_binding["owners"]):
            original=ReadonlyChunkOwner(options.source_owner/(chunk["id"]+".sqlite3"),runtime,specification=chunk["specification"])
            original_owners.append(original)
            assert canonical(original.inspect())==canonical(binding["head"])
            assert canonical(original.physical_identity())==canonical(binding["physical"])
            body=original.read(binding["head"]["artifact"])
            assert pin(body)==chunk["artifact"]
            bodies.append(body)
            chunks.append(dict(id=chunk["id"],bytes=len(body),artifact=binding["head"]["artifact"]))
        parent=dict(schema="hepta.wsp.alpha48-generation-manifest.v1",contract_sha256=sha(canonical(contract)),
            parent_manifest_sha256=None,edit_plan_sha256=None,derivation="qualified-source",chunks=chunks)
        before=list(struct.unpack_from("<QQ",bodies[0]));after=[encode(decode(word)+1) for word in before]
        plan=[dict(chunk=layout[0]["id"],pair=0,before=before,after=after)]
        validate_plan(plan,contract)
        changed=bytearray(bodies[0]);struct.pack_into("<QQ",changed,0,*after);changed=bytes(changed)
        save(options.private_output/"PLAN.private.json",plan)
        save(options.private_output/"CANDIDATE_CAPTURE_INTENT.private.json",dict(candidate=pin(changed),
            parent=pin(bodies[0]),plan_sha256=sha(canonical(plan)),planned_capture_calls=1,new_derived_tensor_candidates=1))
        artifact=runtime.capture("root0-stop-candidate.private.f64le",changed)
        candidate=deepcopy(parent);candidate.update(parent_manifest_sha256=sha(canonical(parent)),
            edit_plan_sha256=sha(canonical(plan)),derivation="endpoint-edit")
        candidate["chunks"][0]["artifact"]=artifact
        save(options.private_output/"PARENT.private.json",parent)
        save(options.private_output/"CANDIDATE.private.json",candidate)
        def gate_save(name,value):return save(options.private_output/name,value)
        gate=ActualNumericalProbeGate(runtime,runtime.lease,contract,source["roots"][0],gate_save)
        owner=GenerationOwner(options.private_output/"generation.sqlite3",runtime,contract=contract,
            validator=gate,validator_sha256=validator_sha)
        initial=owner.initialize(parent)
        save(options.private_output/"INITIAL.private.json",initial)
        parent_reader=owner.acquire_reader();initial_view=owner.read_view(parent_reader)
        assert initial_view["weights"]==tuple(bodies)
        request_key="actual-alpha-endpoint-probe-v1"
        save(options.private_output/"REQUEST.private.json",dict(key=request_key,expected=initial,
            candidate_sha256=sha(canonical(candidate)),plan_sha256=sha(canonical(plan))))
        prepared=owner.stage(request_key,expected=initial,candidate=candidate,plan=plan)
        save(options.private_output/"PREPARED.private.json",prepared)
        assert prepared["change"]==dict(changed_chunks=1,changed_endpoint_pairs=1,changed_words=2)
        assert owner.read_view(parent_reader)==initial_view
        evidence=canonical(dict(schema="hepta.wsp.actual-generation-probe-request.v1",
            probe="root0-stop-vertex0-one-pair-plus-one-unit",quality_evidence_present=False))
        save(options.private_output/"EVIDENCE.private.json",evidence)
        decision=owner.decide(request_key,evidence)
        save(options.private_output/"DECISION.private.json",decision)
        assert decision["accepted"] is False and decision["candidate_never_published"] is True
        assert decision["current"]["generation"]==0 and decision["current"]["epoch"]==3
        assert decision["current"]["manifest_sha256"]==initial["manifest_sha256"]
        assert gate.calls==gate.native_attempts==gate.native_completed==1 and gate.reference_dots==2
        assert runtime.native_attempts==runtime.native_confirmed==1 and runtime.captures==1
        final_reader=owner.acquire_reader();final_view=owner.read_view(final_reader)
        assert final_view["weights"]==initial_view["weights"]==tuple(bodies)
        assert canonical(final_view["manifest"])==canonical(parent)
        assert owner.read_view(parent_reader)==initial_view
        for original,binding in zip(original_owners,original_binding["owners"]):
            assert canonical(original.inspect())==canonical(binding["head"])
            assert canonical(original.physical_identity())==canonical(binding["physical"])
        owner.release_reader(parent_reader);owner.release_reader(final_reader)
        release=runtime.release();save(options.private_output/"LEASE_RELEASE.private.json",release)
        owner.close();owner=None
        for original in original_owners:original.close()
        original_owners=[]
        cold=subprocess.run([sys.executable,"-B",str(Path(__file__).with_name("replay_actual.py")),
            "--intent",str(options.receipt_output/"INTENT.json"),"--r2-root",str(options.r2_root),
            "--source",str(options.source/"SOURCE_BINDING.private.json"),"--source-owner",str(options.source_owner),
            "--private-output",str(options.private_output)],capture_output=True,timeout=30)
        save(options.private_output/"COLD_REPLAY.stdout.json",cold.stdout)
        save(options.private_output/"COLD_REPLAY.stderr.txt",cold.stderr)
        assert cold.returncode==0,"cold generation replay failed; private stderr retained"
        cold_result=json.loads(cold.stdout)
        assert cold_result["completed"] is True and cold_result["decision_sha256"]==sha(canonical(decision))
        record.update(completed=True,actual_candidate=dict(changed_chunks=1,changed_endpoint_pairs=1,changed_words=2,
            parent_tensor=pin(bodies[0]),candidate_tensor=pin(changed),plan_sha256=sha(canonical(plan)),
            remaining_24_chunks_same_full_artifact_identity=True),
            native_probe=gate.result,decision="rejected-parent-retained",quality_gate_reason="end-to-end-quality-evidence-missing",
            original_25_source_heads_unchanged=True,complete_parent_weights_byte_identical=True,
            publication_generation=0,publication_epoch=3,prepared_generation=1,candidate_never_published=True,
            parent_manifest_sha256=sha(canonical(parent)),candidate_manifest_sha256=sha(canonical(candidate)),
            private_decision=pin(canonical(decision)),code_lease_released=True,cold_replay=cold_result)
    except BaseException as error:
        record["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),detail_sha256=sha(str(error).encode()))
        raise
    finally:
        if gate is not None:
            record.update(gate_calls=gate.calls,endpoint_reference_dots=gate.reference_dots)
        if runtime is not None:
            record.update(native_attempts=runtime.native_attempts,native_confirmed=runtime.native_confirmed,
                native_completion_count_bounds=[runtime.native_confirmed,runtime.native_attempts],
                artifact_capture_attempts=runtime.capture_attempts,artifact_captures=runtime.captures,
                artifact_backend_reads=runtime.reads,official_worker_calls=runtime.worker.sequence,
                code_lease_retained=runtime.lease is not None)
        if owner is not None:owner.close()
        for original in original_owners:original.close()
        if runtime is not None:runtime.close()
        child=resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(self_CPU_seconds=time.process_time()-cpu,
            child_CPU_seconds=child.ru_utime+child.ru_stime-before_child.ru_utime-before_child.ru_stime,
            wall_seconds=time.monotonic()-start)
        save(options.receipt_output/"RESULT.json",record)
    print(canonical({name:record[name] for name in ("completed","native_confirmed","artifact_captures",
        "decision","complete_parent_weights_byte_identical","code_lease_released","self_CPU_seconds","child_CPU_seconds","wall_seconds")}).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("compiler","compiler-identity","r2-root","source","source-owner","qualified-public",
                 "private-output","receipt-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    main(parser.parse_args())
