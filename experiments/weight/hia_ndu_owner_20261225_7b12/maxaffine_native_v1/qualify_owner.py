# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""One formal native admission followed by complete fixed actual-head observation."""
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
from dot_contract import *
from endpoint_codec import encode
from generate_dot_hia import source_text
from prepare_source import read,save,validate_head,validate_partition

SOURCE_PIN=dict(bytes=96569,sha256="1b69a8464f0de9910b469c5585a5604f85569b54564f629a6f62c5f3cd383254")
QUALIFIED_ELF_SHA="5a8161f4dfc1ae2463f082e6983fb004ed26d8af1eb0ac86d3effaff823a95f0"


def main(options):
    wall,cpu=time.monotonic(),time.process_time()
    children_before=resource.getrusage(resource.RUSAGE_CHILDREN)
    options.private_output.mkdir(parents=True,exist_ok=False)
    options.receipt_output.mkdir(parents=True,exist_ok=False)
    inputs=options.private_output/"inputs";inputs.mkdir()
    log_directory=options.private_output/"observation";log_directory.mkdir()
    record=dict(schema="hepta.wsp.alpha48-owner-qualification.v1",completed=False,
        new_Actor_calls=0,new_teacher_DPs=0,new_alpha_compilations=0,new_worlds=0,
        original_E6_weight_updates=0,gradient_calls=0,production_applied=False,
        atomic_multi_owner_update=False,scope="three fixed depth2 roots; complete readonly endpoint-head observation")
    save(options.receipt_output/"PRECHECK_INTENT.json",record)
    compiler_manifest=json.loads(options.compiler_identity.read_bytes())
    for name,expected in compiler_manifest["files"].items():
        assert pin((options.compiler/name).read_bytes())=={key:expected[key] for key in ("bytes","sha256")}
    reused=json.loads((options.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    for name,expected in reused.items():assert sha((options.r2_root/name).read_bytes())==expected
    sys.path[:0]=[str(options.compiler.resolve()),str(options.r2_root/"owner")]
    from native_runtime import Runtime
    from chunk_owner import ReadonlyChunkOwner
    from composite_observer import CompositeObserver
    from wsp_parameter_owner import OwnerRejected
    from qualify_dot_native import inputs as synthetic_inputs
    source_raw=read(options.source/"SOURCE_BINDING.private.json",SOURCE_PIN,1024**2)
    source=json.loads(source_raw)
    tensors={chunk["id"]:read(options.source/chunk["file"],chunk["artifact"],65536) for chunk in source["chunks"]}
    largest=max(source["chunks"],key=lambda chunk:chunk["specification"]["vectors"])
    spec=largest["specification"];root=source["roots"][spec["root"]]
    binding=dict(scientific_protocol=source["scientific_protocol"]["sha256"],source_head=root["head"]["sha256"],
        model=source["model"]["sha256"],dataset=source["dataset"]["sha256"],control=sha(canonical(source["control"])),
        owner_manifest=sha(b"isolated-formal-alpha48-workload"),weights=spec["weights_sha256"],
        belief=sha(canonical(root["root_belief_Q48"])))
    context=dict(vectors=spec["vectors"],root=spec["root"],node=spec["node"],action=spec["action"],
        first_vector=spec["first_vector"],belief_index=34,tick=root["tick"],mask=root["mask"])
    actual=(pack(context,binding,root["root_belief_Q48"]),tensors[largest["id"]],OUTPUT_BASE+16*spec["vectors"],0)
    vectors=[[(LOWER+index+coordinate,LOWER+index+coordinate+1) if index%2==0 else (Q-index-coordinate,Q-index-coordinate)
              for coordinate in range(33)] for index in range(64)]
    dense=(*synthetic_inputs(vectors,[(Q//33,(Q+32)//33)]*33),0)
    damaged=bytearray(actual[1]);struct.pack_into("<Q",damaged,len(damaged)-8,1<<63)
    invalid=(actual[0],bytes(damaged),actual[2],17)
    cases=[actual,dense,invalid]
    assert all(reference(*case[:3])[0]==case[3] for case in cases)
    source_refusals=[]
    root0=source["roots"][0]
    head=json.loads(read(options.scientific_root/"HEAD_ROOT0.private.json",root0["head"],3*1024**2))
    parts={part["file"]:read(options.scientific_root/part["file"],part,3115216) for part in root0["parts"]}
    validate_head(0,head,parts)
    mutations=[("missing-empty-part",lambda obj:obj["parts"].pop()),
        ("duplicate-empty-part",lambda obj:obj["parts"][2].update(file=obj["parts"][1]["file"])),
        ("reordered-parts",lambda obj:obj["parts"].reverse()),
        ("noncontiguous-parts",lambda obj:obj["parts"][1].update(first_vector=0)),
        ("boolean-part-count",lambda obj:obj["parts"][2].update(vectors=False)),
        ("floating-dimensions",lambda obj:obj.update(dimensions=33.0))]
    for label,mutation in mutations:
        changed=deepcopy(head);mutation(changed)
        try:validate_head(0,changed,parts)
        except ValueError:source_refusals.append(label)
        else:raise AssertionError("incomplete source parts accepted")
    record.update(source_binding=SOURCE_PIN,profile_sha256=PROFILE_SHA,compiler_manifest=pin(options.compiler_identity.read_bytes()),
        reused_R2_sources=reused,source_part_refusals=source_refusals,planned_admission_native_calls=6,
        planned_owner_native_calls=len(source["chunks"])*35,planned_owner_vector_dots=29505,
        admission_actual_vector_dots=2*spec["vectors"],admission_synthetic_vector_dots=128,
        preflight_endpoint_reference_vector_dots=spec["vectors"]+64,
        source_pins={path.name:pin(path.read_bytes()) for path in Path(__file__).parent.glob("*.py")})
    save(options.receipt_output/"INTENT.json",record)
    runtime=None;owners=[];observer=None
    try:
        runtime=Runtime(options.compiler,options.private_output,inputs,save)
        admitted=runtime.admit(source_text(),cases)
        assert runtime.lease["artifact"]["sha256"]==QUALIFIED_ELF_SHA
        owner_bindings=[]
        for chunk in source["chunks"]:
            artifact=runtime.capture(chunk["file"],tensors[chunk["id"]])
            owner=ReadonlyChunkOwner(options.private_output/(chunk["id"]+".sqlite3"),runtime,specification=chunk["specification"])
            owners.append(owner)
            head=owner.initialize(artifact)
            owner_bindings.append(dict(id=chunk["id"],head=head,physical=owner.physical_identity()))
        directory_stat=os.stat(log_directory)
        owner_binding=dict(profile_sha256=PROFILE_SHA,source_binding_sha256=SOURCE_PIN["sha256"],
            lease_sha256=sha(canonical(runtime.lease)),owners=owner_bindings,
            observation_directory=dict(path=str(log_directory.resolve()),device=directory_stat.st_dev,inode=directory_stat.st_ino))
        save(options.private_output/"OWNER_BINDING.private.json",owner_binding)
        observer=CompositeObserver(source=source,source_sha256=SOURCE_PIN["sha256"],owners=owners,backend=runtime,
            lease=runtime.lease,binding=owner_binding,log_directory=log_directory)
        request=observer.request();refusals=[]
        def refuse(label,operation,code):
            before=runtime.attempts,runtime.reads
            try:operation()
            except OwnerRejected as error:
                assert error.code==code and (runtime.attempts,runtime.reads)==before
                refusals.append(dict(case=label,code=code,new_native_calls=0,new_backend_reads=0))
            else:raise AssertionError("unbound observation accepted: "+label)
        for label in ("missing-chunk","duplicate-chunk","reordered-chunks","partial-roots","partial-beliefs","accepted-flag","wrong-binding"):
            changed=deepcopy(request)
            if label=="missing-chunk":changed["chunk_ids"].pop()
            elif label=="duplicate-chunk":changed["chunk_ids"].append(changed["chunk_ids"][0])
            elif label=="reordered-chunks":changed["chunk_ids"].reverse()
            elif label=="partial-roots":changed["roots"]=[0]
            elif label=="partial-beliefs":changed["belief_indices"]=list(range(34))
            elif label=="accepted-flag":changed["accepted"]=True
            else:changed["owner_binding_sha256"]="1"*64
            refuse(label,lambda changed=changed:observer.observe(canonical(changed)),"E_ALPHA_REQUEST")
        refuse("parameter-stage-denied",lambda:owners[0].stage(),"E_ALPHA_READONLY")
        refuse("parameter-quality-decision-denied",lambda:owners[0].decide(),"E_ALPHA_READONLY")
        changed_source=deepcopy(observer.source)
        observer.source["roots"][1]["groups"]["1"]["vectors"]-=1
        refuse("in-memory-group-corruption",lambda:observer.observe(canonical(request)),"E_ALPHA_SOURCE")
        observer.source=changed_source
        foreign=ReadonlyChunkOwner(options.private_output/"foreign.sqlite3",runtime,specification=source["chunks"][0]["specification"])
        foreign.initialize(owners[0].inspect()["artifact"])
        foreign_owners=[foreign]+owners[1:]
        refuse("same-namespace-other-physical-owner",lambda:CompositeObserver(source=source,source_sha256=SOURCE_PIN["sha256"],
            owners=foreign_owners,backend=runtime,lease=runtime.lease,binding=owner_binding,log_directory=log_directory),"E_ALPHA_OWNER")
        foreign.close()
        wrong_lease=deepcopy(runtime.lease);wrong_lease["generation"]="different"
        refuse("different-native-lease",lambda:CompositeObserver(source=source,source_sha256=SOURCE_PIN["sha256"],
            owners=owners,backend=runtime,lease=wrong_lease,binding=owner_binding,log_directory=log_directory),"E_ALPHA_BINDING")
        pending_directory=options.private_output/"unstarted-fault-fixture";pending_directory.mkdir()
        pending_binding=deepcopy(owner_binding);stat=os.stat(pending_directory)
        pending_binding["observation_directory"]=dict(path=str(pending_directory.resolve()),device=stat.st_dev,inode=stat.st_ino)
        pending=CompositeObserver(source=source,source_sha256=SOURCE_PIN["sha256"],owners=owners,backend=runtime,
            lease=runtime.lease,binding=pending_binding,log_directory=pending_directory)
        pending_request=canonical(pending.request())
        pending._exclusive("INTENT.private.json",dict(schema="hepta.wsp.alpha48-observation-intent.v1",
            request_sha256=sha(pending_request),binding_sha256=pending.binding_sha256,
            source_binding_sha256=SOURCE_PIN["sha256"],planned_native_calls=875))
        refuse("persisted-unstarted-intent-no-retry",lambda:pending.observe(pending_request),"E_ALPHA_OBSERVATION_UNKNOWN")
        report=observer.observe(canonical(request))
        assert report["native_calls"]==875 and report["native_vector_dots"]==29505
        assert report["complete_root_queries"]==105 and report["complete_action_values"]==490
        assert report["certified_actions"]+report["unresolved_actions"]==105
        assert runtime.attempts==runtime.completed==875
        save(options.private_output/"ADMISSION.private.json",admitted)
        save(options.private_output/"LEASE.private.json",runtime.lease)
        save(options.private_output/"OBSERVATION_RESULT.private.json",report)
        for owner,expected in zip(owners,owner_bindings):
            assert canonical(owner.inspect())==canonical(expected["head"])
            assert canonical(owner.physical_identity())==canonical(expected["physical"])
        record.update(observation={key:value for key,value in report.items() if key!="rows"},
            observation_result=pin(canonical(report)),
            native_artifact=admitted["native_artifact"],owner_refusals=refusals,
            owner_binding=pin(canonical(owner_binding)),
            completion_record=pin((log_directory/"COMPLETE.private.json").read_bytes()),
            invocation_log=pin((log_directory/"INVOCATIONS.private.jsonl").read_bytes()),
            all_owner_heads_unchanged=True,all_owner_operations_zero=True,
            exact_original_E6_artifact_untouched=True,code_lease_released=False)
        runtime.release();record["code_lease_released"]=True
        for owner in owners:owner.close()
        owners=[]
        command=[sys.executable,"-B",str(Path(__file__).with_name("replay_observation.py")),
            "--intent",str(options.receipt_output/"INTENT.json"),"--r2-root",str(options.r2_root),
            "--source",str(options.source/"SOURCE_BINDING.private.json"),
            "--private-output",str(options.private_output)]
        child=subprocess.run(command,capture_output=True,timeout=30)
        save(options.private_output/"COLD_REPLAY.stdout.json",child.stdout)
        save(options.private_output/"COLD_REPLAY.stderr.txt",child.stderr)
        assert child.returncode==0,"fresh-process replay failed; retained private stderr"
        cold=json.loads(child.stdout)
        assert cold["completed"] is True and cold["original_result_sha256"]==sha(canonical(report))
        record.update(cold_replay=cold,completed=True)
    except BaseException as error:
        record["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),
            detail_sha256=sha(str(error).encode()))
        raise
    finally:
        if runtime is not None:
            record.update(owner_native_attempts=runtime.attempts,owner_native_confirmed=runtime.completed,
                owner_native_completion_count_bounds=[runtime.completed,runtime.attempts],
                admission_native_calls=runtime.admission_native_calls,
                admission_completion_unknown=runtime.admission_may_be_in_flight,
                native_calls_confirmed=runtime.admission_native_calls+runtime.completed,
                artifact_backend_reads=runtime.reads,official_worker_calls=runtime.worker.sequence,
                code_lease_retained=runtime.lease is not None)
        for owner in owners:owner.close()
        if runtime is not None:runtime.close()
        child_usage=resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(self_cpu_seconds=time.process_time()-cpu,
            child_cpu_seconds=(child_usage.ru_utime+child_usage.ru_stime)-
                (children_before.ru_utime+children_before.ru_stime),wall_seconds=time.monotonic()-wall)
        save(options.receipt_output/"RESULT.json",record)
    print(canonical({key:record[key] for key in ("completed","native_calls_confirmed","self_cpu_seconds",
        "child_cpu_seconds","wall_seconds","code_lease_released")}).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    for name in ("compiler","compiler-identity","r2-root","runtime-root","source","scientific-root",
                 "private-output","receipt-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    main(parser.parse_args())
