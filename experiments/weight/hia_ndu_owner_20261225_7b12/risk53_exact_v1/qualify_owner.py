# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Admit exact HIA and complete all 396 original rows through the read-only owner."""
import argparse
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import resource
import struct
import sys
import time
from exact_contract import *
from generate_exact_hia import TARGET,source_text
from source_evidence import SourceEvidence,ReadonlyParameterOwner


def save(path,value):
    raw=value if type(value) is bytes else canonical(value)
    with Path(path).open("xb") as handle:
        handle.write(raw);handle.flush();os.fsync(handle.fileno())
    return pin(raw)


def main():
    wall,cpu=time.monotonic(),time.process_time()
    child0=resource.getrusage(resource.RUSAGE_CHILDREN)
    parser=argparse.ArgumentParser()
    for name in ("compiler","compiler-identity","r2-root","runtime-root","source-private-root","private-output","receipt-output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    a.private_output.mkdir(parents=True,exist_ok=False)
    a.receipt_output.mkdir(parents=True,exist_ok=False)
    inputs=a.private_output/"inputs";inputs.mkdir()
    record=dict(schema="hepta.risk53.exact512-owner-qualification.v1",completed=False,
        new_Actor_calls=0,new_teacher_DPs=0,new_worlds=0,new_weights=0,gradient_steps=0,
        new_interval_native_calls=0,production_applied=False,quality_improvement_claim=False)
    save(a.receipt_output/"PRECHECK_INTENT.json",record)
    compiler_manifest=json.loads(a.compiler_identity.read_bytes())
    for name,expected in compiler_manifest["files"].items():
        assert pin((a.compiler/name).read_bytes())=={k:expected[k] for k in ("bytes","sha256")}
    reused=json.loads((a.runtime_root/"recursive_v1/REUSED_R2_SOURCES.json").read_bytes())
    for name,sha in reused.items():
        assert pin((a.r2_root/name).read_bytes())["sha256"]==sha
    sys.path[:0]=[str(a.compiler.resolve()),str(a.r2_root/"owner")]
    from service_worker import Worker
    from wsp_parameter_owner import OwnerRejected
    from hepta.hia_agent_contract import installation_manifest
    from hepta.hia_agent_service import HIAAgentService
    from tools.hia_agent_native_qualification import Session,ToolClient
    from exact_observer import ExactObserver,digest as object_digest
    context_raw=(a.source_private_root/"official_lease_v2/LEASE_CONTEXT.private.json").read_bytes()
    assert pin(context_raw)["sha256"]=="46a83a0e9735eb5b5840cdab3861c61433d46babca20ddb2ed6267cdc3162eb3"
    context=json.loads(context_raw)
    assert Path(context["compiler"]).resolve()==a.compiler.resolve()
    original_service=HIAAgentService(context["state_root"],artifact_roots=(context["artifact_root"],))
    source_reads=0
    def source_read(ref):
        nonlocal source_reads
        source_reads+=1
        return original_service.store.get(ref)[0]
    owner=ReadonlyParameterOwner(a.source_private_root/"actual_owner_v1/owner.private.sqlite3")
    other=ReadonlyParameterOwner(a.source_private_root/"actual_owner_v1/other-owner.private.sqlite3")
    worker,service,lease,observer=None,None,None,None
    admission_completed=False
    admission_may_be_in_flight=False
    try:
        source=SourceEvidence(bundle_path=a.source_private_root/"prepared_evidence_v1/RISK53_EVIDENCE.private.json.gz",
            report_path=a.runtime_root/"risk53_native_v1/qualification_actual_owner_v1/expected_next_absolute.json",
            input_path=a.source_private_root/"actual_owner_v1/expected_next_absolute-0.input.private.bin",
            invocation_path=a.source_private_root/"actual_owner_v1/expected_next_absolute-0.invocation.private.json",
            artifact_reader=source_read,owner=owner)
        synthetic={k:hashlib.sha256(("admission:"+k).encode()).hexdigest()
                   for k in DIGESTS if k not in ("profile","source_profile")}
        selected=[source.rows[i] for i in source.unresolved]
        actual_case=pack(synthetic,396,selected)
        m=MAX_INTEGER;z=(0,1)
        boundary=[dict(source_index=i,tick=0,mask=55,scores=[z,(m,m),(m-1,m-2),z,(-m,m),(m-2,m-1)],
            state_fee_sha256=hashlib.sha256(("dense-boundary:"+str(i)).encode()).hexdigest()) for i in range(512)]
        # The full 512-row native boundary was already exercised in qualify_exact.
        # This admitted workload must also fit the unchanged 10M-step VM limit.
        dense_case=pack(synthetic,512,boundary[:32])
        bad=bytearray(pack(synthetic,512,boundary[:1]))
        bad[HEADER+200+RATIONAL:HEADER+328+RATIONAL]=b"\0"*128
        cases=[(actual_case,HEADER+31*OUT_ROW+SCRATCH,0),
               (dense_case,HEADER+32*OUT_ROW+SCRATCH,0),(bytes(bad),HEADER+OUT_ROW+SCRATCH,6000)]
        assert all(reference(raw,extent)[0]==code for raw,extent,code in cases)
        record.update(profile_sha256=PROFILE_SHA,source=source.descriptor,
            original_context=pin(context_raw),compiler_manifest=pin(a.compiler_identity.read_bytes()),
            reused_R2_sources=reused,planned_admission_native_calls=6,admission_dense_boundary_rows=32,
            source_pins={p.name:pin(p.read_bytes()) for p in Path(__file__).resolve().parent.glob("*.py")})
        save(a.receipt_output/"INTENT.json",record)
        installation=installation_manifest()
        worker=Worker(a.compiler.resolve(),a.private_output,inputs,installation)
        client=ToolClient(worker.call)
        class BoundedPathSession(Session):
            input_sequence=0
            def artifact(self,content):
                raw=content.encode("utf-8") if isinstance(content,str) else canonical(content)
                if len(raw)<=65536:
                    return super().artifact(content)
                assert len(raw)<=8*1024**2
                self.input_sequence+=1
                path=(inputs/("captured-%03d.private.json" % self.input_sequence)).resolve()
                identity=save(path,raw)
                return self.client.result("hia_artifact",self.arguments(context=False,
                    artifact_profile=self.profiles["artifact"],source=dict(kind="path",path=str(path),
                    max_bytes=len(raw),expected_sha256=identity["sha256"]))) ["artifact"]
        session=BoundedPathSession(client,prefix="wsp-exact512-1225")
        session.freeze({"schema":"hepta.hia.agent.workload.v2",
            "foreign_buffer_exports":[{"function":TARGET,"max_buffer_bytes":1 << 20}],
            "cases":[{"function":TARGET,
                "arguments":[{"bytes_hex":raw.hex()},{"byte_length":extent,"fill_byte":165}],
                "expected":{"status":"returned","values":[code]}} for raw,extent,code in cases],
            "warmup_iterations":0,"repetitions":1})
        base=session.import_program(source_text(),format="hia-asm.v1")
        candidate=session.import_program(source_text(),format="hia-asm.v1")
        verified=session.verify(candidate)
        base_build=session.emit(base)
        build=session.emit(candidate,receipts=[verified["verification_receipt"]])
        encoding=session.encoding(candidate,build)
        assert encoding["checks"][0]["status"]=="proved"
        verification=[verified["verification_receipt"],encoding["verification_receipt"]]
        admission_may_be_in_flight=True
        evaluated=session.evaluate(base_build,build,receipts=verification)
        assert evaluated["outcome"]=="unchanged" and evaluated["planned_workload_complete"]
        admission_may_be_in_flight=False;admission_completed=True
        slot="wsp-exact512-20261225/62649/first-world-fallback"
        adopted=client.result("hia_adopt",session.arguments(target_slot=slot,
            expected_current={"generation":"0","epoch":"0"},candidate_artifact=build["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=verification))
        service=HIAAgentService(str(worker.state),artifact_roots=(str(inputs),))
        lease=service.acquire_slot(slot)
        assert lease["artifact"]==build["native_artifact"]
        class Backend:
            attempts,completed,reads=0,0,0
            def read(self,ref):
                self.reads+=1
                return service.store.get(ref)[0]
            def invoke(self,bound_lease,function,arguments):
                self.attempts+=1
                reply=service.invoke_lease(bound_lease,function,arguments)
                if reply.get("termination_confirmed") is True:
                    self.completed+=1
                return reply
        backend=Backend()
        binding=dict(schema="hepta.wsp.exact512-owner-binding.v1",profile_sha256=PROFILE_SHA,
            source_descriptor_sha256=object_digest(source.descriptor),native_lease=lease,
            parameter_owner=source.head["owner_identity"],readout_sha256=source.head["artifact"]["sha256"])
        def sink(raw,reply,decoded,merged):
            save(a.private_output/"actual-31.input.private.bin",raw)
            save(a.private_output/"actual-31.invocation.private.json",reply)
            save(a.private_output/"actual-31.decoded.private.json",decoded)
            save(a.private_output/"joined-396.actions.private.json",merged)
        kwargs=dict(source=source,backend=backend,lease=lease,binding=binding,sink=sink)
        observer=ExactObserver(**kwargs)
        request=observer.request(source.head)
        refusals=[]
        def refuse(label,operation,expected_code):
            before=(backend.attempts,backend.reads,source_reads)
            try:
                operation()
            except OwnerRejected as exc:
                assert exc.code==expected_code
                assert before==(backend.attempts,backend.reads,source_reads)
                refusals.append(dict(case=label,code=exc.code,new_native_calls=0,
                    new_backend_artifact_reads=0,new_source_artifact_reads=0))
            else:
                raise AssertionError("unbound exact observation accepted: "+label)
        for name in ("owner_sha256","profile_sha256","source_descriptor_sha256","native_lease_sha256",
                     "source_output_sha256","stale-head","partial-rows","agent-accepted"):
            changed=deepcopy(request)
            if name=="stale-head":
                changed["expected_head"]["generation"]+=1
            elif name=="partial-rows":
                changed["rows"]=[source.unresolved[0]]
            elif name=="agent-accepted":
                changed["accepted"]=True
            else:
                changed[name]="1"*64
            refuse(name,lambda changed=changed:observer.observe(canonical(changed)),"E_EXACT_REQUEST")
        foreign=ExactObserver(**{**kwargs,"current_head":other.inspect})
        refuse("same-namespace-foreign-database",lambda:foreign.observe(canonical(request)),"E_EXACT_OWNER")
        wrong_binding={**binding,"source_descriptor_sha256":"2"*64}
        refuse("constructor-source-binding",lambda:ExactObserver(**{**kwargs,"binding":wrong_binding}),"E_EXACT_BINDING")
        index=source.unresolved[0]
        original_row=deepcopy(source.rows[index])
        try:
            numerator,denominator=source.rows[index]["scores"][1]
            source.rows[index]["scores"][1]=(numerator+1,denominator)
            refuse("in-memory-exact-score-corruption",lambda:observer.observe(canonical(request)),"E_EXACT_SOURCE")
        finally:
            source.rows[index]=original_row
        source.check_in_memory_identity()
        report=observer.observe(canonical(request))
        assert report["complete_original_rows"]==396 and report["exact_fallback_rows"]==31
        assert report["original_interval_certificates_preserved"]==365 and report["unresolved_after_exact"]==0
        assert backend.attempts==backend.completed==observer.native_attempts==observer.native_completed==1
        assert backend.reads==2
        save(a.receipt_output/"COMPLETE_FIRST_WORLD.json",report)
        source.check_owner_and_buffers_unchanged()
        for instance in (owner,other):
            assert instance.operation_count()==0
            assert instance.db.execute("PRAGMA integrity_check").fetchone()[0]=="ok"
        assert canonical(owner.inspect())==canonical(source.head)
        released=service.release_slot(lease)
        assert released["released"] is True
        lease=None
        for name,expected in compiler_manifest["files"].items():
            assert pin((a.compiler/name).read_bytes())=={k:expected[k] for k in ("bytes","sha256")}
        assert record["source_pins"]=={p.name:pin(p.read_bytes()) for p in Path(__file__).resolve().parent.glob("*.py")}
        record.update(completed=True,admission_native_calls=6,actual_owner_native_calls=1,total_native_calls=7,
            planned_workload_complete=True,admission_outcome=evaluated["outcome"],
            admission_evaluation_receipt=evaluated["evaluation_receipt"],
            native_artifact=build["native_artifact"],source_program=pin(source_text().encode()),
            installation=installation,pre_execution_refusals=refusals,source_artifact_reads=source_reads,
            new_backend_artifact_reads=backend.reads,actual_owner_native_attempts=backend.attempts,
            actual_owner_native_completed=backend.completed,physical_owner_bindings_verified=True,
            entire_original_196_word_readout_unchanged=True,original_owner_generation=source.head["generation"],
            original_owner_epoch=source.head["epoch"],parameter_stage_operations=0,
            native_parameter_word_assignments=0,quality_admission_operations=0,incomplete_owner_operations=0,
            all_396_actions_match_original_teacher=True,interval_certificates_preserved=365,
            exact_fallback_rows=31,unresolved_after_exact=0,lease_released=True)
    except Exception as exc:
        record.update(error_type=type(exc).__name__,error_code=getattr(exc,"code",None),
            error_text_redacted=True,admission_completed=admission_completed,
            admission_native_calls_interval=[6,6] if admission_completed else ([0,6] if admission_may_be_in_flight else [0,0]),
            actual_owner_native_attempts=0 if observer is None else observer.native_attempts,
            actual_owner_native_completed=0 if observer is None else observer.native_completed)
    finally:
        if lease is not None and (observer is None or observer.native_attempts==observer.native_completed):
            record["lease_released_after_error"]=service.release_slot(lease)["released"]
        elif lease is not None:
            record["unknown_native_invocation_keeps_lease"]=True
        for instance in (owner,other):
            instance.close()
        if service is not None:
            service.close()
        original_service.close()
        child1=resource.getrusage(resource.RUSAGE_CHILDREN)
        record.update(formal_worker_calls=0 if worker is None else worker.sequence,
            self_cpu_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-wall,
            child_cpu_seconds=child1.ru_utime+child1.ru_stime-child0.ru_utime-child0.ru_stime)
        save(a.receipt_output/"RESULT.json",record)
        print(json.dumps({k:v for k,v in record.items() if k not in (
            "source","source_pins","reused_R2_sources","pre_execution_refusals")},sort_keys=True))
    if not record["completed"]:
        raise SystemExit(1)


if __name__=="__main__":
    main()
