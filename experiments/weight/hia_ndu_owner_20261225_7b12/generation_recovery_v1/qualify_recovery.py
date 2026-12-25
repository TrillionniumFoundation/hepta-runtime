# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Frozen isolated publication, recovery and failure-injection matrix."""
import argparse
import os
import resource
from pathlib import Path
import subprocess
import sys
import threading
import time
from recovery_fixtures import *
from generation_owner import GenerationOwner


class InjectedFailure(RuntimeError):pass


def save(path,value):
    raw=canonical(value)
    with path.open("xb") as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
    return dict(bytes=len(raw),sha256=sha(raw))


def main(options):
    freeze=parse(options.freeze.read_bytes(),limit=1048576)
    runtime=Path(__file__).resolve().parents[1]
    for row in freeze["files"]:
        raw=(runtime/row["path"]).read_bytes()
        assert len(raw)==row["bytes"] and sha(raw)==row["sha256"],row["path"]
    options.output.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time();fixtures=[]
    children=resource.getrusage(resource.RUSAGE_CHILDREN)
    result=dict(schema="hepta.wsp.published-generation-recovery-qualification.v1",completed=False,
        protocol_sha256=PROTOCOL_SHA,source_freeze_sha256=sha(options.freeze.read_bytes()),
        native_calls=0,original_model_calls=0,new_teacher_DPs=0,new_worlds=0,gradient_calls=0,
        actual_model_inputs=0,production_applied=False,cases=[],required_coverage=[])
    save(options.output/"INTENT.json",result)
    def fresh(label,**kwargs):
        item=fixture(options.output/label,label,**kwargs);fixtures.append(item);return item
    def passed(name,**fields):result["cases"].append(dict(case=name,passed=True,**fields))
    def reject(name,fn,code,item):
        before=item["failure"].calls
        try:fn()
        except Rejected as error:assert error.code==code,(name,error.code,code)
        else:raise AssertionError(name+" incorrectly accepted")
        passed(name,rejection=code,new_failure_gate_calls=item["failure"].calls-before)
    def recover(item,key="recover",**kwargs):
        owner=item["owner"]
        defaults=dict(expected=owner.inspect(),target=owner.target(0),trigger_bytes=trigger(item))
        defaults.update(kwargs)
        return owner.recover(key,**defaults)
    try:
        x=fresh("published");owner=x["owner"]
        baseline=owner.acquire_reader();baseline_view=owner.read_view(baseline)
        head=publish(x);assert head["generation"]==1 and head["epoch"]==3
        failed=owner.acquire_reader();failed_view=owner.read_view(failed)
        assert failed_view["weights"]==x["candidate_bodies"]!=x["parent_bodies"]
        grant=owner.authorize_execution("in-flight",failed);assert grant["dispatch_allowed"] is True
        assert owner.authorize_execution("in-flight",failed)["dispatch_allowed"] is False
        target=owner.target(0);evidence=trigger(x)
        reply=owner.recover("recover",expected=head,target=target,trigger_bytes=evidence)
        assert reply["status"]=="restored" and reply["current"]["generation"]==2 and reply["current"]["epoch"]==6
        assert reply["failed_generation_fenced"] is True and reply["production_applied"] is False
        current=owner.acquire_reader();current_view=owner.read_view(current)
        assert current_view["weights"]==x["parent_bodies"] and current_view["manifest"]!=x["parent"]
        assert current_view["manifest"]["chunks"]==x["parent"]["chunks"]
        assert current_view["manifest"]["parent_manifest_sha256"]==head["manifest_sha256"]
        assert owner.read_view(baseline)==baseline_view and owner.read_view(failed)==failed_view
        assert owner.target(2)["generation"]==2
        passed("published_nonzero_restore_new_generation",published=1,recovered=2,epoch=6,
            complete_tensors=2,restored_endpoint_pairs=1,old_generation_not_reused=True)
        reject("failed-reader-execution-fenced",lambda:owner.authorize_execution("failed-after",failed),"E_EXEC_INELIGIBLE",x)
        reject("healthy-but-stale-reader-not-current",lambda:owner.authorize_execution("stale-after",baseline),"E_EXEC_INELIGIBLE",x)
        completed=owner.finish_execution(grant["ticket"],sha(b"synthetic-result-after-fence"))
        assert completed["deliverable_now"] is False and completed["record"]["eligible_at_completion"] is False
        assert owner.authorize_execution("current",current)["dispatch_allowed"] is True
        reject("failed-generation-not-a-target",lambda:owner.target(1),"E_RECOVERY_TARGET_FAILED",x)
        passed("old_new_readers_and_execution_fence",old_audit_bytes_retained=True,inflight_result_quarantined=True,
            actual_inflight_native_calls=0,ticket_is_control_fixture=True)
        reads=x["backend"].reads;calls=x["failure"].calls
        assert owner.recover("recover",expected=head,target=target,trigger_bytes=evidence)==reply
        assert owner.inspect_recovery("recover")==reply
        assert (reads,calls)==(x["backend"].reads,x["failure"].calls)
        reject("same-key-typed-wire-change",lambda:owner.recover("recover",expected={**head,"generation":True},
            target=target,trigger_bytes=evidence),"E_RECOVERY_KEY_CONFLICT",x)
        passed("historical-replay-does-not-repeat-gate-or-read-artifacts",artifact_reads=0,gate_calls=0)
        next_head=publish(x,"publish-again");assert next_head["generation"]==3
        next_reply=recover(x,"recover-again",target=owner.target(2))
        assert next_reply["current"]["generation"]==4 and next_reply["current"]["epoch"]==12
        assert owner.target(4)["generation"]==4 and owner._fence_for(3) is not None
        passed("restored-source-approval-chains-without-counter-reuse",generations=[0,1,2,3,4],final_epoch=12)

        wrong=fresh("current-identity");bad_head=publish(wrong)
        reject("boolean-expected-generation",lambda:recover(wrong,expected={**bad_head,"generation":True}),"E_RECOVERY_STALE",wrong)
        reject("boolean-target-generation",lambda:recover(wrong,target={**wrong["owner"].target(0),"generation":False}),"E_RECOVERY_TARGET",wrong)
        reject("wrong-expected-owner",lambda:recover(wrong,expected={**bad_head,"owner_sha256":"1"*64}),"E_RECOVERY_STALE",wrong)
        assert wrong["failure"].calls==0 and wrong["owner"]._fence_for(1) is None
        passed("current_target_source_quality_trigger_identity",pretrigger_refusals=3)
        for field in ("owner_sha256","manifest_sha256","control_sha256","quality_contract_sha256","evaluator_sha256","dataset_sha256"):
            item=fresh("bad-trigger-"+field);publish(item)
            value=parse(trigger(item));value[field]="1"*64
            response=recover(item,trigger_bytes=canonical(value))
            assert response["status"]=="failure-not-confirmed" and response["failed_generation_fenced"] is False
            assert item["owner"].inspect()["generation"]==1 and item["owner"]._fence_for(1) is None
            lease=item["owner"].acquire_reader();assert item["owner"].authorize_execution("still-current",lease)["dispatch_allowed"]
            passed("invalid-trigger-no-fence-"+field,gate_calls=1,new_generations=0)
        result["required_coverage"].append("invalid_trigger_no_fence")

        source=fresh("initial-source",initialize=False)
        wrong_certificate=deepcopy(source["certificate"]);wrong_certificate["quality_contract_sha256"]="1"*64
        reject("initial-quality-certificate-mismatch",lambda:source["owner"].initialize(source["parent"],wrong_certificate),
            "E_RECOVERY_SOURCE",source)
        assert source["owner"].db.execute("SELECT COUNT(*) FROM generations").fetchone()[0]==0
        def initial_crash(point):
            if point=="before-initial-commit":raise InjectedFailure(point)
        source["owner"].fault=initial_crash
        try:source["owner"].initialize(source["parent"],source["certificate"])
        except InjectedFailure:pass
        else:raise AssertionError("initial crash did not occur")
        assert all(source["owner"].db.execute("SELECT COUNT(*) FROM "+t).fetchone()[0]==0
            for t in ("head","generations","generation_sources"))
        source["owner"].fault=None;source["initial"]=source["owner"].initialize(source["parent"],source["certificate"])
        passed("baseline-source-and-pointer-atomic-initialization",torn_records=0)

        # These changes occur after a valid failure was persisted. Every failed
        # restoration leaves the complete currently published generation fenced.
        for name in ("target-approval-pin","target-bytes","source-proof","target-order","target-current"):
            item=fresh(name);head=publish(item);target=item["owner"].target(0)
            if name=="target-approval-pin":target["approval_sha256"]="1"*64
            if name=="target-current":target=item["owner"].target(1)
            def damage(point,item=item,name=name):
                if point!="after-fence":return
                if name=="target-bytes":
                    reference=item["parent"]["chunks"][0]["artifact"]
                    item["backend"].contents[reference["sha256"]]=b"x"*528
                elif name=="source-proof":
                    item["owner"].db.execute("DELETE FROM generation_sources WHERE generation=0")
                elif name=="target-order":
                    swapped=deepcopy(item["parent"]);swapped["chunks"].reverse()
                    item["owner"].db.execute("UPDATE generations SET manifest=?,manifest_sha256=? WHERE generation=0",
                        (canonical(swapped).decode(),sha(canonical(swapped))))
            item["owner"].fault=damage
            response=item["owner"].recover("recover",expected=head,target=target,trigger_bytes=trigger(item))
            assert response["status"]=="fenced-no-restore" and response["restored_generation"] is None
            assert response["current"]["generation"]==1 and response["failed_generation_fenced"]
            assert item["owner"].db.execute("SELECT COUNT(*) FROM generations").fetchone()[0]==2
            failed_reader=item["owner"].acquire_reader()
            reject("no-execution-after-"+name,lambda:item["owner"].authorize_execution("bad-current",failed_reader),"E_EXEC_INELIGIBLE",item)
            passed("retained-fence-after-"+name,typed_reason=response["rejection"],new_generations=0)
        result["required_coverage"].append("corrupt_target_retains_failure_fence")
        baseline_failure=fresh("baseline-failed",fail_initial=True)
        response=baseline_failure["owner"].recover("baseline",expected=baseline_failure["owner"].inspect(),
            target=None,trigger_bytes=trigger(baseline_failure))
        assert response["status"]=="fenced-no-restore" and response["current"]["generation"]==0
        assert response["rejection"]=="E_RECOVERY_ANCESTOR" and baseline_failure["owner"]._fence_for(0) is not None
        passed("baseline_no_ancestor_no_fake_restore",generation=0,new_generations=0)

        for point,bounds,fenced,calls in (("after-reservation",[0,0],False,0),("before-trigger",[0,1],False,0),
                ("after-trigger-before-fence",[0,1],False,1),("after-fence",[1,1],True,1),
                ("before-recovery-commit",[1,1],True,1)):
            item=fresh("interrupt-"+point);head=publish(item);target=item["owner"].target(0);evidence=trigger(item)
            reader=item["owner"].acquire_reader()
            def interrupt(actual,point=point):
                if actual==point:raise InjectedFailure(point)
            item["owner"].fault=interrupt
            try:item["owner"].recover("recover",expected=head,target=target,trigger_bytes=evidence)
            except InjectedFailure:pass
            else:raise AssertionError("missing interruption "+point)
            status=item["owner"].inspect_recovery("recover")
            assert status["status"]=="unknown" and status["retry_allowed"] is False
            assert status["gate_dispatch_count_bounds"]==bounds and status["failed_generation_fenced"] is fenced
            assert item["failure"].calls==calls and item["owner"].inspect()["generation"]==1
            assert item["owner"].db.execute("SELECT COUNT(*) FROM generations").fetchone()[0]==2
            reject("no-auto-retry-"+point,lambda:item["owner"].recover("recover",expected=head,target=target,trigger_bytes=evidence),
                "E_RECOVERY_UNKNOWN",item)
            reject("no-dispatch-pending-"+point,lambda:item["owner"].authorize_execution("pending",reader),"E_EXEC_INELIGIBLE",item)
            passed("durable-interruption-"+point,gate_bounds=bounds,actual_fixture_gate_calls=calls,fenced=fenced)
        result["required_coverage"].append("trigger_and_fence_interruptions")
        malformed=fresh("unbound-trigger");head=publish(malformed);target=malformed["owner"].target(0)
        malformed["failure"].verdict_mutator=lambda value:value.update(confirmed=1)
        reject("typed-failure-verdict-no-truthy-int",lambda:malformed["owner"].recover("recover",expected=head,
            target=target,trigger_bytes=trigger(malformed)),"E_RECOVERY_TRIGGER_BINDING",malformed)
        assert malformed["owner"].inspect_recovery("recover")["gate_dispatch_count_bounds"]==[0,1]
        assert malformed["owner"]._fence_for(1) is None

        race=fresh("concurrent");head=publish(race);target=race["owner"].target(0);evidence=trigger(race)
        entered=threading.Event();resume=threading.Event();outcomes=[]
        def pause():
            entered.set()
            if not resume.wait(timeout=15):raise InjectedFailure("concurrent qualification timed out")
        race["failure"].after_dispatch=pause
        def first_connection():
            separate=reopen(race)
            try:outcomes.append(separate.recover("winner",expected=head,target=target,trigger_bytes=evidence))
            except BaseException as error:outcomes.append(dict(error=type(error).__name__,code=getattr(error,"code",None)))
            finally:separate.close()
        worker=threading.Thread(target=first_connection);worker.start()
        try:
            assert entered.wait(timeout=10)
            reject("concurrent-same-key-never-double-trigger",lambda:race["owner"].recover("winner",expected=head,
                target=target,trigger_bytes=evidence),"E_RECOVERY_UNKNOWN",race)
            reject("concurrent-other-key-stale-current",lambda:race["owner"].recover("loser",expected=head,
                target=target,trigger_bytes=evidence),"E_RECOVERY_STALE",race)
        finally:resume.set();worker.join(timeout=15)
        assert not worker.is_alive() and len(outcomes)==1 and outcomes[0].get("status")=="restored",outcomes
        assert race["failure"].calls==1 and race["owner"].inspect()["generation"]==2
        passed("concurrent_recovery_exclusion",independent_connections=2,confirmed_failure_gate_calls=1,new_generations=1)

        lost=fresh("lost-reply");head=publish(lost);target=lost["owner"].target(0);evidence=trigger(lost)
        def drop_reply(point):
            if point=="after-recovery-commit":raise InjectedFailure("committed reply was lost")
        lost["owner"].fault=drop_reply
        try:lost["owner"].recover("recover",expected=head,target=target,trigger_bytes=evidence)
        except InjectedFailure:pass
        else:raise AssertionError("lost reply did not occur")
        completed=lost["owner"].inspect_recovery("recover")
        assert completed["status"]=="restored" and completed["current"]["generation"]==2
        replay=dict(database=str(lost["directory"]/"owner.sqlite3"),contract=lost["contract"],
            recovery_profile=lost["recovery_profile"],candidate_tensor_sha256=lost["gate"].expected,
            key="recover",expected=head,target=target,trigger=parse(evidence),reply_sha256=sha(canonical(completed)))
        input_path=lost["directory"]/"REPLAY_INPUT.private.json";save(input_path,replay)
        child=subprocess.run([sys.executable,"-B",str(Path(__file__).with_name("replay_recovery.py")),str(input_path)],
            check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,timeout=30)
        cold=parse(child.stdout.strip().encode())
        assert cold["artifact_reads"]==cold["failure_gate_calls"]==cold["quality_gate_calls"]==cold["new_generations"]==0
        assert cold["current"]["generation"]==2 and cold["current"]["epoch"]==6
        save(options.output/"COLD_REPLAY.json",cold)
        passed("lost_reply_no_second_generation",fresh_process=True,artifact_reads=0,gate_calls=0,new_generations=0,
            actual_durable_log_reads=True)
        row=lost["owner"].db.execute("SELECT record FROM recovery_operations WHERE request_key='recover'").fetchone()
        damaged=parse(row["record"].encode(),limit=1048576);damaged["reply"]["restored_generation"]=3
        lost["owner"].db.execute("UPDATE recovery_operations SET record=? WHERE request_key='recover'",(canonical(damaged).decode(),))
        reject("corrupt-completed-receipt-no-reexecution",lambda:lost["owner"].recover("recover",expected=head,
            target=target,trigger_bytes=evidence),"E_RECOVERY_LOG",lost)

        identity=fresh("physical-identity");head=publish(identity)
        other=RecoveryOwner(identity["directory"]/"other.sqlite3",identity["backend"],contract=identity["contract"],
            validator=identity["gate"],validator_sha256=identity["validator_sha"],
            recovery_profile=identity["recovery_profile"],failure_validator=identity["failure"])
        try:
            other.initialize(identity["parent"],identity["certificate"])
            reject("same-contract-other-owner-not-current",lambda:other.recover("foreign",expected=head,
                target=identity["owner"].target(0),trigger_bytes=trigger(identity)),"E_RECOVERY_STALE",identity)
        finally:other.close()
        old=GenerationOwner(identity["directory"]/"legacy.sqlite3",identity["backend"],contract=identity["contract"],
            validator=identity["gate"],validator_sha256=identity["validator_sha"])
        legacy_head=old.initialize(identity["parent"])
        try:
            reject("no-retroactive-source-approval",lambda:RecoveryOwner(identity["directory"]/"legacy.sqlite3",
                identity["backend"],contract=identity["contract"],validator=identity["gate"],validator_sha256=identity["validator_sha"],
                recovery_profile=identity["recovery_profile"],failure_validator=identity["failure"]),"E_RECOVERY_LATE_BINDING",identity)
            assert old.inspect()==legacy_head
        finally:old.close()
        require_coverage=set(parse((Path(__file__).parent/"PROTOCOL.json").read_bytes())["required_cases"])
        available={row["case"] for row in result["cases"]}|set(result["required_coverage"])
        assert require_coverage<=available,(require_coverage-available)
        result.update(completed=True,required_coverage=sorted(require_coverage),case_count=len(result["cases"]),
            fixture_count=len(fixtures),quality_gate_calls=sum(item["gate"].calls for item in fixtures),
            failure_gate_calls=sum(item["failure"].calls for item in fixtures),
            artifact_reads=sum(item["backend"].reads for item in fixtures),
            new_recovery_generations=sum(item["owner"].db.execute("SELECT COUNT(*) FROM generation_sources WHERE generation>0").fetchone()[0]
                for item in fixtures))
    except BaseException as error:
        result["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),detail=str(error))
        raise
    finally:
        result.update(fixture_count=len(fixtures),quality_gate_calls=sum(item["gate"].calls for item in fixtures),
            failure_gate_calls=sum(item["failure"].calls for item in fixtures),
            artifact_reads=sum(item["backend"].reads for item in fixtures))
        for item in fixtures:item["owner"].close()
        end_children=resource.getrusage(resource.RUSAGE_CHILDREN)
        result.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start,
            child_CPU_seconds=end_children.ru_utime+end_children.ru_stime-children.ru_utime-children.ru_stime)
        save(options.output/"RESULT.json",result)
    print(canonical({key:result[key] for key in ("completed","case_count","fixture_count","quality_gate_calls",
        "failure_gate_calls","new_recovery_generations","CPU_seconds","wall_seconds")}).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--output",required=True,type=Path)
    parser.add_argument("--freeze",required=True,type=Path);main(parser.parse_args())
