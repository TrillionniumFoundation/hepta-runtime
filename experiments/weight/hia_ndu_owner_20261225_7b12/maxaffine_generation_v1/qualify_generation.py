# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Isolated publication, reader-coherence and interruption qualification."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sqlite3
import struct
import threading
import time
from manifest_contract import *
from generation_owner import GenerationOwner
from quality_gates import SyntheticGate
from endpoint_codec import encode,Q


class MemoryBackend:
    def __init__(self):self.contents={};self.reads=0;self.captures=0
    def capture(self,body):
        self.captures+=1;identity=sha(body);self.contents[identity]=body
        return dict(id="synthetic-%d"%self.captures,uri="synthetic://%d"%self.captures,sha256=identity)
    def read(self,reference):
        self.reads+=1
        return self.contents[reference["sha256"]]


def save(path,value):
    body=canonical(value)
    with path.open("xb") as stream:stream.write(body)
    return dict(bytes=len(body),sha256=sha(body))


def fixture(directory,label,*,accept=True):
    directory.mkdir()
    backend=MemoryBackend()
    validator_sha=sha(Path(__file__).with_name("quality_gates.py").read_bytes())
    layout=[dict(id="stop",root=0,node=0,action=0,first_vector=0,vectors=1),
        dict(id="put",root=0,node=0,action=4,first_vector=1,vectors=1)]
    contract=dict(schema="hepta.wsp.alpha48-generation-contract.v1",namespace="fixture/"+label,
        native_profile_sha256=PROFILE_SHA,layout=layout,layout_sha256=sha(canonical(layout)),
        validator_sha256=validator_sha,scope="isolated-synthetic-qualification")
    for name in ("native_artifact","lineage_source_binding","lineage_source_owners","control","model",
                 "dataset","scientific_protocol","quality_contract"):
        contract[name+"_sha256"]=sha((label+":"+name).encode())
    bodies=[struct.pack("<66Q",*([encode(-Q+10*index)]*66)) for index in range(2)]
    chunks=[dict(id=row["id"],bytes=len(body),artifact=backend.capture(body)) for row,body in zip(layout,bodies)]
    parent=dict(schema="hepta.wsp.alpha48-generation-manifest.v1",contract_sha256=sha(canonical(contract)),
        parent_manifest_sha256=None,edit_plan_sha256=None,derivation="qualified-source",chunks=chunks)
    before=list(struct.unpack_from("<QQ",bodies[0]));after=[encode(-Q+1)]*2
    plan=[dict(chunk="stop",pair=0,before=before,after=after)]
    changed=bytearray(bodies[0]);struct.pack_into("<QQ",changed,0,*after)
    candidate=deepcopy(parent);candidate.update(parent_manifest_sha256=sha(canonical(parent)),
        edit_plan_sha256=sha(canonical(plan)),derivation="endpoint-edit")
    candidate["chunks"][0]["artifact"]=backend.capture(bytes(changed))
    gate=SyntheticGate(sha(bytes(changed)+bodies[1]),accept=accept)
    owner=GenerationOwner(directory/"owner.sqlite3",backend,contract=contract,validator=gate,validator_sha256=validator_sha)
    initial=owner.initialize(parent)
    evidence=canonical(dict(schema="hepta.wsp.synthetic-generation-evidence.v1",expected_tensors_sha256=gate.expected))
    return dict(owner=owner,backend=backend,contract=contract,parent=parent,candidate=candidate,plan=plan,
        gate=gate,initial=initial,evidence=evidence,directory=directory,validator_sha=validator_sha,
        parent_bodies=tuple(bodies),candidate_bodies=(bytes(changed),bodies[1]))


def main(options):
    options.output.mkdir(parents=True,exist_ok=False)
    start,cpu=time.monotonic(),time.process_time()
    result=dict(schema="hepta.wsp.generation-synthetic-qualification.v1",completed=False,
        native_calls=0,original_Actor_calls=0,new_teacher_DPs=0,new_worlds=0,gradient_calls=0,
        actual_model_inputs=0,production_applied=False,cases=[])
    source_pins={path.name:dict(bytes=len(path.read_bytes()),sha256=sha(path.read_bytes()))
        for path in Path(__file__).parent.glob("*.py")}
    save(options.output/"INTENT.json",dict(**result,source_pins=source_pins))
    fixtures=[]
    def fresh(label,**kw):
        item=fixture(options.output/label,label,**kw);fixtures.append(item);return item
    def expect(label,operation,code,*,item):
        before=item["backend"].reads;gate_before=item["gate"].calls
        try:operation()
        except Rejected as error:
            assert error.code==code,(label,error.code,code)
            result["cases"].append(dict(case=label,rejected=code,artifact_reads=item["backend"].reads-before,
                gate_calls=item["gate"].calls-gate_before,new_native_calls=0))
        else:raise AssertionError(label+" was accepted")
    try:
        x=fresh("manifest");owner=x["owner"]
        mutations=[("missing",lambda m:m["chunks"].pop(),"E_GEN_COVERAGE"),
            ("duplicate",lambda m:m["chunks"].__setitem__(1,deepcopy(m["chunks"][0])),"E_GEN_COVERAGE"),
            ("reorder",lambda m:m["chunks"].reverse(),"E_GEN_COVERAGE"),
            ("boolean-bytes",lambda m:m["chunks"][0].update(bytes=True),"E_GEN_COVERAGE"),
            ("contract",lambda m:m.update(contract_sha256="1"*64),"E_GEN_MANIFEST"),
            ("parent",lambda m:m.update(parent_manifest_sha256="1"*64),"E_GEN_LINEAGE"),
            ("plan",lambda m:m.update(edit_plan_sha256="1"*64),"E_GEN_LINEAGE"),
            ("accepted-flag",lambda m:m.update(accepted=True),"E_GEN_MANIFEST")]
        for label,mutation,code in mutations:
            candidate=deepcopy(x["candidate"]);mutation(candidate)
            expect(label,lambda candidate=candidate:owner.stage("bad-"+label,expected=x["initial"],candidate=candidate,plan=x["plan"]),code,item=x)
        for label,mutation,code in [("false-before",lambda p:p[0].update(before=[encode(-Q+2)]*2),"E_GEN_BEFORE"),
            ("bool-coordinate",lambda p:p[0].update(pair=False),"E_GEN_EDIT"),
            ("duplicate-plan",lambda p:p.append(deepcopy(p[0])),"E_GEN_EDIT"),
            ("reversed-after",lambda p:p[0].update(after=[encode(2),encode(1)]),"E_GEN_EDIT"),
            ("nonfinite-after",lambda p:p[0].update(after=[2047<<52]*2),"E_GEN_EDIT")]:
            plan=deepcopy(x["plan"]);mutation(plan)
            candidate=deepcopy(x["candidate"]);candidate["edit_plan_sha256"]=sha(canonical(plan))
            expect(label,lambda plan=plan,candidate=candidate:owner.stage("bad-"+label,expected=x["initial"],candidate=candidate,plan=plan),code,item=x)
        extra=bytearray(x["candidate_bodies"][0]);struct.pack_into("<QQ",extra,16,encode(7),encode(7))
        candidate=deepcopy(x["candidate"]);candidate["chunks"][0]["artifact"]=x["backend"].capture(bytes(extra))
        expect("undeclared-word-change",lambda:owner.stage("bad-extra",expected=x["initial"],candidate=candidate,plan=x["plan"]),"E_GEN_UNDECLARED",item=x)
        candidate=deepcopy(x["candidate"]);candidate["chunks"][1]["artifact"]=x["backend"].capture(x["parent_bodies"][1])
        expect("unchanged-bytes-other-artifact-identity",lambda:owner.stage("bad-substitution",expected=x["initial"],candidate=candidate,plan=x["plan"]),"E_GEN_UNDECLARED",item=x)
        old=owner.contract["control_sha256"];owner.contract["control_sha256"]="1"*64
        expect("control-changed",owner.inspect,"E_GEN_CONTRACT",item=x);owner.contract["control_sha256"]=old
        foreign=GenerationOwner(x["directory"]/"foreign.sqlite3",x["backend"],contract=x["contract"],
            validator=x["gate"],validator_sha256=x["validator_sha"])
        foreign.initialize(x["parent"])
        try:
            expect("same-namespace-other-owner",lambda:foreign.stage("cross-owner",expected=x["initial"],candidate=x["candidate"],plan=x["plan"]),"E_GEN_STALE",item=x)
        finally:foreign.close()
        duplicate=sqlite3.connect(str(x["directory"]/"copied.sqlite3"));owner.db.backup(duplicate);duplicate.close()
        expect("copied-database-physical-binding",lambda:GenerationOwner(x["directory"]/"copied.sqlite3",x["backend"],
            contract=x["contract"],validator=x["gate"],validator_sha256=x["validator_sha"]),"E_GEN_PHYSICAL",item=x)
        before_lease=owner.acquire_reader();before_view=owner.read_view(before_lease)
        prepared=owner.stage("publish",expected=x["initial"],candidate=x["candidate"],plan=x["plan"])
        assert prepared["publication_changed"] is False and owner.read_view(before_lease)["weights"]==x["parent_bodies"]
        accepted=owner.decide("publish",x["evidence"])
        assert accepted["accepted"] is True and accepted["current"]["generation"]==1
        after_lease=owner.acquire_reader();after_view=owner.read_view(after_lease)
        assert owner.read_view(before_lease)==before_view and after_view["weights"]==x["candidate_bodies"]
        assert after_view["lease"]["manifest_sha256"]!=before_view["lease"]["manifest_sha256"]
        result["cases"].append(dict(case="complete-publication-and-old-new-reader-coherence",passed=True,
            old_generation=0,new_generation=1,gate_calls=x["gate"].calls))
        read_before,calls=x["backend"].reads,x["gate"].calls
        assert owner.decide("publish",x["evidence"])==accepted
        assert owner.stage("publish",expected=x["initial"],candidate=x["candidate"],plan=x["plan"])==accepted
        assert (x["backend"].reads,x["gate"].calls)==(read_before,calls)
        result["cases"].append(dict(case="completed-stage-and-decision-replay",passed=True,new_gate_calls=0,new_artifact_reads=0))
        expect("stale-complete-head",lambda:owner.stage("stale",expected=x["initial"],candidate=x["candidate"],plan=x["plan"]),"E_GEN_STALE",item=x)
        changed=deepcopy(x["candidate"]);changed["edit_plan_sha256"]="1"*64
        expect("same-key-different-wire",lambda:owner.stage("publish",expected=x["initial"],candidate=changed,plan=x["plan"]),"E_GEN_KEY_CONFLICT",item=x)
        forged=deepcopy(before_lease);forged["generation"]=1;forged["manifest_sha256"]=after_lease["manifest_sha256"]
        expect("mixed-generation-reader",lambda:owner.read_view(forged),"E_GEN_READER",item=x)
        owner.release_reader(before_lease)
        expect("released-reader",lambda:owner.read_view(before_lease),"E_GEN_READER",item=x)
        owner.release_reader(after_lease)
        reject=fresh("reject",accept=False)
        reject["owner"].stage("reject",expected=reject["initial"],candidate=reject["candidate"],plan=reject["plan"])
        decision=reject["owner"].decide("reject",reject["evidence"])
        assert decision["accepted"] is False and decision["current"]["generation"]==0
        lease=reject["owner"].acquire_reader();assert reject["owner"].read_view(lease)["weights"]==reject["parent_bodies"]
        reject["owner"].release_reader(lease)
        result["cases"].append(dict(case="known-rejection-retains-exact-whole-parent",passed=True))
        failure=fresh("interrupted")
        def interrupt():raise RuntimeError("synthetic post-dispatch interruption")
        failure["gate"].after_validation=interrupt
        failure["owner"].stage("unknown",expected=failure["initial"],candidate=failure["candidate"],plan=failure["plan"])
        try:failure["owner"].decide("unknown",failure["evidence"])
        except RuntimeError:pass
        else:raise AssertionError("interruption was not retained")
        assert failure["owner"].inspect_operation("unknown")["status"]=="unknown"
        expect("unknown-decision-no-retry",lambda:failure["owner"].decide("unknown",failure["evidence"]),"E_GEN_UNKNOWN",item=failure)
        expect("unknown-stage-no-retry",lambda:failure["owner"].stage("unknown",expected=failure["initial"],candidate=failure["candidate"],plan=failure["plan"]),"E_GEN_UNKNOWN",item=failure)
        assert failure["gate"].calls==1 and failure["owner"].inspect()["generation"]==0
        result["cases"].append(dict(case="incomplete-intent-preserved",passed=True,gate_dispatch_count_bounds=[0,1]))
        mid=fresh("mid-replacement")
        changed_ref=mid["candidate"]["chunks"][0]["artifact"]
        mid["gate"].after_validation=lambda:mid["backend"].contents.__setitem__(changed_ref["sha256"],b"x"*528)
        mid["owner"].stage("mid",expected=mid["initial"],candidate=mid["candidate"],plan=mid["plan"])
        expect("tensor-replaced-during-validation",lambda:mid["owner"].decide("mid",mid["evidence"]),"E_GEN_CONTENT",item=mid)
        assert mid["owner"].inspect()["generation"]==0 and mid["owner"].inspect_operation("mid")["status"]=="unknown"
        manifest_swap=fresh("manifest-replacement")
        manifest_swap["owner"].stage("swap",expected=manifest_swap["initial"],candidate=manifest_swap["candidate"],plan=manifest_swap["plan"])
        replacement=deepcopy(manifest_swap["candidate"])
        replacement["chunks"][1]["artifact"]=manifest_swap["backend"].capture(manifest_swap["parent_bodies"][1])
        def replace_manifest():
            manifest_swap["owner"].db.execute("UPDATE generations SET manifest=?,manifest_sha256=? WHERE generation=1",
                (canonical(replacement).decode(),sha(canonical(replacement))))
        manifest_swap["gate"].after_validation=replace_manifest
        expect("manifest-replaced-during-validation",lambda:manifest_swap["owner"].decide("swap",manifest_swap["evidence"]),"E_GEN_LOG",item=manifest_swap)
        assert manifest_swap["owner"].inspect()["generation"]==0
        forged_gate=fresh("gate-binding")
        forged_gate["gate"].verdict_mutator=lambda v:v.update(context_sha256="1"*64)
        forged_gate["owner"].stage("binding",expected=forged_gate["initial"],candidate=forged_gate["candidate"],plan=forged_gate["plan"])
        expect("unbound-gate-reply",lambda:forged_gate["owner"].decide("binding",forged_gate["evidence"]),"E_GEN_QUALITY_BINDING",item=forged_gate)
        race=fresh("concurrent");barrier=threading.Barrier(2);outcomes=[]
        def contender(index):
            independent=GenerationOwner(race["directory"]/"owner.sqlite3",race["backend"],contract=race["contract"],
                validator=race["gate"],validator_sha256=race["validator_sha"])
            try:
                barrier.wait(timeout=10)
                response=independent.stage("race-%d"%index,expected=race["initial"],candidate=race["candidate"],plan=race["plan"])
                outcomes.append((index,"prepared",response))
            except Rejected as error:outcomes.append((index,error.code,None))
            finally:independent.close()
        threads=[threading.Thread(target=contender,args=(index,)) for index in range(2)]
        for thread in threads:thread.start()
        for thread in threads:thread.join(timeout=15)
        assert all(not thread.is_alive() for thread in threads) and len(outcomes)==2
        winners=[row for row in outcomes if row[1]=="prepared"]
        assert len(winners)==1 and all(row[1] in ("prepared","E_GEN_STALE","E_GEN_BUSY","E_GEN_CONCURRENT") for row in outcomes)
        selected=winners[0][0]
        assert race["owner"].decide("race-%d"%selected,race["evidence"])["accepted"] is True
        result["cases"].append(dict(case="two-connection-concurrent-stage",passed=True,
            prepared_operations=1,other_status=[row[1] for row in outcomes if row[1]!="prepared"][0],gate_calls=1))
        result.update(completed=True,source_pins=source_pins,case_count=len(result["cases"]),
            fixture_count=len(fixtures),artifact_reads=sum(x["backend"].reads for x in fixtures),
            test_gate_calls=sum(x["gate"].calls for x in fixtures))
    except BaseException as error:
        result["failure"]=dict(type=type(error).__name__,code=getattr(error,"code",None),detail=str(error))
        raise
    finally:
        for item in fixtures:item["owner"].close()
        result.update(CPU_seconds=time.process_time()-cpu,wall_seconds=time.monotonic()-start)
        save(options.output/"RESULT.json",result)
    print(canonical({key:result[key] for key in ("completed","case_count","fixture_count","artifact_reads","test_gate_calls","CPU_seconds")}).decode())


if __name__=="__main__":
    parser=argparse.ArgumentParser();parser.add_argument("--output",type=Path,required=True)
    main(parser.parse_args())
