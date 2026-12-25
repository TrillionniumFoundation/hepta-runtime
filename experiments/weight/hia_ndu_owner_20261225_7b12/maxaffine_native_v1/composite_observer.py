# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Complete immutable-head observation with durable no-retry execution intent."""
from copy import deepcopy
import json
import os
from pathlib import Path
import struct
from dot_contract import (Q,PROFILE_SHA,TARGET,HEADER,OUTPUT_BASE,DIGESTS,
    canonical,sha,pin,pack,reference,decode_output)
from wsp_parameter_owner import OwnerRejected


def reject(code,message):raise OwnerRejected(code,message)


class CompositeObserver:
    def __init__(self,*,source,source_sha256,owners,backend,lease,binding,log_directory):
        self.source=deepcopy(source);self.source_sha256=source_sha256
        self.owners=list(owners);self.backend=backend;self.lease=deepcopy(lease)
        self.binding=deepcopy(binding);self.binding_sha256=sha(canonical(binding))
        self.directory=Path(log_directory).resolve()
        self.native_attempts=self.native_completed=self.reference_vector_dots=0
        self._guard()

    def _guard(self):
        if sha(canonical(self.source))!=self.source_sha256 or self.source["profile_sha256"]!=PROFILE_SHA:
            reject("E_ALPHA_SOURCE","frozen source specification changed")
        if sha(canonical(self.binding))!=self.binding_sha256 or self.binding["source_binding_sha256"]!=self.source_sha256:
            reject("E_ALPHA_BINDING","observation binding changed")
        if self.binding["profile_sha256"]!=PROFILE_SHA or self.binding["lease_sha256"]!=sha(canonical(self.lease)):
            reject("E_ALPHA_BINDING","native profile or lease identity differs")
        if len(self.owners)!=len(self.source["chunks"]) or len(self.binding["owners"])!=len(self.owners):
            reject("E_ALPHA_OWNER_SET","complete owner sequence required")
        for owner,chunk,expected in zip(self.owners,self.source["chunks"],self.binding["owners"]):
            if (canonical(owner.specification)!=canonical(chunk["specification"])
                    or canonical(owner.inspect())!=canonical(expected["head"])
                    or canonical(owner.physical_identity())!=canonical(expected["physical"])):
                reject("E_ALPHA_OWNER","owner order, physical identity or parameter head changed")
        stat=os.stat(self.directory,follow_symlinks=False)
        physical=dict(path=str(self.directory),device=stat.st_dev,inode=stat.st_ino)
        if canonical(physical)!=canonical(self.binding["observation_directory"]):
            reject("E_ALPHA_LOG","different observation directory")

    def request(self):
        return dict(schema="hepta.wsp.alpha48-complete-observation-request.v1",
            source_binding_sha256=self.source_sha256,owner_binding_sha256=self.binding_sha256,
            profile_sha256=PROFILE_SHA,lease_sha256=sha(canonical(self.lease)),
            chunk_ids=[chunk["id"] for chunk in self.source["chunks"]],roots=[0,1,2],belief_indices=list(range(35)))

    def _exclusive(self,name,value):
        body=canonical(value)
        descriptor=os.open(self.directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,"wb") as stream:
            stream.write(body);stream.flush();os.fsync(stream.fileno())
        directory=os.open(self.directory,os.O_RDONLY)
        try:os.fsync(directory)
        finally:os.close(directory)

    def _event(self,value):
        descriptor=os.open(self.directory/"INVOCATIONS.private.jsonl",os.O_WRONLY|os.O_CREAT|os.O_APPEND|os.O_NOFOLLOW,0o600)
        with os.fdopen(descriptor,"ab") as stream:
            stream.write(canonical(value)+b"\n");stream.flush();os.fsync(stream.fileno())

    def _replay(self,request_sha256):
        complete=self.directory/"COMPLETE.private.json"
        if complete.exists():
            try:
                descriptor=os.open(complete,os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(descriptor,"rb") as stream:raw=stream.read(4*1024**2+1)
                record=json.loads(raw)
                valid=(len(raw)<=4*1024**2 and raw==canonical(record)
                    and record["request_sha256"]==request_sha256
                    and record["binding_sha256"]==self.binding_sha256
                    and sha(canonical(record["result"]))==record["result_sha256"])
                intent_path=self.directory/"INTENT.private.json"
                descriptor=os.open(intent_path,os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(descriptor,"rb") as stream:intent_raw=stream.read(16385)
                intent=json.loads(intent_raw)
                valid=valid and len(intent_raw)<=16384 and intent_raw==canonical(intent)
                valid=valid and intent["request_sha256"]==request_sha256 and intent["binding_sha256"]==self.binding_sha256
                valid=valid and intent["source_binding_sha256"]==self.source_sha256 and sha(intent_raw)==record["intent_sha256"]
                descriptor=os.open(self.directory/"INVOCATIONS.private.jsonl",os.O_RDONLY|os.O_NOFOLLOW)
                with os.fdopen(descriptor,"rb") as stream:log_raw=stream.read(16*1024**2+1)
                valid=valid and len(log_raw)<=16*1024**2 and pin(log_raw)==record["invocations"]
                events=[json.loads(line) for line in log_raw.splitlines()]
                planned=len(self.source["chunks"])*35
                valid=valid and len(events)==2*planned and intent["planned_native_calls"]==planned
                valid=valid and all(event["ordinal"]==index//2 and event["kind"]==("before" if index%2==0 else "after")
                                    for index,event in enumerate(events))
                sequence=[(root["number"],belief,chunk) for root in self.source["roots"]
                          for belief in range(35) for chunk in root["chunk_ids"]]
                valid=valid and len(sequence)==planned and all(
                    type(event["ordinal"]) is int and canonical([event["root"],event["belief"],event["chunk"]])==canonical(sequence[index//2])
                    for index,event in enumerate(events))
                result=record["result"]
                valid=valid and result["completed"] is True and result["authority"]=="DENY_ALL"
                valid=valid and result["native_calls"]==planned and result["complete_root_queries"]==105
                valid=valid and result["source_binding_sha256"]==self.source_sha256 and result["owner_binding_sha256"]==self.binding_sha256
            except (OSError,ValueError,KeyError,TypeError):valid=False
            if not valid:reject("E_ALPHA_LOG","completed observation record failed integrity or identity checks")
            return record["result"]
        if (self.directory/"INTENT.private.json").exists():
            reject("E_ALPHA_OBSERVATION_UNKNOWN","original observation intent is incomplete; it is not retried")
        return None

    def observe(self,request_bytes):
        self._guard()
        expected=canonical(self.request())
        if type(request_bytes) is not bytes or request_bytes!=expected:
            reject("E_ALPHA_REQUEST","complete frozen observation request required")
        request_sha=sha(expected)
        replay=self._replay(request_sha)
        if replay is not None:return replay
        intent=dict(schema="hepta.wsp.alpha48-observation-intent.v1",request_sha256=request_sha,
            binding_sha256=self.binding_sha256,source_binding_sha256=self.source_sha256,
            planned_native_calls=len(self.source["chunks"])*35)
        try:self._exclusive("INTENT.private.json",intent)
        except FileExistsError:
            replay=self._replay(request_sha)
            if replay is not None:return replay
            reject("E_ALPHA_OBSERVATION_UNKNOWN","another observer owns the original intent")
        results=[];maximum_vector_width=0;maximum_action_width=0
        owned={chunk["id"]:(chunk,owner) for chunk,owner in zip(self.source["chunks"],self.owners)}
        for root in self.source["roots"]:
            for belief_index in range(35):
                if belief_index<33:
                    belief=[(Q,Q) if index==belief_index else (0,0) for index in range(33)]
                elif belief_index==33:belief=[(Q//33,(Q+32)//33)]*33
                else:belief=root["root_belief_Q48"]
                values={action:[] for action in root["groups"]}
                for chunk_id in root["chunk_ids"]:
                    chunk,owner=owned[chunk_id]
                    spec=chunk["specification"]
                    owner_head=owner.inspect();weights=owner.read(owner_head["artifact"])
                    binding=dict(scientific_protocol=self.source["scientific_protocol"]["sha256"],
                        source_head=root["head"]["sha256"],model=self.source["model"]["sha256"],dataset=self.source["dataset"]["sha256"],
                        control=sha(canonical(self.source["control"])),owner_manifest=self.binding_sha256,
                        weights=spec["weights_sha256"],belief=sha(canonical(dict(index=belief_index,endpoints=belief))))
                    context=dict(vectors=spec["vectors"],root=root["number"],node=root["state"],action=spec["action"],
                        first_vector=spec["first_vector"],belief_index=belief_index,tick=root["tick"],mask=root["mask"])
                    descriptor=pack(context,binding,belief);extent=OUTPUT_BASE+16*spec["vectors"]
                    ordinal=self.native_attempts
                    self._event(dict(kind="before",ordinal=ordinal,root=root["number"],belief=belief_index,chunk=chunk_id,
                        descriptor=pin(descriptor),weights=pin(weights),call_count_bounds=[0,1]))
                    self.native_attempts+=1
                    reply=self.backend.invoke(self.lease,TARGET,[dict(bytes_hex=descriptor.hex()),dict(bytes_hex=weights.hex()),
                        dict(byte_length=extent,fill_byte=165)])
                    if reply.get("termination_confirmed") is not True:
                        reject("E_ALPHA_NATIVE_UNKNOWN","native completion is not confirmed")
                    self.native_completed+=1
                    if (reply.get("status")!="returned" or canonical(reply.get("values"))!=canonical([0])
                            or canonical(reply.get("artifact"))!=canonical(self.lease["artifact"])
                            or canonical(reply.get("generation"))!=canonical(self.lease["generation"])):
                        reject("E_ALPHA_NATIVE","native result does not match the retained lease")
                    buffers=reply.get("buffers",[])
                    if (len(buffers)!=3 or canonical([row.get("argument") for row in buffers])!=canonical([0,1,2])
                            or [row.get("kind") for row in buffers]!=["readbuf","readbuf","mutbuf"]):
                        reject("E_ALPHA_NATIVE","native borrowed-buffer result shape differs")
                    bodies=[self.backend.read(row["artifact"]) for row in buffers]
                    if bodies[:2]!=[descriptor,weights] or len(bodies[2])!=extent:
                        reject("E_ALPHA_NATIVE","retained input/output bytes differ")
                    expected_status,expected_output=reference(descriptor,weights,extent)
                    self.reference_vector_dots+=spec["vectors"]
                    if expected_status!=0 or bodies[2]!=expected_output:
                        reject("E_ALPHA_NUMERICAL","native dot/max differs from exact endpoint-word reference")
                    decoded=decode_output(bodies[2])
                    maximum_vector_width=max(maximum_vector_width,max(upper-lower for lower,upper in decoded["rows"]))
                    values[str(spec["action"])].append(decoded["maximum"])
                    self._event(dict(kind="after",ordinal=ordinal,root=root["number"],belief=belief_index,chunk=chunk_id,
                        output=pin(bodies[2]),invocation=reply,endpoint_reference_equal=True,call_count_bounds=[1,1]))
                scores={action:(max(pair[0] for pair in pairs),max(pair[1] for pair in pairs)) for action,pairs in values.items()}
                source_reference=root["reference"][belief_index]
                for action,(lower,upper) in scores.items():
                    ref_lower,ref_upper=source_reference["values"][action]["Q48"]
                    if not lower<=ref_lower<=ref_upper<=upper:
                        reject("E_ALPHA_ENCLOSURE","complete native max does not enclose exact-source reference")
                    maximum_action_width=max(maximum_action_width,upper-lower)
                actions=sorted(map(int,scores))
                selected=max(actions,key=lambda action:scores[str(action)][0])
                lower=scores[str(selected)][0]
                certified=all((lower>scores[str(action)][1] if action<selected else lower>=scores[str(action)][1])
                              for action in actions if action!=selected)
                if certified and selected!=source_reference["action"]:
                    reject("E_ALPHA_ACTION","certified action differs from frozen exact reference")
                results.append(dict(root=root["number"],belief=belief_index,scores=scores,
                    certified_action=selected if certified else None,reference_action=source_reference["action"]))
        self._guard()
        if len(results)!=105 or self.native_attempts!=len(self.source["chunks"])*35 or self.native_completed!=self.native_attempts:
            reject("E_ALPHA_COVERAGE","complete root/belief/chunk observation is missing")
        record=dict(schema="hepta.wsp.alpha48-complete-observation.v1",completed=True,authority="DENY_ALL",
            source_binding_sha256=self.source_sha256,owner_binding_sha256=self.binding_sha256,
            native_calls=self.native_completed,native_vector_dots=self.reference_vector_dots,
            independent_endpoint_reference_vector_dots=self.reference_vector_dots,
            complete_root_queries=105,complete_action_values=sum(len(row["scores"]) for row in results),
            certified_actions=sum(row["certified_action"] is not None for row in results),
            unresolved_actions=sum(row["certified_action"] is None for row in results),
            maximum_vector_width_units=maximum_vector_width,maximum_action_width_units=maximum_action_width,
            owner_objects=len(self.owners),all_owner_heads_unchanged=True,parameter_operations=0,
            new_Actor_calls=0,new_teacher_DPs=0,new_alpha_compilations=0,new_worlds=0,gradient_calls=0,
            production_applied=False,atomic_multi_owner_update=False,rows=results)
        log_raw=(self.directory/"INVOCATIONS.private.jsonl").read_bytes()
        envelope=dict(request_sha256=request_sha,binding_sha256=self.binding_sha256,
            intent_sha256=sha(canonical(intent)),invocations=pin(log_raw),result=record,result_sha256=sha(canonical(record)))
        self._exclusive("COMPLETE.pending.private.json",envelope)
        os.link(self.directory/"COMPLETE.pending.private.json",self.directory/"COMPLETE.private.json")
        descriptor=os.open(self.directory,os.O_RDONLY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)
        return record
