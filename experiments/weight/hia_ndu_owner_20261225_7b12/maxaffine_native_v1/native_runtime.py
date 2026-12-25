# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Existing official worker/lease API, with three frozen byte-buffer inputs."""
from pathlib import Path
from dot_contract import TARGET,canonical,pin
from service_worker import Worker
from hepta.hia_agent_contract import installation_manifest
from hepta.hia_agent_service import HIAAgentService
from tools.hia_agent_native_qualification import Session,ToolClient


class Runtime:
    def __init__(self,compiler,private_output,inputs,save):
        self.worker=Worker(Path(compiler).resolve(),private_output,inputs,installation_manifest())
        self.client=ToolClient(self.worker.call)
        self.inputs,self.save=inputs,save
        self.service=self.session=self.lease=None
        self.attempts=self.completed=self.reads=0
        self.admission_may_be_in_flight=False
        self.admission_native_calls=0
        self.unavailable=False

    def admit(self,source,cases):
        inputs,save=self.inputs,self.save
        class PathSession(Session):
            sequence=0
            def artifact(self,content):
                raw=content.encode() if isinstance(content,str) else canonical(content)
                if len(raw)<=65536:return super().artifact(content)
                if len(raw)>8*1024**2:raise ValueError("frozen artifact exceeds existing path limit")
                self.sequence+=1
                path=(inputs/("frozen-%03d.private.json"%self.sequence)).resolve()
                identity=save(path,raw)
                return self.client.result("hia_artifact",self.arguments(context=False,
                    artifact_profile=self.profiles["artifact"],source=dict(kind="path",path=str(path),
                    max_bytes=len(raw),expected_sha256=identity["sha256"]))) ["artifact"]
        session=PathSession(self.client,prefix="wsp-alpha48-1225")
        session.freeze(dict(schema="hepta.hia.agent.workload.v2",
            foreign_buffer_exports=[dict(function=TARGET,max_buffer_bytes=65536)],
            cases=[dict(function=TARGET,arguments=[dict(bytes_hex=descriptor.hex()),dict(bytes_hex=weights.hex()),
                dict(byte_length=extent,fill_byte=165)],expected=dict(status="returned",values=[code]))
                for descriptor,weights,extent,code in cases],warmup_iterations=0,repetitions=1))
        base=session.import_program(source,format="hia-asm.v1")
        candidate=session.import_program(source,format="hia-asm.v1")
        verified=session.verify(candidate)
        base_build=session.emit(base)
        build=session.emit(candidate,receipts=[verified["verification_receipt"]])
        encoding=session.encoding(candidate,build)
        assert encoding["checks"][0]["status"]=="proved"
        receipts=[verified["verification_receipt"],encoding["verification_receipt"]]
        self.admission_may_be_in_flight=True
        evaluated=session.evaluate(base_build,build,receipts=receipts)
        assert evaluated["outcome"]=="unchanged" and evaluated["planned_workload_complete"]
        self.admission_may_be_in_flight=False
        self.admission_native_calls=2*len(cases)
        slot="wsp-alpha48-20261225/62649/readonly-shadow-value"
        adopted=self.client.result("hia_adopt",session.arguments(target_slot=slot,
            expected_current=dict(generation="0",epoch="0"),candidate_artifact=build["native_artifact"],
            evaluation_receipt=evaluated["evaluation_receipt"],verification_receipts=receipts))
        self.session=session
        self.service=HIAAgentService(str(self.worker.state),artifact_roots=(str(inputs),))
        self.lease=self.service.acquire_slot(slot)
        assert self.lease["artifact"]==build["native_artifact"]
        return dict(native_artifact=build["native_artifact"],evaluation=evaluated,adopted=adopted)

    def capture(self,name,body):
        if type(name) is not str or Path(name).name!=name or not name:
            raise ValueError("flat private artifact name required")
        path=self.inputs/name
        identity=self.save(path,body)
        return self.client.result("hia_artifact",self.session.arguments(context=False,
            artifact_profile=self.session.profiles["artifact"],source=dict(kind="path",path=str(path),
            max_bytes=len(body),expected_sha256=identity["sha256"]))) ["artifact"]

    def read(self,reference):
        if self.unavailable:raise RuntimeError("backend reading is disabled")
        self.reads+=1
        return self.service.store.get(reference)[0]

    def invoke(self,lease,function,arguments):
        if self.unavailable:raise RuntimeError("backend execution is disabled")
        self.attempts+=1
        reply=self.service.invoke_lease(lease,function,arguments)
        if reply.get("termination_confirmed") is True:self.completed+=1
        return reply

    def release(self):
        if self.lease is not None:
            if self.attempts!=self.completed:
                raise RuntimeError("unconfirmed native invocation retains its original code lease")
            assert self.service.release_slot(self.lease)["released"] is True
            self.lease=None

    def close(self):
        if self.service is not None:self.service.close()
