# Copyright 2026 TrillionniumFoundation
# SPDX-License-Identifier: Apache-2.0
"""Reuse an admitted local HIA code slot through a fresh official lease."""
from pathlib import Path
import json
from manifest_contract import canonical,sha,require
from service_worker import Worker
from hepta.hia_agent_contract import installation_manifest
from hepta.hia_agent_service import HIAAgentService
from tools.hia_agent_native_qualification import Session,ToolClient


class ExistingStateWorker(Worker):
    def __init__(self,compiler,output,inputs,state):
        super().__init__(compiler,output,inputs,installation_manifest())
        self.state=Path(state).resolve()
        self.profile_sha256=sha(canonical(dict(state_root=str(self.state),artifact_roots=[str(inputs)],
            installation=self.identities)))


class LeaseBackend:
    def __init__(self,compiler,private_output,inputs,state,old_lease,save):
        self.worker=ExistingStateWorker(Path(compiler).resolve(),private_output,inputs,state)
        self.client=ToolClient(self.worker.call)
        self.session=Session(self.client,prefix="wsp-alpha48-generation-7b12-v1")
        self.inputs,self.save=inputs,save
        self.reads=self.native_attempts=self.native_confirmed=self.capture_attempts=self.captures=0
        self.lease=None
        self.service=HIAAgentService(str(self.worker.state),artifact_roots=(str(inputs),))
        try:
            require(all(getattr(self.service,name) is None for name in
                ("producer","scalar_call_execution","hosted_scalar","typed_workspace","complete_pipeline_source",
                 "_candidate_budget","_slot_ledger","_slot_result")),
                "E_GEN_BACKEND_PROFILE","reused reference-lease execution profile changed")
            old=self.service.store.db.execute("SELECT * FROM leases WHERE id=?",(old_lease["id"],)).fetchone()
            require(old is not None and old["active"]==0 and old["slot"]==old_lease["slot"]
                and old["generation"]==old_lease["generation"]
                and canonical(json.loads(old["artifact"]))==canonical(old_lease["artifact"]),
                "E_GEN_CODE_LEASE","original qualified code lease is not confirmed released")
            self.save(private_output/"LEASE_ACQUIRE_INTENT.private.json",dict(slot=old_lease["slot"],
                expected_native_sha256=old_lease["artifact"]["sha256"],expected_generation=old_lease["generation"],
                original_released_lease_sha256=sha(canonical(old_lease)),acquire_attempt_count_bounds=[0,1]))
            lease=self.service.acquire_slot(old_lease["slot"])
            self.lease=lease
            self.save(private_output/"LEASE.private.json",lease)
            require(lease["id"]!=old_lease["id"] and lease["generation"]==old_lease["generation"]
                and canonical(lease["artifact"])==canonical(old_lease["artifact"]),
                "E_GEN_CODE_LEASE","new legitimate lease does not pin the qualified code generation")
        except BaseException:
            if self.lease is not None:
                # A known fresh lease with zero calls is ours to release through
                # the original service API. Its acquired handle is already durable.
                try:
                    released=self.service.release_slot(self.lease)
                    self.save(private_output/"REFUSED_LEASE_RELEASE.private.json",released)
                    if released.get("released") is True:self.lease=None
                finally:self.service.close()
            else:self.service.close()
            raise

    def capture(self,name,body):
        require(type(name) is str and Path(name).name==name and type(body) is bytes and 0<len(body)<=65536,
            "E_GEN_CAPTURE","bounded private tensor input required")
        identity=self.save(self.inputs/name,body)
        self.capture_attempts+=1
        response=self.client.result("hia_artifact",self.session.arguments(context=False,
            artifact_profile=self.session.profiles["artifact"],source=dict(kind="path",path=str((self.inputs/name).resolve()),
            max_bytes=len(body),expected_sha256=identity["sha256"])))
        self.captures+=1
        require(response["artifact"]["sha256"]==identity["sha256"],"E_GEN_CAPTURE","captured tensor identity differs")
        return response["artifact"]

    def read(self,reference):
        self.reads+=1
        return self.service.store.get(reference)[0]

    def invoke(self,lease,function,arguments):
        self.native_attempts+=1
        response=self.service.invoke_lease(lease,function,arguments)
        if response.get("termination_confirmed") is True:self.native_confirmed+=1
        return response

    def release(self):
        require(self.native_attempts==self.native_confirmed,"E_GEN_NATIVE_UNKNOWN","unknown execution retains its original code lease")
        require(self.lease is not None,"E_GEN_CODE_LEASE","no live code lease to release")
        response=self.service.release_slot(self.lease)
        require(response["released"] is True,"E_GEN_CODE_LEASE","code lease release not confirmed")
        self.lease=None
        return response

    def close(self):self.service.close()
