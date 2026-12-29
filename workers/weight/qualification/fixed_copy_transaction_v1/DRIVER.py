#!/usr/bin/env python3
"""One administrator-bound private-copy patch -> quality reject -> inverse transaction.

Preparation is AST-only. A separate exact root approval is required to execute.
Two sessions remain distinct: a legacy patch-role session and a quality-only
session. They share a durable controller transaction, not a cross-store ACID
commit. Unknown original effects cannot grant any inverse or replacement key.
"""
import argparse
import base64
import importlib.util
import json
import os
from pathlib import Path
import resource
import signal
import sqlite3
import sys
import time
import traceback

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from TRANSACTION_CORE import (Journal,UnknownOriginal,canonical,decode,digest,pin,equal,
    read_regular,persist,check,parse_source,patch_program,verify_patch_bytes,
    handoff_binding,rollback_authorization,restore_qualification)

PROFILES = ("original_actual","stage_actual","inverse_actual")


def load_module(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[name]=module
    spec.loader.exec_module(module)
    return module


def fixed(descriptor,limit=4*1024*1024):
    raw=read_regular(descriptor["path"],limit)
    check(pin(raw)=={k:descriptor[k] for k in ("bytes","sha256")},"fixed source identity differs")
    return raw


def receipt_file(path):
    value=decode(read_regular(path))
    check(set(value)=={"sha256","payload"} and value["sha256"]==digest(value["payload"]),
          "retained receipt envelope differs")
    return value["payload"]


def journal_result(journal,name):
    return journal.read(name+".done")["result"]


def official_ref(root,reference,*,kind=None):
    """Observe the full official reference and metadata, without a service constructor."""
    check(type(reference) is dict and set(reference)=={"id","sha256","uri"},"official reference fields")
    db=sqlite3.connect((root/"state.sqlite3").as_uri()+"?mode=ro",uri=True)
    try:
        db.execute("PRAGMA query_only=ON")
        row=db.execute("SELECT id,sha256,uri,kind,metadata FROM artifacts WHERE id=?",
                       (reference["id"],)).fetchone()
        check(row is not None and tuple(row[:3])==tuple(reference[k] for k in ("id","sha256","uri")),
              "official artifact reference differs")
        check(kind is None or row[3]==kind,"official artifact kind differs")
        metadata=decode(row[4])
    finally:
        db.close()
    path=root/"artifacts"/reference["sha256"]
    check(path.resolve(strict=True)==path,"artifact path is not ordinary")
    return path,metadata


def bind_inputs(protocol,case):
    """Before any admission, pin sources, dependencies and retained scientific data."""
    watched={}
    for name,identity in protocol["source_files"].items():
        path=HERE/name
        raw=read_regular(path)
        check(pin(raw)==identity,"transaction source differs: "+name)
        watched[str(path)]=identity
    for descriptor in protocol["external_sources"].values():
        fixed(descriptor)
        watched[descriptor["path"]]={k:descriptor[k] for k in ("bytes","sha256")}
    old=decode(fixed(protocol["numerical_protocol"]))
    watched[protocol["numerical_protocol"]["path"]]={k:protocol["numerical_protocol"][k] for k in ("bytes","sha256")}
    deps=protocol["dependencies"]
    inventory=decode(fixed(deps["inventory"]))
    watched[deps["inventory"]["path"]]={k:deps["inventory"][k] for k in ("bytes","sha256")}
    check(deps["active_files"]==old["dependencies"]["active_files"]
          and deps["root"]==old["dependencies"]["root"],"original dependency selection differs")
    actual=sorted(str(q.relative_to(deps["root"])) for q in Path(deps["root"]).rglob("*") if q.is_file())
    check(actual==sorted(deps["active_files"]) and len(actual)==121,"private dependency closure differs")
    for name in actual:
        path=Path(deps["root"])/name
        identity={k:inventory["files"][name][k] for k in ("bytes","sha256")}
        check(pin(read_regular(path))==identity,"private dependency changed")
        watched[str(path)]=identity
    for name,identity in old["hepta_support_sources"].items():
        path=Path(protocol["hepta_source"])/name
        check(pin(read_regular(path))==identity,"Hepta support source changed")
        watched[str(path)]=identity
    for name in ("runtime_binary","jobctl_binary"):
        desc=protocol[name]
        fixed(desc,40*1024*1024)
        watched[desc["path"]]={k:desc[k] for k in ("bytes","sha256")}
    inputs={}
    admin=case/"quality"/"admin_inputs"
    admin.mkdir(mode=0o700)
    descriptors={}
    for name,desc in protocol["input_files"].items():
        raw=fixed(desc)
        inputs[name]=raw;watched[desc["path"]]=pin(raw)
        path=admin/(name+".private")
        identity=persist(path,raw)
        descriptors[name]={"path":str(path),**identity}
    # This is evidence inheritance. It does not run the original 72 calls again.
    prefix=protocol["inherited_original_prefix"]
    audit=decode(fixed(prefix["audit_result"]))
    terminal=decode(fixed(prefix["audit_terminal"]))
    old_result=decode(fixed(prefix["original_result"]))
    check(audit["passed"] is True and audit["completed_original_profile_rows"]==72
          and audit["gate_recount"]["decision"]=="ACCEPT"
          and audit["original_driver_still_failed"] is True
          and audit["original_single_session_216_not_qualified"] is True,
          "original prefix has no completed independent audit")
    check(terminal["terminal_publication_confirmed"] is True and terminal["state"]=="succeeded"
          and terminal["exit_code"]==0 and terminal["output_complete"] is True
          and terminal["output_durable"] is True and terminal["job_id"]==prefix["audit_job_id"],
          "original audit terminal differs")
    check(old_result["passed"] is False and old_result["owned_native_calls"]==72,
          "original failed qualification identity differs")
    for desc in (prefix["audit_result"],prefix["audit_terminal"],prefix["original_result"]):
        watched[desc["path"]]={k:desc[k] for k in ("bytes","sha256")}
    return inputs,descriptors,watched


def source_after(watched):
    observed={}
    for path,identity in watched.items():
        observed[path]=pin(read_regular(path,max(identity["bytes"],4*1024*1024)))
    check(observed==watched,"source or historical input changed")
    return observed


class Endpoint:
    """One original Runtime worker with no automatic effect replay."""
    def __init__(self,owner,name,case,sessions,binary,source,entry,authority,profile_sha,lease_count):
        self.owner,self.name,self.case,self.sessions=owner,name,case,sessions
        self.store=Path(authority["native_service_roots"][0])
        self.expected_leases=lease_count
        self.config=owner.configuration(case,sessions,binary,source,entry,authority)
        host=self.config["hosts"]["qualified_loopback"]
        host["allowed_read_path_prefixes"]=[str(case),str(sessions),str(HERE/"worker_bundle"),
            str(source),str(binary),owner.protocol["dependencies"]["root"]]
        worker=self.config["weight_workers"]["native_fixture"]
        worker.update(python_executable=str(HERE/"worker_bundle/python_isolated"),
                      max_lifetime_seconds=480,max_request_ms=120000,
                      max_requests_per_session=12,max_cpu_threads=1,
                      input_roots=[str(case/"admin_inputs")])
        self.config_path=case/"runtime.private.json"
        self.config_pin=persist(self.config_path,canonical(self.config)+b"\n")
        self.server=None;self.session=None;self.open_receipt=None;self.epoch=0;self.closed=False
        self.open_request={"profile":"native_fixture","idempotency_key":owner.protocol["operation_key"]+"-"+name,
            "params":{"provider":"hia_owned_v1","expected_profile_sha256":profile_sha,
                      "timeout_ms":30000,"idle_timeout_s":180,"cpu_threads":1}}

    def connect(self):
        self.epoch+=1
        self.server=self.owner.Mcp(self.owner.binary,self.config_path,self.case,"controller"+str(self.epoch))

    def native_root(self):
        check(self.session is not None,"original session not known")
        return self.sessions/self.session/"artifacts/native"

    def open(self):
        name="open."+self.name
        request={"endpoint":self.name,"tool":"weight_open","arguments":self.open_request,
                 "configuration":self.config_pin}
        fresh=self.owner.journal.begin(name,request,{})
        check(fresh,"a new qualification never re-admits an unfinished open")
        self.owner.pending={"endpoint":self.name,"kind":"open","request_id":"open","job_id":None}
        admitted=self.server.call("weight_open",self.open_request)
        self.session=admitted["session_id"]
        self.owner.pending.update(session_id=self.session,job_id=admitted["job_id"])
        self.owner.journal.write(name+".admission",admitted)
        opened=self.server.worker_reply(self.session)
        check(opened["ok"] and opened["result"]["opened"] is True
              and opened["result"]["recovery_only"] is False
              and opened["result"]["fresh_official_leases"]==self.expected_leases
              and opened["result"]["torch_initialized"] is False,"typed original admission unavailable")
        plan=receipt_file(self.native_root()/"role-plan.json")
        group=self.owner.q.public_cgroup(self.owner.q.cgroup(plan["process_id_at_admission"]))
        check(group["memory_max"]==str(2*1024**3) and group["nice"]==10,"worker memory/nice differs")
        self.owner.q.cpu_quota(group,100)
        check(group["cmdline"][:3]==["/usr/bin/python3","-I","-S"]
              and group["cmdline"][3]==str(self.owner.entry),"worker interpreter differs")
        self.open_receipt={"admission":admitted,"response":opened,"resource":group,"plan":pin(read_regular(self.native_root()/"role-plan.json"))}
        self.owner.journal.complete(name,self.open_receipt)
        self.owner.pending=None
        self.owner.report["worker_resources"][self.name]=group

    def client_resource(self,terminal):
        path=self.case/"jobs"/"jobs"/terminal["job_id"]/"request.json"
        raw=read_regular(path)
        request=decode(raw)
        check(request["job_id"]==terminal["job_id"]
              and request["launch_nonce"]==terminal["launch_nonce"]
              and request["memory_max_bytes"]==512*1024**2
              and request["cpu_quota_percent"]==50 and request["nice"]==10
              and request["executable"]==str(self.owner.binary)
              and request["args"][0]=="weight-client"
              and request["execution_mode"]=="operator"
              and request["allow_detached_fallback"] is False,
              "original serialized client resource contract differs")
        args=request["args"]
        check(args[args.index("--session-id")+1]==self.session
              and args[args.index("--expected-client-sha256")+1]==self.owner.protocol["runtime_binary"]["sha256"]
              and args[args.index("--expected-package-sha256")+1]==self.owner.protocol["worker_package_sha256"],
              "original client source/session binding differs")
        return {"request_file":pin(raw),"memory_max_bytes":request["memory_max_bytes"],
                "cpu_quota_percent":request["cpu_quota_percent"],"nice":request["nice"],
                "supervisor_request_bound_to_original_terminal":True}

    def call_once(self,name,request,dependencies):
        check(self.owner.pending is None,"another original client remains unresolved")
        wire={"endpoint":self.name,"tool":"weight_call","arguments":request}
        fresh=self.owner.journal.begin(name,wire,dependencies)
        done=self.owner.journal.read(name+".done",optional=True)
        if done is not None:
            return done["result"]
        # An unfinished intent can only observe the original request below.
        # It never calls weight_call again, even if no original job was admitted.
        self.owner.pending={"endpoint":self.name,"kind":"call","session_id":self.session,
                            "request_id":request["request_id"],"job_id":None}
        admission=self.owner.journal.read(name+".admission",optional=True)
        if fresh:
            admission=self.server.call("weight_call",request)
            self.owner.journal.write(name+".admission",admission)
        expected=None if admission is None else admission["job_id"]
        self.owner.pending["job_id"]=expected
        reply=self.server.worker_reply(self.session,request["request_id"])
        terminal=self.owner.q.observe_original_client(self.server,self.session,request["request_id"],
                                                       expected,allow_failed=True)
        check(terminal["job_id"] is not None,"missing original client identity")
        resource_record=self.client_resource(terminal)
        value={"admission":admission,"reply":reply,"terminal":terminal,"resource":resource_record,
               "original_request":request,"retransmitted":False}
        self.owner.journal.complete(name,value)
        self.owner.pending=None
        self.owner.report["client_terminals"].append({"endpoint":self.name,
            "request_id":request["request_id"],"observation":terminal})
        check(terminal["state"]=="succeeded" and terminal["exit_code"]==0 and reply["ok"],
              "original client returned a confirmed failure")
        return value

    def restart_controller(self):
        check(self.owner.pending is None,"cannot restart into another effect after UNKNOWN")
        before=self.owner.q.official_snapshot(self.store)["logical_sha256"]
        self.server.stop();self.server=None
        self.connect()
        reopened=self.server.call("weight_open",self.open_request)
        check(reopened["job_id"]==self.open_receipt["admission"]["job_id"]
              and reopened["session_id"]==self.session,"controller restart changed original worker")
        check(self.owner.q.official_snapshot(self.store)["logical_sha256"]==before,
              "controller restart changed owner ledger")
        return {"same_worker":True,"same_session":True,"new_owned":0,"rust_controller_epoch":self.epoch,
                "python_coordinator_process_restarted":False}

    def replay_completed(self,name,conflict):
        done=journal_result(self.owner.journal,name)
        request=done["original_request"]
        check(self.owner.pending is None and done["terminal"]["state"]=="succeeded","only known completed replay")
        before=self.owner.q.official_snapshot(self.store)["logical_sha256"]
        repeated=self.server.call("weight_call",request)
        check(repeated["job_id"]==done["admission"]["job_id"]
              and equal(self.server.worker_reply(self.session,request["request_id"]),done["reply"]),
              "completed replay changed original result")
        check(self.server.raw("weight_call",conflict).get("isError"),"changed key content was accepted")
        check(self.owner.q.official_snapshot(self.store)["logical_sha256"]==before,
              "completed replay/conflict invoked native code")
        return {"same_client_job":True,"same_complete_reply":True,"changed_content_refused":True,"extra_owned":0}

    def close_known(self):
        check(self.owner.pending is None,"unknown original client forbids a parallel close client")
        before=self.owner.q.official_snapshot(self.store)
        check(all(r["state"]=="complete" for r in before["owned_calls"]),
              "pending original native calls forbid blind cleanup")
        name="close."+self.name
        request={"endpoint":self.name,"tool":"weight_close","session_id":self.session}
        fresh=self.owner.journal.begin(name,request,{})
        done=self.owner.journal.read(name+".done",optional=True)
        if done is not None:
            return done["result"]
        if not fresh:
            raise UnknownOriginal("unfinished original close requires read-only reconciliation")
        self.owner.pending={"endpoint":self.name,"kind":"close","session_id":self.session,
                            "request_id":"close","job_id":None}
        # weight_close is the coordinator's bounded continuation of its one
        # immutable original close intent; it cannot create another close key.
        closing=self.server.call("weight_close",{"session_id":self.session})
        terminal=self.owner.q.observe_original_client(self.server,self.session,"close",allow_failed=True)
        self.owner.pending["job_id"]=terminal["job_id"]
        check(terminal["state"]=="succeeded" and terminal["exit_code"]==0,"close client failed")
        for _ in range(7):
            if closing.get("closed"):
                break
            next_value=self.server.call("weight_close",{"session_id":self.session})
            check(next_value.get("close_job_id") in (None,terminal["job_id"]),"close continuation changed client")
            closing=next_value
        check(closing.get("closed") is True and closing["cleanup_confirmed"] is True
              and closing["worker_termination_confirmed"] is True,"cleanup/worker termination unconfirmed")
        worker=self.server.call("weight_status",{"session_id":self.session,"wait_seconds":30})
        check(self.owner.q.trusted_terminal(worker) and worker["state"] in ("succeeded","cancelled"),
              "original worker has no trusted terminal")
        ack_path=self.native_root()/"close.ack.json"
        ack=read_regular(ack_path)
        check(receipt_file(ack_path)["closed"] is True,"native close ACK not confirmed")
        value={"receipt":closing,"client_terminal":terminal,"worker_terminal":worker,"original_ACK":pin(ack),
               "client_resource":self.client_resource(terminal)}
        self.owner.journal.complete(name,value)
        self.owner.pending=None;self.closed=True
        self.owner.report["client_terminals"].append({"endpoint":self.name,"request_id":"close","observation":terminal})
        self.owner.report["closes"][self.name]=value
        return value


class Transaction:
    def __init__(self,protocol,protocol_pin,case,inputs,descriptors,watched):
        self.protocol,self.protocol_pin,self.case=protocol,protocol_pin,case
        self.inputs,self.descriptors,self.watched=inputs,descriptors,watched
        self.binary=Path(protocol["runtime_binary"]["path"])
        self.entry=HERE/"worker_bundle/worker_transaction.py"
        self.pending=None;self.endpoints={};self.journal=None
        self.report={"schema":"hepta.fixed-copy.patch-quality-transaction-result.v1","passed":False,
            "protocol":protocol_pin,"operation_key":protocol["operation_key"],"phase":"prepared",
            "model_calls":0,"RN_reference_calls":0,"v2_recomputed":0,"training_steps":0,
            "production_eligible":False,"live_model_modified":False,"new_holdout":False,
            "single_session":False,"two_separate_sessions_one_controller_transaction":True,
            "cross_store_ACID_atomicity":False,"worker_resources":{},"client_terminals":[],"closes":{},
            "failures":[],"actual_owned_patch":None,"actual_owned_quality":None,
            "planned_owned_patch":2,"planned_owned_quality":144,"new_original72":0,
            "unknown_is_not_a_quality_reject":True,"stage_template_is_not_actual_handoff":True,
            "initialization_wall_seconds":None,"compile_admissions":{}}

    def prepare(self):
        start=time.monotonic()
        deps=Path(self.protocol["dependencies"]["root"])
        source=Path(self.protocol["hepta_source"])
        sys.path[:0]=[str(HERE/"reference"),str(HERE/"worker_bundle"),str(source),str(deps)]
        self.q=load_module("bound_quality_reference",HERE/"reference/quality_reference.py")
        self.f32=load_module("bound_patch_reference",HERE/"reference/f32_reference.py")
        from qualify_native_route_mcp import Mcp,configuration
        from qualify_native_route import database_state
        from weight_runtime.native_factory import AUTHORITY_SCHEMA,PROVIDER,hepta_source_identity
        from weight_runtime.native_lifecycle import SCHEMA
        from weight_runtime.transport import package_identity
        from weight_runtime.errors import canonical as runtime_canonical,digest as runtime_digest
        self.Mcp,self.configuration,self.database_state=Mcp,configuration,database_state
        self.hepta_source_identity=hepta_source_identity
        check(hepta_source_identity(source)==self.protocol["hepta_package_sha256"],"whole Hepta package changed")
        coordinator=self.q.public_cgroup(self.q.cgroup(os.getpid()))
        check(coordinator["memory_max"]==str(2*1024**3) and coordinator["nice"]==19,
              "actual coordinator memory/nice differs")
        self.q.cpu_quota(coordinator,200)
        self.report["coordinator_resource_readback"]=coordinator
        check(package_identity(self.entry)["package_sha256"]==self.protocol["worker_package_sha256"],
              "transaction worker package differs")
        self.binding={"schema":"hepta.fixed-copy.patch-quality-transaction.v1",
            "operation_key":self.protocol["operation_key"],"protocol":self.protocol_pin,
            "runtime":self.protocol["runtime_binary"],"worker_package_sha256":self.protocol["worker_package_sha256"],
            "source_adapter":pin(self.inputs["source_adapter"]),"stage_adapter":pin(self.inputs["stage_adapter"]),
            "restored_adapter":pin(self.inputs["restored_adapter"]),
            "function_cache_key_sha256":digest(decode(self.inputs["capture_result"])["function_cache_key"]),
            "decision_evidence_key_sha256":digest(decode(self.inputs["qualified_result"])["decision_evidence_key"]),
            "planned_owned":{"patch":2,"quality":144},"production_eligible":False}
        self.journal=Journal(self.case/"transaction",self.binding,fresh=True)
        # Compilation is a new measured admission, not an inherited success.
        imports=(runtime_canonical,runtime_digest,package_identity,hepta_source_identity,SCHEMA,PROVIDER,AUTHORITY_SCHEMA)
        self.journal.begin("admission.patch",{"kernel":self.protocol["patch_kernel"],
            "only_patch_role_invoked":True},{})
        authority,admission,profile_sha=self.f32.prepare_manifest(self.case/"patch"/"services",source,self.entry,
            Path(self.protocol["patch_kernel"]["path"]),self.protocol_pin,pin(self.inputs["source_adapter"]),imports)
        check(equal(admission["workload"],self.protocol["patch_admission_workload"]),
              "patch admission workload differs from the frozen protocol")
        root=Path(authority["native_service_roots"][0])
        admission_journal=self.case/"patch"/"services"/"compile_admission.jsonl"
        fd=os.open(admission_journal,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        measured_path,_=official_ref(root,admission["evaluation"]["measurements"])
        measurements=decode(read_regular(measured_path))
        rows=measurements["observations"]
        counts={"Core":0,"native":0}
        for row in rows:
            for key in ("baseline_vm","candidate_vm","baseline_native","candidate_native"):
                if key in row:
                    counts["native" if key.endswith("_native") else "Core"]+=1
        check(len(rows)==measurements["planned_cases"]==1 and counts=={"Core":2,"native":2},
              "patch admission workload count differs")
        for key in ("baseline_vm","candidate_vm","baseline_native","candidate_native"):
            observation=rows[0][key]
            check(observation["status"]=="returned" and observation["values"]==[0],"patch admission return")
            buffers={item["argument"]:item for item in observation["buffers"]}
            check(set(buffers)=={0,1}
                  and buffers[0]["sha256"]==pin(self.f32.patch_image(4,[]))["sha256"]
                  and buffers[1]["sha256"]==pin(bytes(16))["sha256"],"patch zero-admission bytes differ")
        persist(self.case/"patch"/"PATCH_COMPILE_ADMISSION.json",admission)
        persist(self.case/"patch"/"PATCH_COMPILE_MEASUREMENTS.json",measurements)
        self.journal.complete("admission.patch",{"authority":authority,"profile_sha256":profile_sha,
            "counts":counts,"admission":admission,"measurements":pin(read_regular(measured_path))})
        self.report["compile_admissions"]["patch"]={"Core":2,"native":2,"new_owned":0}
        self.patch_authority,self.patch_profile_sha=authority,profile_sha
        self.journal.begin("admission.quality",{"kernel":pin(self.inputs["kernel_source"]),"owned_budget":144},
                           {"admission.patch.done":self.journal.ref("admission.patch.done")})
        qreport={}
        quality_authority,profile,contract=self.q.prepare_service(self.case/"quality",source,self.entry,
            self.inputs,self.descriptors,self.protocol["quality_admission_protocol"],qreport)
        self.journal.complete("admission.quality",{"authority":quality_authority,"profile":profile,
            "contract":contract,"report":qreport})
        self.quality_authority,self.quality_profile,self.quality_contract=quality_authority,profile,contract
        check(qreport["compile_admission"]["Core_observed"]==qreport["compile_admission"]["native_observed"]==2,
              "quality admission count differs")
        self.report["compile_admissions"]["quality"]=qreport["compile_admission"]
        for name,authority,sha,count in (("patch",self.patch_authority,self.patch_profile_sha,3),
                ("quality",self.quality_authority,digest(self.quality_profile),1)):
            sessions=Path(self.protocol["sessions"][name])
            check(not sessions.exists() and len(os.fsencode(sessions))+40<=103,"unique bounded session path")
            sessions.mkdir(mode=0o700)
            endpoint=Endpoint(self,name,self.case/name,sessions,self.binary,source,self.entry,authority,sha,count)
            self.endpoints[name]=endpoint
        self.report["initialization_wall_seconds"]=time.monotonic()-start

    def connect_and_open(self):
        for name in ("patch","quality"):
            endpoint=self.endpoints[name]
            endpoint.connect();endpoint.open()
        check(self.q.official_snapshot(self.endpoints["patch"].store)["active_leases"]==3
              and self.q.official_snapshot(self.endpoints["quality"].store)["active_leases"]==1,
              "role lease counts differ")

    def patch(self,phase,input_payload,dependencies):
        endpoint=self.endpoints["patch"]
        original=self.inputs["source_adapter"]
        _,_,words=parse_source(original)
        program=patch_program(words,inverse=phase=="inverse")
        request={"session_id":endpoint.session,"request_id":"transaction-"+phase+"-patch","op":"probe",
            "params":{"role":"patch","function":"patch_f32","arguments":[{"bytes_hex":program.hex()},
                {"bytes_hex":input_payload.hex()}],"timeout_ms":30000}}
        evidence=endpoint.call_once("patch."+phase,request,dependencies)
        response=evidence["reply"]["result"]
        nr=endpoint.native_root()
        call_key=digest(request["request_id"])
        intent=receipt_file(nr/("call-"+call_key+".intent.json"))
        done=receipt_file(nr/("call-"+call_key+".done.json"))
        from PATCH_REPLY_BRIDGE import inner_patch_result
        returned=inner_patch_result(response,done["result"],endpoint.session)
        plan=receipt_file(nr/"role-plan.json")
        params={k:v for k,v in request["params"].items() if k!="timeout_ms"}
        expected={"request_id":request["request_id"],"session_id":endpoint.session,
                  "plan_sha256":digest(plan),"params":params}
        check(equal(intent,expected) and done["request_sha256"]==digest(expected),"patch lifecycle input changed")
        role=plan["profile"]["roles"]["patch"]
        lease=receipt_file(nr/"role-patch.done.json")["lease"]
        owner=plan["owners"][role["service"]]["owner"]
        db=self.q.official_snapshot(endpoint.store)
        check(len(db["owned_calls"])==(1 if phase=="stage" else 2)
              and all(r["state"]=="complete" for r in db["owned_calls"]),
              "patch owner contains an extra or unknown call")
        saved=[r for r in db["owned_calls"] if r["owner"]==owner and r["request_id"]=="runtime/"+call_key]
        check(len(saved)==1 and saved[0]["state"]=="complete" and saved[0]["completed_ns"] is not None,
              "patch original owned call lacks completion")
        args=decode(saved[0]["request"])
        check(equal(args,{"acquire_request_id":plan["acquisition_keys"]["patch"],"lease":lease,
            "function":"patch_f32","arguments":params["arguments"]})
            and equal(decode(saved[0]["result"]),returned),"patch official request/result bridge differs")
        check(returned["termination_confirmed"] is True and returned["status"]=="returned"
              and type(returned["values"]) is list and len(returned["values"])==1
              and type(returned["values"][0]) is int and returned["values"][0]==0
              and equal(returned["artifact"],lease["artifact"])
              and returned["generation"]==lease["generation"],"native patch return lacks exact lease/completion")
        buffers=returned["buffers"]
        check(type(buffers) is list and len(buffers)==2
              and [(b["argument"],b["kind"]) for b in buffers]==[(0,"readbuf"),(1,"mutbuf")],
              "patch captured buffers differ")
        for b in buffers:
            _,metadata=official_ref(endpoint.store,b["artifact"],kind="invocation-buffer")
            check(equal(metadata,{"lease":lease["id"],"generation":lease["generation"],
                "artifact":lease["artifact"],"function":"patch_f32","argument":b["argument"],
                "termination_confirmed":True}),"patch complete buffer metadata differs")
        patch_back,patch_pages=self.f32.mcp_buffer(endpoint.server,endpoint.store,buffers[0],self.database_state)
        output,payload_pages=self.f32.mcp_buffer(endpoint.server,endpoint.store,buffers[1],self.database_state)
        check(patch_back==program,"Rust-returned patch buffer differs")
        complete,proof=verify_patch_bytes(original,input_payload,output,patch_back,phase)
        proof.update(native_request_sha256=digest(expected),original_request_id=request["request_id"],
            original_client_job=evidence["terminal"]["job_id"],lease=lease,official_owner=owner,
            official_request_id="runtime/"+call_key,returned_buffer_artifact=buffers[1]["artifact"],
            patch_readback=patch_pages,payload_readback=payload_pages)
        persist(self.case/(phase+".private.safetensors"),complete)
        persist(self.case/(phase+".patch.private.bin"),patch_back)
        self.journal.write("verified."+phase+".patch",proof)
        return output,complete,proof

    def handoff(self,phase,actual_adapter,patch_receipt):
        name="stage_actual" if phase=="stage" else "inverse_actual"
        registered=self.quality_contract["candidates"][name]
        op="handoff."+phase
        fresh=self.journal.begin(op,{"phase":phase,"actual_adapter":pin(actual_adapter),
            "patch_receipt_sha256":digest(patch_receipt),"registered_candidate":registered},
            {"verified."+phase+".patch":self.journal.ref("verified."+phase+".patch")})
        done=self.journal.read(op+".done",optional=True)
        if done is not None:
            return done["result"]
        if not fresh:
            raise UnknownOriginal("an interrupted official put has no handoff receipt; do not assume it happened")
        # The actual complete Rust-returned bytes, not the registry template,
        # are the value argument of the official put. Exact dedup is expected.
        from hepta.hia_agent_service import HIAAgentService
        from weight_runtime.native_quality import CANDIDATE_KIND
        endpoint=self.endpoints["quality"]
        before=self.q.official_snapshot(endpoint.store)["logical_sha256"]
        service=HIAAgentService(endpoint.store,artifact_roots=(str(self.case/"quality"),))
        try:
            actual_ref=service.store.put(actual_adapter,CANDIDATE_KIND,registered["metadata"])
            raw,metadata=service.store.get(actual_ref,kind=CANDIDATE_KIND)
            check(raw==actual_adapter,"official put/get did not preserve complete actual bytes")
            binding=handoff_binding(self.binding,phase,patch_receipt,actual_adapter,registered,actual_ref,metadata)
        finally:
            service.close()
        check(self.q.official_snapshot(endpoint.store)["logical_sha256"]==before,
              "exact template dedup changed the quality ledger")
        binding["official_store_unchanged_exact_dedup"]=True
        self.journal.complete(op,binding)
        return binding

    def quality(self,phase,handoff):
        name="stage_actual" if phase=="stage" else "inverse_actual"
        endpoint=self.endpoints["quality"]
        request={"session_id":endpoint.session,"request_id":"transaction-"+phase+"-quality","op":"analyze",
            "params":{"analysis_kind":"act2_b_cache_quality.v1",
              "expected_contract_sha256":self.quality_profile["quality_contract_sha256"],
              "candidate_ref":{"key":handoff["registered_candidate_key"]},"timeout_ms":120000}}
        evidence=endpoint.call_once("quality."+phase,request,
            {"handoff."+phase+".done":self.journal.ref("handoff."+phase+".done")})
        response=evidence["reply"]["result"]
        check(response["status"]=="EVALUATED" and response["native_rows_confirmed"]==72
              and response["profile"]==name and response["candidate_key"]==handoff["registered_candidate_key"],
              "NOT_EVALUATED/UNKNOWN cannot be a model-quality decision")
        actual,page=self.q.mcp_logits(endpoint.server,endpoint.store,response)
        wanted=self.q.independent_gates(actual,name,self.inputs)
        check(all(equal(response[k],v) for k,v in wanted.items()),"actual independent quality gates differ")
        check(all(type(response[k]) is int and response[k]==0
              for k in ("v2_recomputed","model_calls","reference_calls","training_steps")),
              "unexpected new model/probability/reference/training work")
        db=self.q.official_snapshot(endpoint.store)
        check(len(db["owned_calls"])==(72 if phase=="stage" else 144)
              and all(r["state"]=="complete" for r in db["owned_calls"]),
              "quality owner contains an extra or unknown call")
        trace=self.q.verify_batch_records(endpoint.native_root(),db,name,request,response,actual,self.inputs)
        receipt={**wanted,"native_rows_confirmed":72,"candidate_key":response["candidate_key"],
            "handoff_sha256":digest(handoff),"evaluation_key":response["evaluation_key"],
            "actual_logits":pin(actual),"actual_Rust_readback":page,"retained_trace":trace,
            "historical_v2_exact_identity":True,"new_v2":0,"new_model":0,
            "client_job_id":evidence["terminal"]["job_id"]}
        persist(self.case/(phase+".ACT2_LOGITS.private.f32le"),actual)
        self.journal.write("verified."+phase+".quality",receipt)
        return receipt,actual

    def run_body(self):
        self.prepare()
        self.connect_and_open()
        _,payload,_=parse_source(self.inputs["source_adapter"])
        self.report["phase"]="actual_stage_patch"
        stage_payload,stage,stage_proof=self.patch("stage",payload,{})
        self.report["stage_patch"]=stage_proof
        self.report["phase"]="actual_stage_handoff"
        stage_handoff=self.handoff("stage",stage,stage_proof)
        self.report["stage_handoff"]=stage_handoff
        self.report["phase"]="actual_stage_quality"
        quality,_=self.quality("stage",stage_handoff)
        self.report["stage_quality"]=quality
        authorization=rollback_authorization(stage_handoff,quality,transaction_sha256=digest(self.binding))
        self.journal.write("inverse.authorization",authorization)
        self.report["inverse_authorization"]=authorization
        # Real Rust MCP controllers restart here. Both workers/owners remain
        # original; the coordinator then rereads the immutable transaction.
        self.report["restart"]={name:self.endpoints[name].restart_controller() for name in ("patch","quality")}
        self.journal.close()
        self.journal=Journal(self.case/"transaction",self.binding,fresh=False)
        check(equal(self.journal.read("inverse.authorization"),authorization),
              "reopened transaction changed original inverse authorization")
        self.report["durable_journal_reopened_under_original_binding"]=True
        patch_done=journal_result(self.journal,"patch.stage")
        conflict_patch=decode(canonical(patch_done["original_request"]))
        conflict_patch["params"]["arguments"][0]["bytes_hex"]=patch_program(parse_source(self.inputs["source_adapter"])[2],inverse=True).hex()
        quality_done=journal_result(self.journal,"quality.stage")
        conflict_quality=decode(canonical(quality_done["original_request"]))
        conflict_quality["params"]["candidate_ref"]["key"]=self.quality_contract["candidates"]["inverse_actual"]["key"]
        self.report["complete_replays"]={
            "patch":self.endpoints["patch"].replay_completed("patch.stage",conflict_patch),
            "quality":self.endpoints["quality"].replay_completed("quality.stage",conflict_quality)}
        # Reread exact actual stage bytes after controller replacement.
        stage_again=read_regular(self.case/"stage.private.safetensors",9988)
        check(stage_again==stage and pin(stage_again)==authorization["actual_stage_adapter"],
              "inverse did not bind the actual staged adapter")
        self.report["phase"]="actual_inverse_patch"
        inverse_payload,restored,inverse_proof=self.patch("inverse",stage_again[472:],
            {"inverse.authorization":self.journal.ref("inverse.authorization"),
             "verified.stage.patch":self.journal.ref("verified.stage.patch"),
             "verified.stage.quality":self.journal.ref("verified.stage.quality")})
        self.report["inverse_patch"]=inverse_proof
        self.report["phase"]="actual_inverse_handoff"
        inverse_handoff=self.handoff("inverse",restored,inverse_proof)
        self.report["inverse_handoff"]=inverse_handoff
        self.report["phase"]="actual_inverse_quality"
        restored_quality,actual_logits=self.quality("inverse",inverse_handoff)
        self.report["inverse_quality"]=restored_quality
        restored_result=restore_qualification(inverse_handoff,restored_quality,restored,
            self.inputs["source_adapter"],self.inputs["baseline_logits"],actual_logits)
        self.report.update(restored_result)
        expected_gates={"PRICE32_ACT2_logits_byte_preserved":False,"ACT40_raw_correct_not_lower":True,
            "ACT40_recommendation_cost_not_higher":True,"ACT40_coverage_not_lower":True}
        check(quality["gates"]==expected_gates,"predeclared staged control had an unexpected gate pattern")
        self.journal.write("restoration.qualified",restored_result)
        self.report["phase"]="close_and_after"
        for name in ("quality","patch"):
            self.endpoints[name].close_known()
        self.finish_checks()
        self.report["passed"]=True
        self.report["phase"]="complete"

    def finish_checks(self):
        counts={}
        for name,endpoint in self.endpoints.items():
            db=self.q.official_snapshot(endpoint.store)
            planned=2 if name=="patch" else 144
            released=3 if name=="patch" else 1
            check(len(db["owned_calls"])==planned and all(r["state"]=="complete" for r in db["owned_calls"])
                  and db["active_leases"]==0 and len(db["owners"])==1
                  and db["owners"][0]["state"]=="closed" and len(db["owned_leases"])==released
                  and all(r["state"]=="released" for r in db["owned_leases"]),"final distinct owner/lease counts differ")
            check(pin(read_regular(endpoint.config_path))==endpoint.config_pin,"administrator config changed")
            counts[name]={"owned":planned,"complete":planned,"active":0,"pending":0,"closed_owners":1,"released":released}
            persist(self.case/(name+".FINAL_OFFICIAL_LEDGER.private.json"),db)
        check(len(self.report["client_terminals"])==6,"six distinct mutation clients expected")
        check(self.journal.unfinished()==[],"unfinished transaction effect remains")
        self.report.update(actual_owned_patch=2,actual_owned_quality=144,total_new_owned=146,
            total_new_Core=4,total_new_native_including_admission=150,final_store_counts=counts,
            unused_patch_role_reservations=["quality","affine"],actual_quality_role_from_separate_session=True)
        self.report["sources_after"]=source_after(self.watched)
        check(self.hepta_source_identity(Path(self.protocol["hepta_source"]))==self.protocol["hepta_package_sha256"],
              "whole Hepta source changed after execution")
        check(not any(k=="torch" or k.startswith(("torch.","numpy","scipy")) for k in sys.modules),
              "unexpected scientific framework import")

    def cleanup_failure(self):
        """No compensating edit is attempted in finally. UNKNOWN retains identity."""
        if self.pending is not None:
            try:
                endpoint=self.endpoints[self.pending["endpoint"]]
                if self.pending.get("session_id") and self.pending["kind"]!="open":
                    status=endpoint.server.call("weight_status",{"session_id":self.pending["session_id"],
                        "request_id":self.pending["request_id"],"wait_seconds":30})
                    self.report["failure_original_status"]=status
            except BaseException as error:
                self.report["failure_original_status_error"]=type(error).__name__+": "+str(error)
            self.report["cleanup_skipped_reason"]="ORIGINAL_CLIENT_OR_ADMISSION_UNRESOLVED; NO_PARALLEL_CLOSE_OR_INVERSE"
            return
        if self.journal is not None and self.journal.unfinished():
            self.report["cleanup_skipped_reason"]="ORIGINAL_EFFECT_INTENT_UNFINISHED; READ_ONLY_RECONCILIATION_REQUIRED"
            return
        try:
            for endpoint in self.endpoints.values():
                current=self.q.official_snapshot(endpoint.store)
                if any(row["state"]!="complete" for row in current["owned_calls"]):
                    self.report["cleanup_skipped_reason"]="ORIGINAL_OWNED_STATE_UNKNOWN; NO_PARALLEL_CLOSE_OR_INVERSE"
                    return
        except BaseException as error:
            self.report["cleanup_skipped_reason"]="OFFICIAL_LEDGER_UNAVAILABLE; READ_ONLY_RECONCILIATION_REQUIRED"
            self.report["cleanup_ledger_error"]=type(error).__name__+": "+str(error)
            return
        for name in ("quality","patch"):
            endpoint=self.endpoints.get(name)
            if endpoint is None or endpoint.server is None or endpoint.session is None or endpoint.closed:
                continue
            try:
                endpoint.close_known()
            except BaseException as error:
                self.report["failures"].append({"phase":"cleanup."+name,"type":type(error).__name__,"message":str(error)})
                # A failed close may itself remain UNKNOWN. Do not start another
                # close client concurrently on the other endpoint.
                if self.pending is not None:
                    break

    def stop_controllers(self):
        for name,endpoint in self.endpoints.items():
            if endpoint.server is not None:
                try:
                    endpoint.server.stop()
                except BaseException as error:
                    self.report["passed"]=False
                    self.report["failures"].append({"phase":"controller_stop."+name,
                        "type":type(error).__name__,"message":str(error)})
            try:
                db=self.q.official_snapshot(endpoint.store)
                self.report.setdefault("observed_final",{})[name]={
                    "active":db["active_leases"],"owned":len(db["owned_calls"]),
                    "complete":sum(r["state"]=="complete" for r in db["owned_calls"]),
                    "pending":sum(r["state"]!="complete" for r in db["owned_calls"])}
            except BaseException as error:
                self.report.setdefault("observed_final_errors",{})[name]=type(error).__name__+": "+str(error)


def run(args):
    started,cpu=time.monotonic(),time.process_time()
    os.umask(0o077)
    check(sys.flags.isolated and sys.flags.no_site and sys.version_info[:3]==(3,14,4),
          "frozen isolated interpreter differs")
    raw_protocol=read_regular(args.protocol)
    protocol=decode(raw_protocol)
    check(pin(raw_protocol)["sha256"]==args.protocol_sha256 and protocol["status"]=="prepared_not_executed",
          "exact frozen protocol required")
    approval=decode(read_regular(args.approval))
    check(approval["approved"] is True and approval["protocol_sha256"]==args.protocol_sha256
          and approval["operation_key"]==protocol["operation_key"]
          and approval["scope"]=="actual_joint_transaction","exact actual-transaction root approval is required")
    case=Path(protocol["output"])
    check(case.parent==HERE and not case.exists(),"new unique task output required")
    mem={k:int(v.split()[0])*1024 for k,v in
        (line.split(":",1) for line in Path("/proc/meminfo").read_text().splitlines())}
    free=os.statvfs(HERE)
    check(mem["MemAvailable"]>=protocol["resources"]["minimum_MemAvailable_bytes"]
          and free.f_bavail*free.f_frsize>=protocol["resources"]["minimum_home_free_bytes"],
          "resource preflight failed before any native admission")
    case.mkdir(mode=0o700)
    for name in ("patch","quality","worker_tmp","coordinator_tmp"):
        (case/name).mkdir(mode=0o700)
    (case/"patch"/"admin_inputs").mkdir(mode=0o700)
    os.environ.update(TMPDIR=str(case/"coordinator_tmp"),TMP=str(case/"coordinator_tmp"),TEMP=str(case/"coordinator_tmp"))
    transaction=None
    result={"passed":False,"phase":"input_preflight","protocol":pin(raw_protocol),"new_native_admission_started":False}
    def expired(*_):
        raise TimeoutError("fixed main transaction deadline")
    signal.signal(signal.SIGALRM,expired)
    signal.alarm(protocol["resources"]["main_alarm_seconds"])
    try:
        inputs,descriptors,watched=bind_inputs(protocol,case)
        original=inputs["source_adapter"]
        parse_source(original)
        check(inputs["restored_adapter"]==original,"frozen inverse reference differs")
        persist(case/"source.private.safetensors",original)
        transaction=Transaction(protocol,pin(raw_protocol),case,inputs,descriptors,watched)
        transaction.report["resources_before"]={"MemAvailable":mem["MemAvailable"],
            "home_free_bytes":free.f_bavail*free.f_frsize}
        # Same existing cgroup inspection helper is imported only after source
        # and dependency gates; its import performs no model or native call.
        transaction.run_body()
        result=transaction.report
    except BaseException as error:
        if transaction is not None:
            result=transaction.report
        result["passed"]=False
        result.setdefault("failures",[]).append({"phase":result.get("phase"),"type":type(error).__name__,
            "message":str(error),"traceback":traceback.format_exc()})
    finally:
        signal.alarm(0)
        cleanup=time.monotonic()
        if transaction is not None:
            if not transaction.report["passed"]:
                transaction.cleanup_failure()
            transaction.stop_controllers()
            if transaction.journal is not None:
                transaction.report["unfinished_original_operations"]=transaction.journal.unfinished()
                transaction.journal.close()
            result=transaction.report
        result["cleanup_wall_seconds"]=time.monotonic()-cleanup
        result["total_wall_seconds"]=time.monotonic()-started
        result["coordinator_CPU_seconds"]=time.process_time()-cpu
        result["coordinator_maxrss_KiB"]=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        children=resource.getrusage(resource.RUSAGE_CHILDREN)
        result["local_child_CPU_seconds"]=children.ru_utime+children.ru_stime
        result["local_child_cost_excludes_separately_supervised_workers"]=True
        result["resources_scope"]=protocol["resources"]
        result["preparation_and_review_cost_not_in_run_clock"]=True
        result["artifact_bytes_before_result"]=sum(q.stat().st_size for q in case.rglob("*") if q.is_file())
        if result["artifact_bytes_before_result"]>protocol["resources"]["max_artifact_bytes"]:
            result["passed"]=False
            result.setdefault("failures",[]).append({"phase":"artifact_bound","message":"fixed artifact cap exceeded"})
        identity=persist(case/"RESULT.private.json",result)
        print(json.dumps({"passed":result["passed"],"phase":result.get("phase"),
            "observed_final":result.get("observed_final"),"result":identity,
            "total_wall_seconds":result["total_wall_seconds"]},sort_keys=True),flush=True)
    return 0 if result["passed"] else 1


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol",type=Path,required=True)
    parser.add_argument("--protocol-sha256",required=True)
    parser.add_argument("--approval",type=Path,required=True)
    raise SystemExit(run(parser.parse_args()))
