#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Exercise native HTTP/session and bridge owners with actual native schema feedback.

SDK descriptors, host configuration and worker response documents are controlled
fixtures. No process request is submitted. Every JSON and schema child admitted
below executes HIA; no successful schema acknowledgement is synthesized.
"""
from __future__ import annotations
import argparse, ctypes, gzip, hashlib, importlib.util, json
from pathlib import Path
import struct, sys, time, traceback

CATALOG_SHA="96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
ROUTING_AUTHOR_SHA="eabbfc80af68ae9b832f7ef96fcd290a29bf952c366548082ea5972c4c8b1d45"
OUTPUT_AUTHOR_SHA="ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
NONE=(1<<64)-1
TOOLS=("hia_describe","hia_artifact","hia_read","hia_context","hia_inspect",
       "hia_candidate","hia_verify","hia_emit","hia_evaluate","hia_adopt","hia_rollback","hia_resource_read","hia_slot_status")

def require(ok,message):
    if not ok:raise ValueError(message)

def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def wire(value):return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()

def imported(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    result=importlib.util.module_from_spec(spec);spec.loader.exec_module(result);return result

def word(raw,at=0):return struct.unpack_from("<Q",raw,at)[0]

class Runner:
    def __init__(self,images,folder,Buffer,View):
        self.images,self.folder,self.Buffer,self.View=images,folder,Buffer,View
        self.rows=[];folder.mkdir(mode=0o700)

    def save(self,name,raw):
        p=self.folder/(name+".bin.gz")
        require(not p.exists(),"native fixture file already exists")
        compressed=gzip.compress(raw,compresslevel=3,mtime=0);p.write_bytes(compressed)
        return {"storage":p.name,**pin(raw),"gzip":pin(compressed)}

    def call(self,role,raw,out,work,label):
        code=self.images[role].call(raw,out,work)
        self.rows.append({"case":label,"role":role,"request":pin(raw),"return_word":code,
            "output_capacity":out.size,"workspace_bytes":work.size,
            "source_unchanged":True,"full_RAX_zero_extended_u32":True,
            "output_prefix":out.read(min(out.size,96)).hex(),
            "workspace_prefix":work.read(min(work.size,128)).hex()})
        print("NATIVE_BRIDGE_CASE",label,code,flush=True)
        return code

    def json(self,parent,out,code,label,C):
        require(code==4,"provider did not request native JSON")
        frame=out.read(48)
        at,size,dst,capacity,scratch,work_size=struct.unpack("<6Q",frame)
        require(dst==C["ARENA"] and capacity==C["ARENA_BYTES"]
            and scratch==C["SCRATCH"] and work_size==C["SCRATCH_BYTES"],
            "provider JSON child region differs")
        for start,length in ((at,size),(dst,capacity),(scratch,work_size)):
            require(0<=start<=start+length<=parent.size,"native JSON child extent escapes parent")
        require(dst+capacity<=scratch,"native JSON output and scratch alias")
        request=parent.read(size,at)
        rc=self.call("bridge_json",request,self.View(parent,dst,capacity),
            self.View(parent,scratch,work_size),label)
        require(rc<0xfffffffc,"native JSON refused controlled valid input")
        parent.word(8,rc)
        return rc

def bind(w,S,name,at,raw):
    w.write(raw,at);w.word(S[name],at);w.word(S[name]+8,len(raw));return at+len(raw)

def provider_cases(run,C,S):
    cases=[]
    for tool in (*TOOLS,"hia_slot_statusx"):
        w,o=run.Buffer(C["STATE_BYTES"]),run.Buffer(64)
        label="provider-"+tool
        try:
            args={"catalog_sha256":CATALOG_SHA,"request_key":"bridge-observation-1","target_slot":"live"}
            profile={"host":"fixture-host","python_executable":"/fixture/python","working_directory":"/fixture/work",
                "state_root":"/fixture/state","artifact_roots":[],"worker_sha256":"0"*64,
                "backend_sha256":"1"*64,"catalog_sha256":CATALOG_SHA,"timeout_seconds":30,
                "memory_max_bytes":67108864,"native_helpers_manifest":None,"native_helpers_sha256":None}
            host={"platform":"linux","execution_mode":"operator","allow_execute":True,"allow_write":True,
                "ssh_target":"fixture-host","remote_state_dir":"/fixture/jobs","allowed_cwd_prefixes":["/fixture"],
                "allow_job_network":False,"allow_detached_fallback":False,"native_jobs":None}
            original={"tool":tool,"arguments":args}
            values={"profile":wire(profile),"host_config":wire(host),"original":wire(original),
                    "arguments":wire(args),"tool":wire(tool),"catalog":CATALOG_SHA.encode()}
            at=C["INITIAL"];w.word(64,C["CACHE"])
            for name,raw in values.items():at=bind(w,S,name,at,raw)
            for stage in range(4):
                code=run.call("bridge_provider",b"",o,w,label+"-decode-"+str(stage))
                require(word(w.read(8))==stage+1,"provider decode continuation phase differs")
                run.json(w,o,code,label+"-json-"+str(stage),C)
            code=run.call("bridge_provider",b"",o,w,label+"-worker-frame")
            if tool=="hia_slot_statusx":
                require(code==0 and word(w.read(8,888))==0 and w.read(48,C["CHILD_IN"])==bytes(48),
                    "unknown native tool reached worker request")
                cases.append({"case":label,"tool_refused":True,"request_submitted":False})
                continue
            ordinal=TOOLS.index(tool)+1
            require(code==6 and word(w.read(8,16))==4 and word(w.read(8,888))==ordinal,
                "native provider ordinal or transport target differs")
            require([word(w.read(8,i)) for i in (512,520,528,544,552,560,568)]==
                    [1,10,1,524552,0,5000000000,NONE],"native worker child limits differ")
            size=word(w.read(8,536));frame=w.read(size,C["CHILD_IN"])
            key=wire(args["request_key"])
            expected=b"HIAWPR01"+struct.pack("<5Q",len(values["original"]),len(values["profile"]),
                len(values["arguments"]),len(values["tool"]),len(key))
            expected+=CATALOG_SHA.encode()+values["original"]+values["profile"]+values["arguments"]+values["tool"]+key
            require(frame==expected,"native worker request lost original typed bytes")
            cases.append({"case":label,"bridge_ordinal":ordinal,"native_json_calls":4,
                "request":run.save(label+"-request",frame),"full_workspace":run.save(label+"-workspace",w.read()),
                "request_submitted":False})
        finally:o.close();w.close()
    return cases

def span(raw,piece):
    start=raw.index(piece);return start+1+((start+len(piece))<<24)

def session_cases(run):
    state=64+262144*72+8388608;sdk=state+16
    work_size=state+256;out_size=(16<<20)+512
    rows=[]
    sdk_names=TOOLS[:11]+("request_history","request_archive","usage_stats","hia_slot_status")
    for ordinal in (1,3,11,12,13,14,15):
        for bom in (False,True):
            tool=sdk_names[ordinal-1]
            params={"arguments":{"request_key":"controlled-session-1"},"name":tool}
            body=wire({"jsonrpc":"2.0","id":2,"method":"tools/call","params":params})
            raw=(bytes((239,187,191)) if bom else b"")+body
            w,o=run.Buffer(work_size),run.Buffer(out_size)
            label="http-sdk-"+str(ordinal)+("-bom" if bom else "-plain")
            try:
                w.word(state,1);w.word(state+8,160)
                fields={0:int.from_bytes(b"HIASDK01","little"),8:1,16:5,24:span(raw,b"2"),
                    32:span(raw,wire("tools/call")),40:span(raw,wire(params)),
                    48:span(raw,wire(params["arguments"])),56:ordinal,64:1,72:2,104:0,112:5}
                for offset,value in fields.items():w.word(sdk+offset,value)
                ctypes.memset(o.address,0xa5,o.size)
                code=run.call("http_session",raw,o,w,label)
                refusal=bom and (ordinal<=11 or ordinal==15)
                if refusal:
                    require(0<code<out_size,"HTTP BOM did not return a concrete refusal")
                    reply=json.loads(o.read(code))
                    require(reply["error"]["code"]==-32602,"HTTP HIA BOM refusal changed")
                    result=o.read(code)
                else:
                    require(code==0xffffffeb,"HTTP typed SDK descriptor did not dispatch")
                    result=o.read(96)
                    require(result[:8]==b"HIAMSQ01" and word(result,8)==2
                        and word(result,32)==(ordinal+1 if ordinal>=12 else ordinal),
                        "SDK/service ordinal mapping differs")
                    at,size=word(result,40),word(result,48)
                    require(raw[at:at+size]==wire(params["arguments"]),"HTTP arguments span changed")
                rows.append({"case":label,"controlled_SDK_descriptor":True,
                    "source":run.save(label+"-source",raw),"result":run.save(label+"-result",result)})
            finally:o.close();w.close()
    for bad in ("output","workspace"):
        w,o=run.Buffer(work_size if bad=="output" else 0),run.Buffer(0 if bad=="output" else out_size)
        try:
            before_w,before_o=w.read(),o.read()
            code=run.call("http_session",b"{}",o,w,"http-short-"+bad)
            require(code==0xfffffffd and w.read()==before_w and o.read()==before_o,
                "HTTP early capacity refusal changed caller bytes")
            rows.append({"case":"http-short-"+bad,"output_unchanged":True,"workspace_unchanged":True})
        finally:o.close();w.close()
    return rows

def result_cases(run,C,S,schema,schema_run):
    absent,present,observed,accepted,rejected,unknown=schema.fixtures()
    invalid=schema.changed(observed,("result","native_observation","execution_authority_granted"),True)
    cases=(("slot-absent",13,absent,0),("slot-present",13,present,0),
        ("slot-accepted",13,accepted,0),("slot-unknown",13,unknown,0),
        ("slot-authority-refused",13,invalid,1),("legacy",3,rejected,0),
        ("resource",12,rejected,0),("verify-separate",7,rejected,None),
        ("unknown-ordinal",14,rejected,0xfffffffd))
    rows=[]
    for label,ordinal,value,expected in cases:
        raw=wire(value);w,o=run.Buffer(C["STATE_BYTES"]),run.Buffer(64)
        try:
            bind(w,S,"catalog",C["INITIAL"],CATALOG_SHA.encode())
            w.word(888,ordinal);w.word(0,601);w.word(600,0);w.word(608,0)
            w.word(624,len(raw));w.write(raw,C["CHILD_OUT"])
            code=run.call("bridge_result",b"",o,w,"result-"+label+"-request-schema")
            require(code==6 and word(w.read(8,16))==4,"bridge result did not request schema transport")
            worker_role=12 if ordinal==7 else 10
            require([word(w.read(8,i)) for i in (512,520,528,544,552,560,568)]==
                [5,502,worker_role,8,0,10000000000,NONE],"bridge schema child limits differ")
            size=word(w.read(8,536));frame=w.read(size,C["CHILD_IN"])
            public=3 if ordinal==12 else 12 if ordinal==13 else ordinal
            require(frame==struct.pack("<Q",public)+CATALOG_SHA.encode()+raw,
                "bridge public schema frame differs")
            row={"case":label,"bridge_ordinal":ordinal,"public_schema_ordinal":public,
                "schema_worker_role":worker_role,"request":run.save("result-"+label+"-schema-request",frame),
                "controlled_worker_response":True}
            if ordinal==7:
                row.update(separate_verify_schema_executed=False,response_finished=False)
                rows.append(row);continue
            schema_run.call("bridge-"+label,frame[72:],expected,role=public)
            observed_result=schema_run.rows[-1]["return_word"]
            w.word(0,502);w.word(600,0);w.word(608,0);w.word(624,8)
            w.write(struct.pack("<Q",observed_result),C["CHILD_OUT"])
            code=run.call("bridge_result",b"",o,w,"result-"+label+"-actual-schema-feedback")
            if observed_result==0:
                require(code==6 and word(w.read(8,16))==0 and word(w.read(8))==900,
                    "bridge did not finish after actual native schema acceptance")
                at,extent=word(w.read(8,704)),word(w.read(8,712))
                require(w.read(extent,at)==raw,"bridge changed schema-accepted response bytes")
                row["response_finished"]=True
            else:
                require(code==0 and word(w.read(8,704))==0 and word(w.read(8,712))==0,
                    "bridge finished a schema-refused response")
                row["response_finished"]=False
            row.update(actual_native_schema_result=observed_result,
                full_workspace=run.save("result-"+label+"-workspace",w.read()))
            rows.append(row)
        finally:o.close();w.close()
    return rows


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","compiled","sources","consumer","bridge","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    parser.add_argument("--routing-caller",type=Path)
    args=parser.parse_args()
    require(not sys.flags.optimize,"native gate requires assertions")
    paths={name:getattr(args,name).resolve(strict=True) for name in
           ("runtime","hepta","bootstrap","compiled","sources","consumer","bridge")}
    out=args.output.resolve();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    runtime=paths["runtime"]
    transport=imported("slot_bridge_transport",runtime/"authoring/public_hia_slot_status_v1/qualify_native.py")
    loader,loader_proof=transport.admitted_loader(runtime,out);inputs=loader.Inputs()
    own_source=inputs.read(Path(__file__).resolve())
    routing_path=(args.routing_caller or runtime/"authoring/public_hia_slot_status_v1/qualify_service_routing.py").resolve(strict=True)
    schema_path=runtime/"authoring/public_hia_slot_status_v1/qualify_output_schema.py"
    require(pin(inputs.read(routing_path))["sha256"]==ROUTING_AUTHOR_SHA
        and pin(inputs.read(schema_path))["sha256"]==OUTPUT_AUTHOR_SHA,"retained native caller sources differ")
    routing=imported("slot_bridge_routing_support",routing_path)
    schema=imported("slot_bridge_output_schema_support",schema_path)
    bootstrap=transport.admit_bootstrap(inputs,paths["bootstrap"],
        inputs.read(paths["hepta"]/"examples/hia_bootstrap/selfhost.hepta"))
    source_raw=inputs.read(paths["sources"]/"SERVICE_SOURCE.json");source_report=json.loads(source_raw)
    require(source_report["all_64_predecessor_authors_reproduced"] is True
        and set(source_report["outputs"])=={"http_session","bridge_provider","bridge_result"},
        "complete selected service source report differs")
    manifest=json.loads(inputs.read(runtime/"native/public_hia_service_external_sources.json"))
    common_path="tools/generate_hia_mcp_job_bridge_common.py"
    common_raw=inputs.read(runtime/"authoring/public_hia_service_upstream"/common_path)
    require(pin(common_raw)=={k:manifest["files"][common_path][k] for k in ("bytes","sha256")},
        "retained bridge constants differ")
    common=routing.load_source("slot_bridge_constants",runtime/common_path,common_raw)
    C,S=common.C,common.SLOT
    compile_raw=inputs.read(paths["compiled"]/"REPORT.json");compiled=json.loads(compile_raw)
    require(compiled["status"]=="B3_COMPILED_UNEXECUTED" and compiled["errors"]=={}
        and set(compiled["images"])=={"http_session","bridge_provider","bridge_result","bridge_json"},
        "native service component compilation incomplete")
    images={};schema_image=None;run=None;schema_run=None;error=None;started=time.monotonic()
    report={"schema":"hepta.runtime.slot-native-service-bridge-behavior.v1","status":"HOLD",
        "source_author":pin(own_source),"complete_source_report":pin(source_raw),
        "compile_report":pin(compile_raw),"compiler":bootstrap,"loader_derivation":loader_proof,
        "controlled_SDK_descriptors":True,"controlled_host_and_profile":True,
        "controlled_worker_response_documents":True,"controlled_initial_bridge_slots":True,
        "native_JSON_policy_used":True,"synthetic_schema_success_acknowledgement":False,
        "worker_process_request_submitted":False,"native_sdk_session_chain":False,
        "native_dispatch_input_schema_chain":False,"installed_worker_business_observed":False,
        "native_journal_ledger_chain_qualified":False,"durable_embedded_service_qualified":False,
        "public_route_qualified":False,"cold_qualified":False,"default_route_enabled":False,"old_stack_removed":False}
    try:
        for role,row in compiled["images"].items():
            raw=inputs.read(Path(row["source"]))
            if role in source_report["outputs"]:
                require(pin(raw)==source_report["outputs"][role]["source"]
                    and raw==inputs.read(paths["sources"]/source_report["outputs"][role]["path"]),
                    "complete generated service component differs")
            else:
                jp="examples/hia_bootstrap/mcp_job_bridge_json.hepta"
                require(pin(raw)=={k:manifest["files"][jp][k] for k in ("bytes","sha256")},
                    "retained native JSON differs")
            images[role]=loader.Image(row,inputs)
        schema_image=schema.BridgeImage(inputs,paths["consumer"],paths["bridge"])
        report["output_schema_producer_custody"]=schema_image.proof
        run=Runner(images,out/"cases",routing.Buffer,routing.View)
        schema_run=schema.Runner(schema_image,out/"schema-cases")
        report["provider_cases"]=provider_cases(run,C,S)
        report["HTTP_session_cases"]=session_cases(run)
        report["result_cases"]=result_cases(run,C,S,schema,schema_run)
        for role,image in images.items():
            require(ctypes.string_at(image.address,image.size)==inputs.read(Path(compiled["images"][role]["image"])),
                "sealed native component RX bytes changed")
        schema_image.recheck();inputs.recheck()
        report.update(status="PASS",native_provider_JSON_chain_qualified=True,
            native_bridge_actual_output_schema_feedback_qualified=True,
            HTTP_session_controlled_SDK_qualified=True,complete_full_entries_executed=list(images))
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
        report.update(status="FAIL");raise
    finally:
        report.update(error=error,elapsed_seconds=time.monotonic()-started,
            native_calls=(0 if run is None else len(run.rows))+(0 if schema_run is None else len(schema_run.rows)),
            component_observations=[] if run is None else run.rows,
            schema_observations=[] if schema_run is None else schema_run.rows,images=compiled["images"])
        (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        for image in images.values():image.close()
        if schema_image is not None:schema_image.close()
        print(json.dumps({k:report.get(k) for k in ("status","native_calls","elapsed_seconds",
            "native_bridge_actual_output_schema_feedback_qualified","public_route_qualified","cold_qualified","error")},sort_keys=True),flush=True)

if __name__=="__main__":main()
