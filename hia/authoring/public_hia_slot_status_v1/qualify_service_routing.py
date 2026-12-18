#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute four complete native service routing owners in a development profile.

The session descriptor, audit acknowledgement and response digest are explicit
fixtures. SDK, input/output schema, journal, ledger and durable service execution
remain separate required gates; this command does not qualify those consumers.
"""
from __future__ import annotations
import argparse
import ctypes
import hashlib
import importlib.util
import json
import mmap
from pathlib import Path
import struct
import sys
import time
import types

INVALID, DISPATCH = 0xfffffffd, 0xffffffeb
CATALOG_SHA = "96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
TOOLS = ("hia_describe","hia_artifact","hia_read","hia_context","hia_inspect",
         "hia_candidate","hia_verify","hia_emit","hia_evaluate","hia_adopt","hia_rollback")
RETAINED_MANIFEST = {"bytes":52671,"sha256":"e8b675a44e75db1fa2b4f57a9aa51da25fdb2576702bdbd07ff61df0865a46d5"}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}


def wire(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()


def get(raw, offset=0):
    return struct.unpack_from("<Q",raw,offset)[0]


class Buffer:
    """Explicit service extents with inaccessible pages at both mapping ends."""
    def __init__(self,size):
        require(type(size) is int and 0 <= size <= 384 << 20,"service buffer exceeds maximum")
        self.size = size
        page = mmap.PAGESIZE
        usable = (size+page-1)//page*page
        self.mapping = mmap.mmap(-1,usable+2*page,flags=mmap.MAP_PRIVATE|mmap.MAP_ANONYMOUS)
        base = ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc = ctypes.CDLL(None)
        libc.mprotect.argtypes = (ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int)
        require(libc.mprotect(base,page,0)==libc.mprotect(base+page+usable,page,0)==0,"guard setup failed")
        self.address = base+page+usable-size

    def read(self,size=None,at=0):
        size = self.size-at if size is None else size
        require(0 <= at <= at+size <= self.size,"buffer read exceeds extent")
        return ctypes.string_at(self.address+at,size)

    def write(self,raw,at=0):
        require(0 <= at <= at+len(raw) <= self.size,"buffer write exceeds extent")
        if raw:
            ctypes.memmove(self.address+at,raw,len(raw))

    def word(self,at,value):
        self.write(struct.pack("<Q",value),at)

    def close(self):
        self.mapping.close()


class View:
    def __init__(self,parent,at,size):
        require(0 <= at <= at+size <= parent.size,"native child exceeds parent")
        self.parent,self.address,self.size = parent,parent.address+at,size

    def read(self,size=None,at=0):
        size = self.size-at if size is None else size
        require(0 <= at <= at+size <= self.size,"child view read exceeds extent")
        return ctypes.string_at(self.address+at,size)


class Runner:
    def __init__(self,images):
        self.images,self.observations = images,[]

    def call(self,role,raw,out,work,label):
        code = self.images[role].call(raw,out,work)
        self.observations.append({"case":label,"image":role,"input":pin(raw),"return_word":code,
            "output_capacity":out.size,"workspace_bytes":work.size,
            "output":pin(out.read()),"workspace_header":work.read(min(work.size,128)).hex()})
        print("NATIVE_CASE",label,code,flush=True)
        return code

    def once(self,role,raw,out_size,work_size,label,initial=()):
        out,work = Buffer(out_size),Buffer(work_size)
        try:
            ctypes.memset(out.address,0xa5,out.size)
            for at,value in initial:
                work.write(value,at)
            code = self.call(role,raw,out,work,label)
            return code,out.read()
        finally:
            out.close();work.close()


def load_source(name,path,raw):
    result = types.ModuleType(name)
    result.__file__ = str(path)
    exec(compile(raw,str(path),"exec",dont_inherit=True),result.__dict__)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","sources","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args = parser.parse_args()
    require(not sys.flags.optimize,"native observations require assertions")
    runtime,hepta,bootstrap,sources = [getattr(args,name).resolve(strict=True) for name in
                                      ("runtime","hepta","bootstrap","sources")]
    output = args.output.resolve()
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    started = time.monotonic()
    transport_path = runtime/"authoring/public_hia_slot_status_v1/qualify_native.py"
    spec = importlib.util.spec_from_file_location("slot_transport_qualification",transport_path)
    transport = importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
    loader,loader_proof = transport.admitted_loader(runtime,output)
    inputs = loader.Inputs()
    own_source = inputs.read(Path(__file__).resolve())
    transport_source = inputs.read(transport_path)
    bootstrap_proof = transport.admit_bootstrap(inputs,bootstrap,
        inputs.read(hepta/"examples/hia_bootstrap/selfhost.hepta"))
    sys.path.insert(0,str(hepta))
    from tools import qualify_hia_selfhost as compiler
    compiler_manifest = compiler.source_manifest()
    manifest_raw = inputs.read(runtime/"native/public_hia_service_external_sources.json")
    require(pin(manifest_raw)==RETAINED_MANIFEST,"retained source manifest differs")
    manifest = json.loads(manifest_raw)
    upstream = runtime/"authoring/public_hia_service_upstream"
    def retained(path):
        raw = inputs.read(upstream/path)
        require(pin(raw)=={k:manifest["files"][path][k] for k in ("bytes","sha256")},
                "complete retained component differs: "+path)
        return raw
    common_path = "tools/generate_hia_mcp_service_owner_common.py"
    common = load_source("_slot_service_constants",upstream/common_path,retained(common_path))
    C,S = common.C,common.SLOT
    setup = retained("tools/generate_hia_mcp_service_setup.py")
    require(b"P_CATALOG, CATALOG_RAW, get(w, 344), PURE_OUTPUT, 8389120, PURE_WORK, 33554432" in setup,
            "catalog runtime scratch capacities changed")
    catalog = inputs.read(hepta/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)=={"bytes":349477,"sha256":CATALOG_SHA},"complete slot catalog differs")
    actual_sources = {role:inputs.read(sources/("public_hia_slot_service_"+role+"_v1.hepta"))
        for role in ("dispatch","response","admission","catalog")}
    rows,images = {},{}
    try:
        for role,source in actual_sources.items():
            folder=output/role;folder.mkdir()
            path=folder/"source.hepta";path.write_bytes(source)
            image_path,receipt=compiler.compile_stage(folder,"native",bootstrap/"B3.image.bin",source)
            row={"source":str(path),"source_sha256":pin(source)["sha256"],
                 "image":str(image_path),"image_sha256":pin(image_path.read_bytes())["sha256"],
                 "compile_receipt":str(folder/"native.receipt.json")}
            rows[role]=row;images[role]=loader.Image(row,inputs)
            print("FRESH_SERVICE_ROUTING_IMAGE",role,images[role].size,flush=True)
        run=Runner(images)
        code,out=run.once("catalog",catalog,8389120,32<<20,"complete-catalog-projection")
        require(0<code<1<<20,"native catalog projection failed")
        projected=json.loads(out[:code])
        tools=json.loads(catalog)["tools"]
        require(projected=={"tools":[{"title":tool["name"].replace("_"," ").upper(),**tool} for tool in tools]},
                "native catalog projection changed complete tool schemas")
        for label,change in (
            ("missing-slot",lambda c:c["tools"].pop()),
            ("wrong-slot-name",lambda c:c["tools"][-1].update(name="hia_slot_statusx")),
            ("wrong-slot-position",lambda c:c["tools"].reverse()),
            ("wrong-profile",lambda c:c.update(schema="unadmitted.catalog")),
        ):
            altered=json.loads(catalog);change(altered)
            code,_=run.once("catalog",wire(altered),8389120,32<<20,"catalog-"+label)
            require(code==0xfffffff0,"catalog accepted an altered identity or ordering")
        slot_args={"catalog_sha256":CATALOG_SHA,"request_key":"slot-observation-001","target_slot":"live"}
        slot_wire=wire({"jsonrpc":"2.0","id":2,"method":"tools/call",
                        "params":{"name":"hia_slot_status","arguments":slot_args}})
        context={"profile":{"catalog_sha256":CATALOG_SHA},"host":{}}
        admitted={"context":context,"tool":16,"arguments":slot_args}
        code,out=run.once("admission",wire(admitted),524288,27263040,"slot-admission")
        require(0<code<=524288 and json.loads(out[:code])==slot_args,"native slot admission failed")
        for label,value,expected in (
            ("catalog-mismatch",{**admitted,"arguments":{**slot_args,"catalog_sha256":"0"*64}},4294967265),
            ("bad-context",{**admitted,"context":{}},4294967264),
            *[("reserved-role-"+str(role),{**admitted,"tool":role},4294967264) for role in (0,13,14,15,17)],
        ):
            code,_=run.once("admission",wire(value),524288,27263040,label)
            require(code==expected,"native owner admission boundary differs: "+label)

        # Controlled session descriptor: native SDK/session has not run here.
        arg_bytes=wire(slot_args);arg_at=slot_wire.index(arg_bytes)
        id_at=slot_wire.index(b'"id":')+5
        descriptor=struct.pack("<12Q",int.from_bytes(b"HIAMSQ01","little"),2,
            id_at,1,16,arg_at,len(arg_bytes),0,0,0,2,1)
        owner_out,owner_work=Buffer(64),Buffer(C["STATE_BYTES"])
        try:
            owner_work.write(slot_wire,C["REQUEST"])
            owner_work.word(200,len(slot_wire));owner_work.word(64,C["CACHE"])
            owner_work.write(descriptor,C["SESSION_OUT"])
            catalog_at=C["CACHE"]+4096
            owner_work.write(CATALOG_SHA.encode(),catalog_at)
            owner_work.word(S["catalog_pin"],catalog_at);owner_work.word(S["catalog_pin"]+8,64)
            result=run.call("dispatch",b"",owner_out,owner_work,"service-dispatch-controlled-session")
            require(result==6 and get(owner_work.read(8,16))==9
                    and get(owner_work.read(8,1992))==3 and get(owner_work.read(8,2000))==10,
                    "slot dispatch did not require request audit")
            tool_at=get(owner_work.read(8,S["tool"]));tool_size=get(owner_work.read(8,S["tool"]+8))
            require(owner_work.read(tool_size,tool_at)==b'"hia_slot_status"',"service tool literal differs")
            # Explicit controller acknowledgement fixture: no durable audit evidence.
            owner_work.word(0,10);owner_work.word(8,0);owner_work.word(2016,0)
            result=run.call("dispatch",b"",owner_out,owner_work,"service-after-controlled-audit")
            request=owner_out.read(56)
            require(result==5 and get(request)==6,"service did not request native input schema")
            start,size,out_at,out_cap,work_at,work_cap=[get(request,n) for n in range(8,56,8)]
            require(get(owner_work.read(8,work_at))==(1<<32)+12
                    and owner_work.read(64,work_at+8)==CATALOG_SHA.encode(),
                    "service ordinal16 did not map to public input schema12")
            child=owner_work.read(size,start)
            require(json.loads(child)==slot_args,"dispatched input arguments changed")
            require(out_cap==8389120 and work_cap==33554432,"input schema capacities differ")
            for at,extent in ((start,size),(out_at,out_cap),(work_at,work_cap)):
                require(0<=at<=at+extent<=owner_work.size,"child exceeds service workspace")
            # Do not acknowledge the unexecuted input schema or publish a completion.
            for service_role,public_role in ((1,1),(11,11),(12,3),(16,12)):
                owner_work.word(0,104);owner_work.word(8,32);owner_work.word(264,service_role)
                owner_work.word(288,1);owner_work.word(296,0)
                result=run.call("response",b"",owner_out,owner_work,"response-schema-role-"+str(service_role))
                req=owner_out.read(56)
                require(result==5 and get(req)==8 and get(owner_work.read(8,C["PURE_WORK"]))==public_role,
                        "response public-schema ordinal differs")
                response=json.loads(owner_work.read(get(req,16),get(req,8)))
                require(response["status"]=="rejected" and response["error"]["code"]=="HIA_ADMISSION_REFUSED",
                        "controlled rejection body differs")
        finally:
            owner_out.close();owner_work.close()
        inputs.recheck()
        require(compiler.source_manifest()==compiler_manifest,"compiler source changed")
        report={"schema":"hepta.runtime.public-hia-slot-service.native-routing.v1","status":"PASS",
            "elapsed_seconds":time.monotonic()-started,"fresh_native_images":len(images),
            "native_calls":len(run.observations),"images":rows,"observations":run.observations,
            "source_author":pin(own_source),"transport_loader_author":pin(transport_source),
            "compiler":bootstrap_proof,"compiler_source_manifest":compiler_manifest,
            "loader_derivation":loader_proof,"catalog":pin(catalog),
            "full_entries_executed":list(images),"controlled_session_descriptor":True,
            "controlled_audit_acknowledgement":True,"controlled_response_digest":True,
            "native_service_routing_components_qualified":True,
            "native_sdk_session_chain":False,"native_dispatch_input_schema_chain":False,
            "native_output_schema_qualified":False,"durable_embedded_service_qualified":False,
            "installed_worker_business_observed":False,"native_journal_ledger_chain_qualified":False,
            "public_route_qualified":False,"cold_qualified":False,"default_route_enabled":False,"old_stack_removed":False}
        (output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:report[k] for k in ("status","fresh_native_images","native_calls","elapsed_seconds",
            "native_service_routing_components_qualified","public_route_qualified","cold_qualified")},sort_keys=True))
    finally:
        for image in images.values():
            image.close()


if __name__=="__main__":
    main()
