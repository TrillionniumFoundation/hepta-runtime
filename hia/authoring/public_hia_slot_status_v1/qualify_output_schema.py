#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the complete 176-function output schema through its generic HIA ABI bridge.

Controlled schema documents are not journal/ledger business evidence.
Compiler and bridge production remain the explicit development profile.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
import ctypes, fcntl, gzip, hashlib, importlib.util, json, mmap, os
from pathlib import Path
import resource, signal, struct, sys, time, traceback

INVALID=0xfffffffd
CATALOG_SHA="96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
SOURCE_SHA="f2bf9e8dbd7e9b7bd71b6792a193453b3a4c434ea82594e3923a314517ea82f3"
CONSUMER_REPORT_SHA="516ff5fa20254c0d43337472454849312d2de76ca4ae7f433c8ddef5db1e443b"
BRIDGE_REPORT_SHA="becb3dd4e51b8b15f826812e1661b07bec457c195270712173465e703db58e93"
ELF_SHA="5ba7328e8ed5432f9485f6be16d77450480e8f300008631980ca7cf54783018e"
IMAGE_SHA="cf592d832f3f3f5af8c2ed600afe1c08fceb071c94cf3d96ae59073d274fc055"
PREFIX_SHA="63ddd32ef90dd462b3ccd49f97f390ae972c691afbfe89aa0433c691d28cc0fd"
SELECTION_SHA="e6f793f4b8112b415eb7f566ace75a28ac960ac1f39068aea3aa0e41ebd1e545"
CHAIN_SHA="644735acba403a4ab640bdb4b210a8e401bf1cc69df097f4100d0e6116341de3"
MAXIMUM=(1<<64)-1

def require(ok,message):
    if not ok: raise ValueError(message)

def pin(raw):
    return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}

def wire(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()

def owner_complete(r):
    require(r["status"]=="OWNED_PROCESS_COMPLETED" and r["returncode"]==0
        and r["supervisor_returncode"]==0 and r["timed_out"] is False
        and r["qualification_seconds"]==20 and r["cleanup_seconds"]==3
        and r["exit_observed_before_deadline"] is True,"compiler owner incomplete")
    c=r["cleanup"]
    require(c["complete"] is True and c["leader_reaped"] is True
        and c["observed_echild"] is True and c["deadline_exceeded"] is False
        and c["errors"]==[] and c["remaining_direct_children"]==[],"compiler owner cleanup differs")

def reconcile(inputs,folder,observed):
    rows=[]
    for row in observed:
        require(all(row[k] is True for k in ("source_unchanged","RX_bytes_unchanged",
            "actual_backings_disjoint","guards_unchanged","full_RAX_zero_extended_u32")),
            "native producer memory observation differs")
        for key in ("output","workspace"):
            name=row[key+"_storage"]
            require(Path(name).name==name,"mutable storage must be one file")
            raw=inputs.read(folder/name)
            require(len(raw)==row[key+"_bytes"]+32 and pin(raw[16:-16])["sha256"]==row[key+"_sha256"],
                "full native producer mutable bytes differ")
            rows.append({"file":name,**pin(raw)})
    return rows

class BridgeImage:
    """Admit actual G3/bridge receipts; do not fabricate a direct B3 compilation receipt."""
    def __init__(self,inputs,consumer,bridge):
        cr=inputs.read(consumer/"report.json");br=inputs.read(bridge/"bridge.json")
        require(pin(cr)["sha256"]==CONSUMER_REPORT_SHA and pin(br)["sha256"]==BRIDGE_REPORT_SHA,
            "selected producer reports differ")
        c,b=json.loads(cr),json.loads(br)
        source=inputs.read(consumer/"input.hepta")
        require(pin(source)=={"bytes":535307,"sha256":SOURCE_SHA},"complete original schema differs")
        require(c["source_sha256"]==SOURCE_SHA and c["selection_sha256"]==SELECTION_SHA
            and c["chain_report_sha256"]==CHAIN_SHA and c["completed_native_calls"]==10
            and c["status"]=="COMPLETE_CONSUMER_COMPILED_UNEXECUTED"
            and c["target_image_executed"] is False and c["target_image_loaded"] is False
            and c["full_cold_qualification_passed"] is False
            and c["whole_Core_admission_retained_in_original_owner"] is True,"consumer profile differs")
        require(c["partition"]["original_function_bodies_changed"] is False
            and c["partition"]["unreachable_functions_removed"] is False
            and c["partition"]["parts"]==4,"complete partition differs")
        e=c["entry"]
        require(e["callable_offset"]==750817 and e["image_sha256"]==ELF_SHA
            and e["parameters"]==["readbuf","mutbuf","mutbuf"] and e["returns"]==["u32"]
            and e["memory_authority_required"]=="owned-disjoint-readbuf-two-exclusive-mutbuf.v1",
            "complete consumer entry ABI differs")
        owner_complete(c["owner"]);owner_complete(b["owner"])
        require(c["budgets_per_owned_process"]==b["budgets_per_owned_process"]==
            {"CPU_seconds":10,"cleanup_seconds":3,"wall_seconds":20},"original budgets differ")
        cc=c["child"]
        require(cc["status"]==c["status"] and cc["error"] is None and cc["retained_inputs_unchanged"] is True
            and cc["completed_native_calls"]==10 and len(cc["observations"])==10,"consumer observations differ")
        for key in ("source_map_sha256","selection_sha256","source_sha256","workspace_sha256",
                    "partition_sha256","request_sha256"):
            require(cc[key]==c[key],"consumer custody differs: "+key)
        for row in cc["observations"]:
            require(row["ABI"]=="three-logical-16-byte-slots-and-result" and row["C_status"]==0
                and row["Core_result_zero_extended_u32"] is True and row["slots_unchanged"] is True
                and row["result_slot_guards_unchanged"] is True and row["owner_selection_sha256"]==SELECTION_SHA,
                "G3 owner ABI observation differs")
        require(b["status"]=="HIA_BRIDGED_CONSUMER_UNEXECUTED" and b["completed_native_calls"]==2
            and b["consumer_report_sha256"]==CONSUMER_REPORT_SHA and b["chain_report_sha256"]==CHAIN_SHA
            and b["full_cold_qualification_passed"] is False and b["whole_product_native_complete"] is False
            and b["target_image_executed"] is False and b["target_image_loaded"] is False
            and b["classic_entry_offset"]==0 and b["internal_entry_offset"]==750817 and b["prefix_bytes"]==384
            and b["all_target_image_bytes_preserved"] is True
            and b["actual_HIA_packer_emitted_prefix_and_copy"] is True
            and b["original_consumer_custody_rechecked"] is True,"generic HIA bridge profile differs")
        bc=b["child"]
        require(bc["error"] is None and bc["retained_inputs_unchanged"] is True
            and bc["completed_native_calls"]==2 and len(bc["observations"])==2
            and bc["consumer_report_sha256"]==CONSUMER_REPORT_SHA,"bridge observations differ")
        for key in ("request_sha256","source_map_sha256","bridge_source_sha256"):
            require(bc[key]==b[key],"bridge custody differs: "+key)
        rows=reconcile(inputs,consumer,cc["observations"])+reconcile(inputs,bridge,bc["observations"])
        elf=inputs.read(consumer/"compiled.elf");image=inputs.read(bridge/"consumer.classic.bin")
        require(pin(elf)=={"bytes":753664,"sha256":ELF_SHA} and pin(image)=={"bytes":754048,"sha256":IMAGE_SHA}
            and image[384:]==elf and pin(image[:384])["sha256"]==PREFIX_SHA,"bridge/ELF bytes differ")
        packed=inputs.read(bridge/bc["observations"][1]["output_storage"])
        require(packed[16:16+len(image)]==image and bc["observations"][1]["core_u32"]==len(image),
            "classic image differs from observed HIA packer output")
        self.raw,self.size=image,len(image)
        self.proof={"consumer_report":pin(cr),"bridge_report":pin(br),"source":pin(source),
            "G3_selection_sha256":SELECTION_SHA,"G3_chain_sha256":CHAIN_SHA,
            "slot_image":pin(elf),"classic_image":pin(image),"prefix":pin(image[:384]),
            "classic_entry_offset":0,"internal_slot_entry_offset":750817,"complete_functions":176,
            "source_rewritten":False,"classic_receipt_fabricated":False,"producer_mutable_files_reconciled":rows,
            "original_producer_budgets":{"wall_seconds":20,"CPU_seconds":10,"cleanup_seconds":3}}
        libc=ctypes.CDLL(None,use_errno=True)
        libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
        libc.mmap.restype=ctypes.c_void_p
        libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];libc.munmap.restype=ctypes.c_int
        self.libc=libc
        fd=os.memfd_create("hia-complete-output-schema",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            at=0
            while at<len(image):
                n=os.write(fd,image[at:]);require(n>0,"sealed image write failed");at+=n
            seals=0x0008|0x0004|0x0002|0x0001
            fcntl.fcntl(fd,1033,seals);require(fcntl.fcntl(fd,1034)&seals==seals,"native image seals differ")
            address=libc.mmap(None,len(image),mmap.PROT_READ|mmap.PROT_EXEC,mmap.MAP_PRIVATE,fd,0)
            require(address not in (None,ctypes.c_void_p(-1).value),"sealed RX mapping failed")
            self.address=address
            self.entry=ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_void_p,ctypes.c_uint64]*3))(address)
        finally:os.close(fd)

    def recheck(self):
        require(ctypes.string_at(self.address,self.size)==self.raw,"sealed RX bytes changed")

    def close(self):
        self.entry=None
        require(self.libc.munmap(self.address,self.size)==0,"sealed RX unmap failed")

class SharedBuffer:
    """Disjoint shared extents and all surrounding canaries between PROT_NONE pages."""
    def __init__(self,size,fill=0):
        require(type(size) is int and 0<=size<=64<<20,"target buffer exceeds maximum")
        self.size=size;page=mmap.PAGESIZE;usable=(size+32+page-1)//page*page
        self.mapping=mmap.mmap(-1,usable+2*page,flags=mmap.MAP_SHARED|mmap.MAP_ANONYMOUS)
        base=ctypes.addressof(ctypes.c_char.from_buffer(self.mapping))
        libc=ctypes.CDLL(None);libc.mprotect.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int]
        require(libc.mprotect(base,page,0)==0 and libc.mprotect(base+page+usable,page,0)==0,"guard setup failed")
        self.begin,self.usable=base+page,usable
        ctypes.memset(self.begin,0xcc,usable)
        self.address=self.begin+usable-size-16;ctypes.memset(self.address,fill,size)
        self.before=ctypes.string_at(self.begin,self.address-self.begin)
        self.after=ctypes.string_at(self.address+size,16)

    def write(self,raw,at=0):
        require(0<=at<=at+len(raw)<=self.size,"setup exceeds extent")
        if raw:ctypes.memmove(self.address+at,raw,len(raw))

    def read(self):return ctypes.string_at(self.address,self.size)

    def guards(self):
        return (ctypes.string_at(self.begin,self.address-self.begin)==self.before
            and ctypes.string_at(self.address+self.size,16)==self.after)

    def close(self):self.mapping.close()

class Runner:
    def __init__(self,image,folder):
        self.image,self.folder,self.rows=image,folder,[]
        folder.mkdir(mode=0o700)

    def save(self,name,raw):
        compressed=gzip.compress(raw,compresslevel=3,mtime=0);p=self.folder/(name+".bin.gz")
        require(not p.exists(),"native case file exists");p.write_bytes(compressed)
        return {**pin(raw),"storage":p.name,"gzip":pin(compressed)}

    def call(self,label,raw,expected,*,role=12,out_size=1<<20,work_size=32<<20,catalog=CATALOG_SHA,
             unchanged=False,malformed=False):
        require(label.replace("-","").replace("_","").isalnum(),"native case name differs")
        source,out,work,result=SharedBuffer(len(raw)),SharedBuffer(out_size,0xa5),SharedBuffer(work_size),SharedBuffer(16,0xa5)
        source.write(raw)
        if work_size>=8:work.write(struct.pack("<Q",role))
        if work_size>=72:work.write(catalog.encode(),8)
        initial_out,initial_work=out.read(),work.read()
        started=time.monotonic_ns();pid=None;status=None;timed_out=False
        try:
            pid=os.fork()
            if pid==0:
                try:
                    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(2,2))
                    ctypes.CDLL(None).prctl(4,0,0,0,0)
                    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(3)
                    value=self.image.entry(source.address,source.size,out.address,out.size,work.address,work.size)
                    result.write(struct.pack("<QQ",value,0x48534143414c4c31));os._exit(0)
                except BaseException:os._exit(120)
            deadline=time.monotonic()+5
            while True:
                done,s=os.waitpid(pid,os.WNOHANG)
                if done:status=s;break
                if time.monotonic()>=deadline:
                    timed_out=True;os.kill(pid,signal.SIGKILL);cleanup_deadline=time.monotonic()+3
                    while time.monotonic()<cleanup_deadline:
                        done,s=os.waitpid(pid,os.WNOHANG)
                        if done:status=s;break
                        time.sleep(0.005)
                    require(status is not None,"target child not reaped within cleanup budget");break
                time.sleep(0.002)
            echild=False
            try:os.waitpid(pid,os.WNOHANG)
            except ChildProcessError:echild=True
            actual_out,actual_work=out.read(),work.read()
            code,magic=struct.unpack("<QQ",result.read())
            row={"case":label,"schema_role":role,"input":self.save(label+"-source",raw),
                "output":self.save(label+"-output",actual_out),"workspace":self.save(label+"-workspace",actual_work),
                "output_initial":pin(initial_out),"workspace_initial":pin(initial_work),
                "output_capacity":out_size,"workspace_bytes":work_size,"catalog_sha256":catalog,
                "wait_status":status,"exit_code":os.waitstatus_to_exitcode(status),"timed_out":timed_out,
                "leader_reaped":True,"observed_echild":echild,"native_elapsed_ns":time.monotonic_ns()-started,
                "source_unchanged":source.read()==raw,"guards_unchanged":all(x.guards() for x in (source,out,work,result)),
                "output_unchanged":actual_out==initial_out,"workspace_unchanged":actual_work==initial_work,
                "return_word":code if magic==0x48534143414c4c31 else None,
                "full_RAX_zero_extended_u32":magic==0x48534143414c4c31 and code<=0xffffffff,
                "expected_return":expected,"malformed_json_refusal":malformed,
                "caller_buffers_checked_after_return_or_signal":True,
                "early_refusal_requires_no_partial_write":unchanged}
            self.rows.append(row)
            (self.folder/"observations.json").write_text(json.dumps(self.rows,sort_keys=True,indent=2)+"\n")
            self.image.recheck()
            require(not timed_out and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0
                and echild and row["source_unchanged"] and row["guards_unchanged"]
                and row["full_RAX_zero_extended_u32"],"target execution/ABI/memory guard failed: "+label)
            require((code>=0xfffffffc if malformed else code==expected),
                "native schema differs: "+label+" got "+str(code)+" expected "+str(expected))
            require(not unchanged or (row["output_unchanged"] and row["workspace_unchanged"]),
                "early refusal partially wrote caller buffers: "+label)
            print("NATIVE_SCHEMA_CASE",label,code,flush=True)
        finally:
            for item in (source,out,work,result):item.close()


def fixtures():
    artifact={"id":"artifact-1","sha256":"a"*64,"uri":"hia://artifacts/artifact-1"}
    result={"catalog_sha256":CATALOG_SHA,"request_key":"observation-1","target_slot":"live",
        "present":False,"current":{"generation":"0","epoch":"0"},"active_artifact":None,"context":None,
        "in_flight_leases":0,"snapshot_is_adoption_authority":False,
        "native_observation":{"observation_scope":"original_request","journal":None,"slot_ledger":None,
                              "is_formal_proof":False,"execution_authority_granted":False}}
    completed={"contract_version":"hepta.hia.agent-native.v1","request_id":"request-1",
        "status":"completed","result":result}
    present=deepcopy(completed)
    present["result"].update(present=True,active_artifact=artifact,context="context-1",
        current={"generation":"17","epoch":"23"})
    operation={"host":"fixture-host","job_id":"fixture-job","request_sha256":"b"*64,"report_artifact":None}
    error={"code":"FIXTURE_REFUSED","phase":"schema","message":"Controlled schema fixture.",
           "retry_action":"stop","details_artifact":None}
    base={k:v for k,v in completed.items() if k not in ("result","status")}
    accepted={**base,"status":"accepted","operation":operation}
    rejected={**base,"status":"rejected","error":error}
    unknown={**base,"status":"unknown","operation":operation,"error":error}
    observed=deepcopy(present)
    observed["result"]["native_observation"].update(journal={
        "schema":"hepta.hia.agent-journal-native.v2","manifest_sha256":"1"*64,"source_sha256":"2"*64,
        "image_sha256":"3"*64,"tool_ordinal":13,"stage":5,"action":1,"state_sha256":"4"*64,"request_digest":"5"*64},
        slot_ledger={"schema":"hepta.hia.slot-ledger-native.v1","manifest_sha256":"6"*64,
        "source_sha256":"7"*64,"image_sha256":"8"*64,"receipt_sha256":"9"*64,"opcode":2})
    return completed,present,observed,accepted,rejected,unknown

def changed(value,path,replacement):
    result=deepcopy(value);at=result
    for key in path[:-1]:at=at[key]
    at[path[-1]]=replacement
    return result

def cases(run):
    absent,present,observed,accepted,rejected,unknown=fixtures()
    rejected_raw=wire(rejected)
    # These branches precede every mutable write in the complete f0.
    for n in (0,1,127):
        run.call("short-output-"+str(n),b"{}",INVALID,out_size=n,unchanged=True)
    for n in (0,8,71,8319):
        run.call("short-workspace-"+str(n),b"{}",INVALID,work_size=n,unchanged=True)
    run.call("wrong-catalog",rejected_raw,INVALID,catalog="0"*64,unchanged=True)
    run.call("oversize-source",b" "*(8388608+1),INVALID,unchanged=True)
    for label,value in (("completed-absent",absent),("completed-present",present),
                        ("completed-controlled-descriptors",observed),("accepted",accepted),
                        ("rejected",rejected),("unknown",unknown)):
        run.call(label,wire(value),0)
    for role in (1,2,3,4,5,6,8,9,10,11,12):
        run.call("common-rejected-role-"+str(role),rejected_raw,0,role=role)
    for role in (0,7,13,16,MAXIMUM):
        run.call("unselected-role-"+str(role),rejected_raw,INVALID,role=role)
    for value in (0,1,1<<32,1<<63,MAXIMUM):
        run.call("leases-integer-"+str(value),wire(changed(present,("result","in_flight_leases"),value)),0)
    for label,value in (("negative",-1),("overflow",MAXIMUM+1),("fraction",0.5),
                        ("boolean",True),("string","1"),("null",None)):
        run.call("leases-refuse-"+label,wire(changed(present,("result","in_flight_leases"),value)),1)
    for token in (b"1.0",b"1e0",b"0.00",b"18446744073709551615"):
        raw=wire(changed(present,("result","in_flight_leases"),"NUMBER_TOKEN")).replace(b'"NUMBER_TOKEN"',token)
        run.call("leases-exact-number-"+token.decode().replace(".","d"),raw,0)
    for label,value in (
        ("absent-nonzero-leases",changed(absent,("result","in_flight_leases"),1)),
        ("absent-nonzero-generation",changed(absent,("result","current","generation"),"1")),
        ("absent-context",changed(absent,("result","context"),"context")),
        ("absent-artifact",changed(absent,("result","active_artifact"),present["result"]["active_artifact"])),
        ("present-null-artifact",changed(present,("result","active_artifact"),None)),
        ("present-null-context",changed(present,("result","context"),None)),
        ("snapshot-authority",changed(present,("result","snapshot_is_adoption_authority"),True)),
        ("execution-authority",changed(observed,("result","native_observation","execution_authority_granted"),True)),
        ("formal-proof",changed(observed,("result","native_observation","is_formal_proof"),True)),
        ("wrong-observation",changed(observed,("result","native_observation","observation_scope"),"current")),
        ("wrong-journal-ordinal",changed(observed,("result","native_observation","journal","tool_ordinal"),12)),
        ("wrong-journal-stage",changed(observed,("result","native_observation","journal","stage"),4)),
        ("wrong-journal-action",changed(observed,("result","native_observation","journal","action"),2)),
        ("wrong-ledger-opcode",changed(observed,("result","native_observation","slot_ledger","opcode"),1)),
        ("wrong-ledger-schema",changed(observed,("result","native_observation","slot_ledger","schema"),"other")),
        ("wrong-contract",changed(present,("contract_version",),"other")),
        ("wrong-request-id",changed(present,("request_id",),"-bad")),
        ("empty-request-key",changed(present,("result","request_key"),"")),
        ("long-target",changed(present,("result","target_slot"),"a"*193)),
        ("uppercase-sha",changed(present,("result","catalog_sha256"),"A"*64)),
        ("wrong-artifact-uri",changed(present,("result","active_artifact","uri"),"https://example.invalid/a")),
        ("leading-zero-generation",changed(present,("result","current","generation"),"01")),
        ("long-epoch",changed(present,("result","current","epoch"),"1"*21))):
        run.call("refuse-"+label,wire(value),1)
    for scope,template,keys in (("top",present,list(present)),("result",present,list(present["result"])),
                               ("observation",observed,list(observed["result"]["native_observation"]))):
        for key in keys:
            value=deepcopy(template)
            target=value if scope=="top" else value["result"] if scope=="result" else value["result"]["native_observation"]
            del target[key]
            run.call("missing-"+scope+"-"+key,wire(value),1)
    for scope,template in (("top",present),("result",present),("observation",observed),
                           ("journal",observed),("ledger",observed)):
        value=deepcopy(template)
        target=value if scope=="top" else value["result"] if scope=="result" else value["result"]["native_observation"]
        if scope=="journal":target=target["journal"]
        if scope=="ledger":target=target["slot_ledger"]
        target["extra"]=1
        run.call("extra-"+scope,wire(value),1)
    for label,value in (("completed-with-error",{**present,"error":rejected["error"]}),
        ("completed-with-operation",{**present,"operation":accepted["operation"]}),
        ("accepted-with-result",{**accepted,"result":present["result"]}),
        ("accepted-with-error",{**accepted,"error":rejected["error"]}),
        ("rejected-with-result",{**rejected,"result":present["result"]}),
        ("unknown-with-result",{**unknown,"result":present["result"]})):
        run.call("conflict-"+label,wire(value),1)
    for label,raw in (("empty",b""),("truncated",b'{"status":'),("trailing",rejected_raw+b"x"),
                      ("bad-escape",b'{"x":"\\q"}'),("bad-utf8",b'{"x":"\xff"}')):
        run.call("malformed-"+label,raw,None,malformed=True)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","consumer","bridge","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    require(not sys.flags.optimize,"native observations require assertions")
    runtime,hepta,consumer,bridge=[getattr(args,name).resolve(strict=True) for name in
                                  ("runtime","hepta","consumer","bridge")]
    output=args.output.resolve();output.mkdir(mode=0o700,parents=True,exist_ok=False)
    path=runtime/"authoring/public_hia_slot_status_v1/qualify_native.py"
    spec=importlib.util.spec_from_file_location("slot_transport_qualification",path)
    transport=importlib.util.module_from_spec(spec);spec.loader.exec_module(transport)
    loader,proof=transport.admitted_loader(runtime,output)
    inputs=loader.Inputs();own_source=inputs.read(Path(__file__).resolve());transport_source=inputs.read(path)
    catalog=inputs.read(hepta/"docs/HIA_AGENT_NATIVE_TOOL_CATALOG.json")
    require(pin(catalog)=={"bytes":349477,"sha256":CATALOG_SHA},"complete catalog differs")
    tool=next(v for v in json.loads(catalog)["tools"] if v["name"]=="hia_slot_status")
    require(tool["outputSchema"]["properties"]["result"]["properties"]["in_flight_leases"]["maximum"]==MAXIMUM,
        "exact catalog u64 maximum differs")
    started=time.monotonic();image=None;runner=None;error=None
    report={"schema":"hepta.runtime.complete-output-schema.native-behavior.v1","status":"HOLD",
        "source_author":pin(own_source),"transport_loader_author":pin(transport_source),
        "loader_derivation":proof,"catalog":pin(catalog),"complete_schema_functions":176,
        "explicit_development_G3_compiler":True,"controlled_response_documents":True,
        "controlled_journal_ledger_descriptors":True,"native_sdk_session_chain":False,
        "native_dispatch_input_schema_chain":False,"durable_embedded_service_qualified":False,
        "installed_worker_business_observed":False,"native_journal_ledger_chain_qualified":False,
        "public_route_qualified":False,"cold_qualified":False,"default_route_enabled":False,"old_stack_removed":False,
        "target_case_guards":{"CPU_seconds":2,"alarm_seconds":3,"parent_wall_seconds":5,"cleanup_seconds":3},
        "target_case_guards_are_compiler_cold_qualification":False}
    try:
        image=BridgeImage(inputs,consumer,bridge);report["producer_custody"]=image.proof
        runner=Runner(image,output/"cases");cases(runner);inputs.recheck();image.recheck()
        report.update(status="PASS",native_output_schema_behavior_qualified=True,
            complete_f0_executed=True,verify_schema_role7_selected=False,
            complete_caller_buffers_retained=True,all_guarded_native_cases_passed=True)
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
        report.update(status="FAIL",native_output_schema_behavior_qualified=False)
        raise
    finally:
        report.update(error=error,elapsed_seconds=time.monotonic()-started,
            native_calls=0 if runner is None else len(runner.rows),observations=[] if runner is None else runner.rows)
        (output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        if image is not None:image.close()
        print(json.dumps({key:report.get(key) for key in ("status","native_calls","elapsed_seconds",
            "native_output_schema_behavior_qualified","public_route_qualified","cold_qualified","error")},sort_keys=True),flush=True)

if __name__=="__main__":main()
