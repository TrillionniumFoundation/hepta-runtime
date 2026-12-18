#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Execute the complete recursive SDK and its actual HTTP session descriptors.

The explicit Core v9-to-v8 projection changes only the SDK schema header. All
61 functions, recursion and typed-envelope rules remain. The compiler is the
separately selected development recursive object owner; no cold claim is made.
"""
from __future__ import annotations
import argparse, ctypes, fcntl, gzip, hashlib, importlib.util, json, mmap, os
from pathlib import Path
import re, resource, signal, struct, sys, time, traceback

SOURCE_SHA="0b5d0c5ab127b13f7a61ab7abb4ae0d9af90070df64520608fcc715a87c56ea6"
ORIGINAL_SHA="4887d73f0b300d0a67e724298108d781fb51b9a983ac35587c5f1fd2c2b9dc9c"
PROJECTION_SHA="13c0db848264266e65bf9a68594f243640f22fc04dea1e29989b2fa50efbd7d7"
CONSUMER_SHA="a6ff090bae6dee48a4075b604ccc07efc9af8171debb1a20742c9c9740bb8e2e"
OWNER_SHA="aabf98af49d39d6c4bc03dc72935baa72b6ac7c7c8cb45f17decb9f00cdc176d"
OWNER_SOURCE_SHA="218a6553e780e93363156a7b9a8e8b3c7634d9781a7026ae508874a251461dc0"
OWNER_IMAGE_SHA="a50a16886aa90787f61de1dba344e00ae56c8df6baa741386f84e844ba956d39"
BRIDGE_SHA="abb07a18feacf469d82dff9b7887ed236ad4e3a6881868f684191a18da02e647"
ELF_SHA="363eaa53a4c2617325bf2ae0af59c258e04fcdef0d3430693f887cc0a629e0b4"
IMAGE_SHA="3df18cdd5e65b6082de81c6ebc8cf46ae6b2563fdc7e6b504af54ea26da940c1"
PREFIX_SHA="665ea375f89cf5d106a15153b02a384701836c980d066edef9bae7f059e970e4"
SELECTION_SHA="a207087c83f06786d68f7c17818b0166bf8a803a35790abd552a69131e721356"
BASELINE_SHA="e6f793f4b8112b415eb7f566ace75a28ac960ac1f39068aea3aa0e41ebd1e545"
CHAIN_SHA="644735acba403a4ab640bdb4b210a8e401bf1cc69df097f4100d0e6116341de3"
SUPPORT_SHA="ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
INVALID=0xfffffffd
DISPATCH=0xffffffeb
MASK=(1<<64)-1
TOOLS=("hia_describe","hia_artifact","hia_read","hia_context","hia_inspect","hia_candidate",
       "hia_verify","hia_emit","hia_evaluate","hia_adopt","hia_rollback",
       "request_history","request_archive","usage_stats","hia_slot_status")

def require(ok,message):
    if not ok:raise ValueError(message)

def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def wire(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def word(raw,at=0):return struct.unpack_from("<Q",raw,at)[0]
def imported(name,path):
    sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp)
    sp.loader.exec_module(m);return m

def admit_compilation(inputs,support,folder,report_sha,source_sha,source_size,functions,selection_sha,status):
    raw=inputs.read(folder/"report.json")
    require(pin(raw)["sha256"]==report_sha,"selected compilation report differs")
    c=json.loads(raw);source=inputs.read(folder/"input.hepta")
    require(pin(source)=={"bytes":source_size,"sha256":source_sha}
        and len(re.findall(rb"(?m)^fn f[0-9]+\(",source))==functions,"complete source differs")
    require(c["source_sha256"]==source_sha and c["selection_sha256"]==selection_sha
        and c["chain_report_sha256"]==CHAIN_SHA and c["completed_native_calls"]==10
        and c["status"]==status and c["target_image_executed"] is False
        and c["target_image_loaded"] is False and c["full_cold_qualification_passed"] is False
        and c["whole_Core_admission_retained_in_original_owner"] is True
        and c["native_products_bound_to_actual_outputs"]==10
        and c["mutable_files_reconciled"]==20,"complete compilation scope differs")
    support.owner_complete(c["owner"])
    require(c["budgets_per_owned_process"]=={"CPU_seconds":10,"cleanup_seconds":3,"wall_seconds":20},
        "original compiler budgets differ")
    for filename,key in (("workspace.json","workspace_sha256"),("partition.json","partition_sha256"),
                         ("request.json","request_sha256"),("source-map.json","source_map_sha256"),
                         ("selected-owners.json","selection_sha256"),("native-result.json","native_report_sha256")):
        require(pin(inputs.read(folder/filename))["sha256"]==c[key],"compiler custody file differs: "+filename)
    partition=json.loads(inputs.read(folder/"partition.json"))
    require(partition["original_function_bodies_changed"] is False
        and partition["unreachable_functions_removed"] is False and partition["parts"]==4
        and len(partition["body_sha256"])==functions,"complete SCC partition differs")
    require(all(p["ops"]<=8192 and p["function_records_including_imports"]<=128
        for p in partition["budgets"]),"actual module budget exceeded")
    cc=c["child"]
    require(cc["status"]==status and cc["error"] is None and cc["retained_inputs_unchanged"] is True
        and cc["completed_native_calls"]==10 and len(cc["observations"])==10,
        "native compiler observations differ")
    for key in ("source_map_sha256","selection_sha256","source_sha256","workspace_sha256",
                "partition_sha256","request_sha256"):
        require(cc[key]==c[key],"compiler child custody differs: "+key)
    selected=json.loads(inputs.read(folder/"selected-owners.json"))
    for row in cc["observations"]:
        chosen=next(x for x in selected["owners"] if x["role"]==row["role"])
        require(row["ABI"]=="three-logical-16-byte-slots-and-result" and row["C_status"]==0
            and row["RAX_meaning"]=="C_wrapper_status" and row["Core_result_zero_extended_u32"] is True
            and row["slots_unchanged"] is True and row["result_slot_guards_unchanged"] is True
            and row["owner_selection_sha256"]==selection_sha
            and row["entry_offset"]==chosen["entry_offset"] and row["image_sha256"]==chosen["image_sha256"],
            "native selected compiler owner differs")
    rows=support.reconcile(inputs,folder,cc["observations"])
    return c,selected,partition,rows

class SDKImage:
    def __init__(self,inputs,support,consumer,bridge,owner,projection):
        source_owner,baseline,owner_partition,owner_rows=admit_compilation(inputs,support,owner,
            OWNER_SHA,OWNER_SOURCE_SHA,336933,88,BASELINE_SHA,"COMPLETE_CONSUMER_COMPILED_UNEXECUTED")
        c,selected,partition,rows=admit_compilation(inputs,support,consumer,
            CONSUMER_SHA,SOURCE_SHA,315736,61,SELECTION_SHA,"COMPLETE_RECURSIVE_CONSUMER_COMPILED_UNEXECUTED")
        require(c["baseline_selection_sha256"]==BASELINE_SHA and c["source_owner_report_sha256"]==OWNER_SHA
            and c["selected_object_profile"]=="hia.explicit-recursive-object-v1"
            and selected["baseline_selection_sha256"]==BASELINE_SHA
            and selected["source_owner_report_sha256"]==OWNER_SHA,"recursive owner selection differs")
        replacement=next(x for x in selected["owners"] if x["role"]=="object")
        require(replacement["entry_offset"]==466717 and replacement["image_sha256"]==OWNER_IMAGE_SHA
            and replacement["source_sha256"]==OWNER_SOURCE_SHA and replacement["origin_report_sha256"]==OWNER_SHA
            and source_owner["entry"]["callable_offset"]==466717
            and source_owner["entry"]["image_sha256"]==OWNER_IMAGE_SHA
            and pin(inputs.read(owner/"compiled.elf"))=={"bytes":466944,"sha256":OWNER_IMAGE_SHA},
            "recursive object image/source provenance differs")
        for role in ("graph","frontend","linker"):
            require(next(x for x in selected["owners"] if x["role"]==role)==
                next(x for x in baseline["owners"] if x["role"]==role),"unrelated G3 owner changed")
        original=inputs.read(projection/"original.hepta");projected=inputs.read(projection/"projected.hepta")
        pr=inputs.read(projection/"PROJECTION.json");p=json.loads(pr)
        require(pin(original)=={"bytes":315736,"sha256":ORIGINAL_SHA} and
            pin(projected)=={"bytes":315736,"sha256":SOURCE_SHA} and pin(pr)["sha256"]==PROJECTION_SHA
            and projected==inputs.read(consumer/"input.hepta"),"SDK explicit projection differs")
        require(p["operation_mapping"]==[] and p["helper_functions"]=={}
            and p["all_original_functions_preserved"] is True and p["complete_document_inverse_exact"] is True
            and p["original_shape"]==p["projected_shape"]==
                {"functions":61,"blocks":1505,"operations":5326}
            and projected==original.replace(b"hepta.hia.program.v9",b"hepta.hia.program.v8",1),
            "SDK projection changed original operations")
        e=c["entry"]
        require(e["callable_offset"]==396667 and e["image_sha256"]==ELF_SHA
            and e["parameters"]==["readbuf","mutbuf","mutbuf"] and e["returns"]==["u32"]
            and e["memory_authority_required"]=="owned-disjoint-readbuf-two-exclusive-mutbuf.v1",
            "SDK slot entry differs")
        br=inputs.read(bridge/"bridge.json");b=json.loads(br);support.owner_complete(b["owner"])
        require(pin(br)["sha256"]==BRIDGE_SHA and b["status"]=="HIA_BRIDGED_CONSUMER_UNEXECUTED"
            and b["completed_native_calls"]==2 and b["consumer_report_sha256"]==CONSUMER_SHA
            and b["chain_report_sha256"]==CHAIN_SHA and b["classic_entry_offset"]==0
            and b["internal_entry_offset"]==396667 and b["prefix_bytes"]==384
            and b["all_target_image_bytes_preserved"] is True
            and b["actual_HIA_packer_emitted_prefix_and_copy"] is True
            and b["original_consumer_custody_rechecked"] is True
            and b["target_image_executed"] is False and b["target_image_loaded"] is False
            and b["full_cold_qualification_passed"] is False and b["whole_product_native_complete"] is False
            and b["budgets_per_owned_process"]=={"CPU_seconds":10,"cleanup_seconds":3,"wall_seconds":20},
            "generic HIA bridge scope differs")
        bc=b["child"]
        require(bc["error"] is None and bc["retained_inputs_unchanged"] is True
            and bc["completed_native_calls"]==2 and len(bc["observations"])==2
            and bc["consumer_report_sha256"]==CONSUMER_SHA,"HIA bridge observations differ")
        for key in ("request_sha256","source_map_sha256","bridge_source_sha256"):
            require(bc[key]==b[key],"HIA bridge child custody differs")
        rows+=support.reconcile(inputs,bridge,bc["observations"])
        elf=inputs.read(consumer/"compiled.elf");image=inputs.read(bridge/"consumer.classic.bin")
        require(pin(elf)=={"bytes":397312,"sha256":ELF_SHA}
            and pin(image)=={"bytes":397696,"sha256":IMAGE_SHA}
            and image[384:]==elf and pin(image[:384])["sha256"]==PREFIX_SHA,
            "classic SDK image or preserved ELF differs")
        packed=inputs.read(bridge/bc["observations"][1]["output_storage"])
        require(packed[16:16+len(image)]==image and bc["observations"][1]["core_u32"]==len(image),
            "classic SDK image differs from actual HIA packer output")
        self.raw,self.size=image,len(image)
        self.proof={"original_v9_source":pin(original),"projected_v8_source":pin(projected),
            "projection":pin(pr),"projection_operation_changes":0,"complete_functions":61,
            "consumer_report_sha256":CONSUMER_SHA,"source_owner_report_sha256":OWNER_SHA,
            "bridge_report":pin(br),"selection_sha256":SELECTION_SHA,"baseline_selection_sha256":BASELINE_SHA,
            "chain_report_sha256":CHAIN_SHA,"recursive_SCCs":p["recursive_sccs"],
            "complete_original_SCCs_preserved":True,"partition":pin(inputs.read(consumer/"partition.json")),
            "actual_module_budgets":partition["budgets"],"source_owner_complete_functions":88,
            "source_owner_producer_mutable_files":owner_rows,"consumer_and_bridge_mutable_files":rows,
            "classic_image":pin(image),"slot_image":pin(elf),"prefix":pin(image[:384]),
            "classic_entry_offset":0,"internal_slot_entry_offset":396667,
            "classic_receipt_fabricated":False,"direct_v9_workspace_compilation":False,
            "development_recursive_object_profile":True,"cold_qualified":False}
        libc=ctypes.CDLL(None,use_errno=True)
        libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
        libc.mmap.restype=ctypes.c_void_p
        libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];libc.munmap.restype=ctypes.c_int
        self.libc=libc
        fd=os.memfd_create("hia-complete-recursive-sdk",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            at=0
            while at<len(image):
                n=os.write(fd,image[at:]);require(n>0,"sealed SDK image write failed");at+=n
            seals=0x0008|0x0004|0x0002|0x0001
            fcntl.fcntl(fd,1033,seals);require(fcntl.fcntl(fd,1034)&seals==seals,"SDK image seals differ")
            address=libc.mmap(None,len(image),mmap.PROT_READ|mmap.PROT_EXEC,mmap.MAP_PRIVATE,fd,0)
            require(address not in (None,ctypes.c_void_p(-1).value),"sealed SDK RX map failed")
            self.address=address
            self.entry=ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_void_p,ctypes.c_uint64]*3))(address)
        finally:os.close(fd)

    def recheck(self):require(ctypes.string_at(self.address,self.size)==self.raw,"SDK RX bytes changed")
    def close(self):
        self.entry=None;require(self.libc.munmap(self.address,self.size)==0,"SDK RX unmap failed")

class Runner:
    def __init__(self,images,folder,support):
        self.images,self.folder,self.rows,self.Buffer=images,folder,[],support.SharedBuffer
        folder.mkdir(mode=0o700)
        self.image_bytes={name:ctypes.string_at(image.address,image.size) for name,image in images.items()}

    def save(self,name,raw):
        p=self.folder/(name+".bin.gz");require(not p.exists(),"native case already exists")
        compressed=gzip.compress(raw,compresslevel=3,mtime=0);p.write_bytes(compressed)
        return {**pin(raw),"storage":p.name,"gzip":pin(compressed)}

    def call(self,label,raw,expected,*,image="sdk",out_size=160,work_size=32768,initial_work=None,unchanged=False):
        require(label.replace("-","").replace("_","").isalnum(),"case name differs")
        source,out,work,result=[self.Buffer(size,fill) for size,fill in
                               ((len(raw),0),(out_size,0xa5),(work_size,0),(16,0xa5))]
        source.write(raw)
        if initial_work is not None:
            require(len(initial_work)==work_size,"retained work extent differs");work.write(initial_work)
        before_out,before_work=out.read(),work.read()
        started=time.monotonic_ns();status=None;timed_out=False
        try:
            pid=os.fork()
            if pid==0:
                try:
                    resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(2,2))
                    ctypes.CDLL(None).prctl(4,0,0,0,0)
                    signal.signal(signal.SIGALRM,signal.SIG_DFL);signal.alarm(3)
                    value=self.images[image].entry(source.address,source.size,out.address,out.size,work.address,work.size)
                    result.write(struct.pack("<QQ",value,0x48534143414c4c31));os._exit(0)
                except BaseException:os._exit(120)
            deadline=time.monotonic()+5
            while True:
                done,s=os.waitpid(pid,os.WNOHANG)
                if done:status=s;break
                if time.monotonic()>=deadline:
                    timed_out=True;os.kill(pid,signal.SIGKILL);cleanup=time.monotonic()+3
                    while time.monotonic()<cleanup:
                        done,s=os.waitpid(pid,os.WNOHANG)
                        if done:status=s;break
                        time.sleep(0.005)
                    require(status is not None,"native SDK child cleanup deadline exceeded");break
                time.sleep(0.002)
            echild=False
            try:os.waitpid(pid,os.WNOHANG)
            except ChildProcessError:echild=True
            value,magic=struct.unpack("<QQ",result.read())
            actual_out,actual_work=out.read(),work.read()
            row={"case":label,"component":image,"input":self.save(label+"-source",raw),
                "output":self.save(label+"-output",actual_out),"workspace":self.save(label+"-workspace",actual_work),
                "output_initial":pin(before_out),"workspace_initial":pin(before_work),
                "output_capacity":out_size,"workspace_bytes":work_size,
                "wait_status":status,"exit_code":os.waitstatus_to_exitcode(status),"timed_out":timed_out,
                "leader_reaped":True,"observed_echild":echild,"native_elapsed_ns":time.monotonic_ns()-started,
                "source_unchanged":source.read()==raw,"guards_unchanged":all(b.guards() for b in (source,out,work,result)),
                "output_unchanged":actual_out==before_out,"workspace_unchanged":actual_work==before_work,
                "return_word":value if magic==0x48534143414c4c31 else None,
                "full_RAX_zero_extended_u32":magic==0x48534143414c4c31 and value<=0xffffffff,
                "expected_return":expected,"caller_buffers_checked_after_return_or_signal":True,
                "early_refusal_requires_no_partial_write":unchanged}
            self.rows.append(row)
            (self.folder/"observations.json").write_text(json.dumps(self.rows,sort_keys=True,indent=2)+"\n")
            require(ctypes.string_at(self.images[image].address,self.images[image].size)==self.image_bytes[image],
                "native RX bytes changed")
            require(not timed_out and os.WIFEXITED(status) and os.WEXITSTATUS(status)==0 and echild
                and row["source_unchanged"] and row["guards_unchanged"] and row["full_RAX_zero_extended_u32"],
                "native execution/ABI/memory guard failed: "+label)
            require(expected is None or value==expected,"native return differs: "+label+" got "+str(value)+" expected "+str(expected))
            require(not unchanged or (row["output_unchanged"] and row["workspace_unchanged"]),
                "preflight refusal partially wrote mutable buffers: "+label)
            print("NATIVE_SDK_CASE",label,value,flush=True)
            return value,actual_out,actual_work
        finally:
            for item in (source,out,work,result):item.close()

def span(raw,value):
    if value==0:return b""
    require(value>>63==0,"returned duplicate-flag span")
    start=(value&16777215)-1;end=(value>>24)&16777215
    require(0<=start<=end<=len(raw),"SDK span escapes original source")
    return raw[start:end]

def descriptor(raw,out,*,kind,role,tool=0):
    require(len(out)==160 and out[:8]==b"HIASDK01" and word(out,8)==kind
        and word(out,16)==role and word(out,56)==tool,"SDK descriptor identity/ordinal differs")
    require(out[144:]==bytes(16),"SDK reserved descriptor bytes differ")
    for at in (24,32,40,48,80,88,96,120):span(raw,word(out,at))
    return out

def message(tool="hia_slot_status",*,id="sdk-1",arguments=None,meta=None):
    params={"name":tool,"arguments":({"catalog_sha256":"96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771",
                                     "request_key":"native-sdk-slot-1","target_slot":"live"} if arguments is None else arguments)}
    if meta is not None:params["_meta"]=meta
    return {"jsonrpc":"2.0","id":id,"method":"tools/call","params":params}

def sdk_cases(run):
    results=[]
    def check(label,value,*,kind=1,role=5,tool=15,id_value=None):
        raw=value if isinstance(value,bytes) else wire(value)
        code,out,_=run.call(label,raw,160)
        descriptor(raw,out,kind=kind,role=role,tool=tool)
        if kind in (1,2) and role==5:
            params=json.loads(span(raw,word(out,40)))
            if params.get("arguments") is not None:
                require(json.loads(span(raw,word(out,48)))==params["arguments"],"SDK changed argument span")
            else:require(word(out,48)==0,"null/missing arguments did not normalize to absent")
        if id_value is not None:
            require(json.loads(span(raw,word(out,24)))==id_value,"SDK id span differs")
            require(word(out,64)==(2 if isinstance(id_value,str) else 1)
                and word(out,72)==(0 if isinstance(id_value,str) else id_value&MASK),"SDK typed id differs")
        results.append({"case":label,"kind":kind,"role":role,"tool":tool,"descriptor":pin(out)})
        return raw,out
    for size in (0,1,159,161,8389119):
        run.call("short-or-wrong-output-"+str(size),b"{}",INVALID,out_size=size,unchanged=True)
    for size in (0,1,32767,32769):
        run.call("wrong-workspace-"+str(size),b"{}",INVALID,work_size=size,unchanged=True)
    run.call("oversize-source",b" "*(16777215+1),INVALID,unchanged=True)
    for ordinal,name in enumerate(TOOLS,1):check("tool-"+name,message(name),tool=ordinal,id_value="sdk-1")
    check("unknown-tool",message("hia_slot_statusx"),tool=0,id_value="sdk-1")
    check("escaped-tool-name",wire(message()).replace(b"hia_slot_status",b"hia_\\u0073lot_status"),id_value="sdk-1")
    check("sdk-line-BOM",b"\xef\xbb\xbf"+wire(message()),id_value="sdk-1")
    nested={"deep":[{"level":[1,True,None,{"text":"quote \\\" slash \\\\ and \u4e2d"}]}],
            "unknown":{"x":{"y":[{"z":[1,2,3]}]}}}
    check("recursive-unknown-arguments",message(arguments=nested),id_value="sdk-1")
    check("duplicate-unknown-argument-key",
          b'{"jsonrpc":"2.0","id":"sdk-1","method":"tools/call","params":{"name":"hia_slot_status","arguments":{"x":[{"y":1}],"x":{"z":"last"}}}}',
          id_value="sdk-1")
    for value in (0,-1,(1<<63)-1,-(1<<63),"",'\u4e2d\U0001f642\n"\\'):
        check("typed-id-"+str(len(results)),message(id=value),id_value=value)
    for literal,value in ((b"1.0",1),(b"1e0",1),(b"-0.0",0)):
        raw=wire(message(id=7)).replace(b'"id":7',b'"id":'+literal)
        check("integer-decimal-id-"+str(len(results)),raw,id_value=value)
    init={"jsonrpc":"2.0","id":"init-1","method":"initialize","params":{
        "protocolVersion":"2025-11-25",
        "capabilities":{"experimental":{"x":{"nested":[{"ok":True}]}},"extensions":{"y":{}},
            "roots":{"listChanged":True},"sampling":{"tools":{},"context":{}},
            "elicitation":{"form":{"schemaValidation":False},"url":{}}},
        "clientInfo":{"name":"native-sdk","version":"1","icons":[{"src":"data:image/a",
            "sizes":["16x16"],"theme":"light","mimeType":"image/a"}]}}}
    check("recursive-initialize-capabilities",init,role=1,tool=0,id_value="init-1")
    bad=json.loads(wire(init));bad["params"]["capabilities"]["experimental"]["x"]=3
    check("typed-initialize-capabilities-refused",bad,role=0,tool=0,id_value="init-1")
    bad=json.loads(wire(init));bad["params"]["clientInfo"]["icons"][0]["theme"]="bright"
    check("typed-initialize-icon-refused",bad,role=0,tool=0,id_value="init-1")
    for tag,ref in (("resource",{"type":"ref/resource","uri":"hia://slot/live"}),
                    ("prompt",{"type":"ref/prompt","name":"p","title":"Prompt"}),
                    ("sequence-resource",["ref/resource","hia://slot/live"]),
                    ("sequence-prompt",["ref/prompt","p",None])):
        request={"jsonrpc":"2.0","id":"completion-1","method":"completion/complete","params":{
            "ref":ref,"argument":{"name":"n","value":"v"},"context":{"arguments":{"n":"v"}}}}
        check("recursive-reference-"+tag,request,role=14,tool=0,id_value="completion-1")
    request["params"]["ref"]={"type":"bad","name":"p"}
    check("typed-reference-refused",request,role=0,tool=0,id_value="completion-1")
    meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28",
          "io.modelcontextprotocol/clientCapabilities":{"elicitation":{"form":{"schemaValidation":True}}}}
    raw,out=check("recursive-inline-capabilities",message(meta=meta),id_value="sdk-1")
    require(word(out,104)==0 and word(out,112)==5,"SDK inline metadata differs")
    for label,params in (("array-arguments",{"name":"hia_slot_status","arguments":[]}),
                         ("integer-name",{"name":1,"arguments":{}}),
                         ("missing-name",{"arguments":{}})):
        check("typed-"+label,{"jsonrpc":"2.0","id":"bad-1","method":"tools/call","params":params},
              role=0,tool=0,id_value="bad-1")
    for label,raw in (("duplicate-name",b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hia_read","name":"hia_slot_status","arguments":{}}}'),
                      ("duplicate-arguments",b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"hia_slot_status","arguments":{},"arguments":{}}}')):
        check(label,raw,role=0,tool=0,id_value=1)
    check("notification-initialized",{"jsonrpc":"2.0","method":"notifications/initialized"},kind=2,role=2,tool=0)
    raw,out=check("notification-cancelled",{"jsonrpc":"2.0","method":"notifications/cancelled",
        "params":{"requestId":-7,"reason":"cancel"}},kind=2,role=9,tool=0)
    require(word(out,128)==1 and word(out,136)==((-7)&MASK) and json.loads(span(raw,word(out,120)))==-7,
        "SDK cancellation typed target differs")
    check("result-response",{"jsonrpc":"2.0","id":2,"result":{"nested":[{"x":True}]}},kind=3,role=0,tool=0,id_value=2)
    check("error-response",{"jsonrpc":"2.0","id":None,"error":{"code":-32600,"message":"bad","data":{"nested":[1]}}},
          kind=4,role=0,tool=0)
    invalid=[
        ("no-version",b'{"id":1,"method":"ping"}'),
        ("wrong-version",b'{"jsonrpc":"1.0","id":1,"method":"ping"}'),
        ("duplicate-version",b'{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}'),
        ("duplicate-id",b'{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}'),
        ("duplicate-method",b'{"jsonrpc":"2.0","id":1,"method":"ping","method":"ping"}'),
        ("invalid-id-null",b'{"jsonrpc":"2.0","id":null,"method":"ping"}'),
        ("invalid-id-bool",b'{"jsonrpc":"2.0","id":true,"method":"ping"}'),
        ("invalid-id-fraction",b'{"jsonrpc":"2.0","id":0.5,"method":"ping"}'),
        ("invalid-id-overflow",b'{"jsonrpc":"2.0","id":9223372036854775808,"method":"ping"}'),
        ("invalid-params-array",b'{"jsonrpc":"2.0","id":1,"method":"ping","params":[]}'),
        ("method-and-result",b'{"jsonrpc":"2.0","id":1,"method":"ping","result":{}}'),
        ("non-object",b'[]')]
    for label,raw in invalid:run.call(label,raw,1)
    for label,raw in (("empty",b""),("truncated",b'{"jsonrpc":'),("bad-escape",b'{"x":"\\q"}'),
                      ("bad-utf8",b'{"x":"\xff"}'),("trailing",wire(message())+b"x"),
                      ("nonfinite",wire(message(arguments={"x":1})).replace(b'"x":1',b'"x":1e309'))):
        run.call("malformed-"+label,raw,0)
    for label,raw,expected in (("min-int",b"-9223372036854775808",b"-9223372036854775808"),
        ("max-int",b"9223372036854775807",b"9223372036854775807"),
        ("decimal",b"1.0",b"1"),("exponent",b"1e0",b"1"),("negative-zero",b"-0.0",b"0"),
        ("unicode",b'"\\u4e2d\\ud83d\\ude42"',wire("\u4e2d\U0001f642")),
        ("escapes",b'"\\u0000\\b\\t\\n\\f\\r\\\"\\\\"',wire('\x00\b\t\n\f\r"\\'))):
        code,out,_=run.call("canonical-id-"+label,raw,len(expected),out_size=8389120)
        require(out[:code]==expected,"canonical request ID bytes differ")
    for label,raw in (("fraction",b"0.5"),("bool",b"true"),("null",b"null"),("array",b"[]"),
                      ("overflow",b"9223372036854775808")):
        run.call("canonical-id-refused-"+label,raw,0xfffffff0,out_size=8389120)
    return results

def session_cases(run):
    state_offset=27263040;sdk_offset=state_offset+16;work_size=state_offset+256;out_size=16777728
    state=bytes(work_size);rows=[]
    def exchange(label,value,*,expected=None,keep=True):
        nonlocal state
        raw=value if isinstance(value,bytes) else wire(value)
        sdk_code,sdk,_=run.call("chain-"+label+"-sdk",raw,160)
        work=bytearray(state);struct.pack_into("<Q",work,state_offset+8,sdk_code)
        work[sdk_offset:sdk_offset+160]=sdk
        code,out,after=run.call("chain-"+label+"-session",raw,expected,image="http_session",
            out_size=out_size,work_size=work_size,initial_work=bytes(work))
        if keep:state=after
        rows.append({"case":label,"actual_sdk_return":sdk_code,"sdk_descriptor":pin(sdk),
            "session_return":code,"session_phase":word(after,state_offset),
            "controlled_SDK_descriptor":False})
        return raw,sdk,code,out,after
    init={"jsonrpc":"2.0","id":"init-chain","method":"initialize","params":{
        "protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"native-chain","version":"1"}}}
    _,_,code,out,after=exchange("initialize",init)
    require(code<out_size and code>0 and json.loads(out[:code])["result"]["protocolVersion"]=="2025-11-25"
        and word(after,state_offset)==1,"native initialize handshake differs")
    exchange("initialized",{"jsonrpc":"2.0","method":"notifications/initialized"},expected=0)
    for ordinal,tool in enumerate(TOOLS,1):
        raw,sdk,code,out,after=exchange("tool-"+tool,message(tool,id="chain-1"),expected=DISPATCH)
        service=ordinal if ordinal<=11 else ordinal+1
        require(out[:8]==b"HIAMSQ01" and word(out,8)==2 and word(out,32)==service
            and word(out,56)==0 and word(out,88)==2,"actual SDK to service descriptor differs")
        id_start,id_size=word(out,16),word(out,24)
        args_start,args_size=word(out,40),word(out,48)
        params_start,params_size=word(out,64),word(out,72)
        require(raw[id_start:id_start+id_size]==span(raw,word(sdk,24))
            and raw[args_start:args_start+args_size]==span(raw,word(sdk,48))
            and raw[params_start:params_start+params_size]==span(raw,word(sdk,40)),
            "native session changed original SDK spans")
        rows[-1].update(service_ordinal=service,exact_original_spans=True)
    _,_,code,out,_=exchange("slot-BOM-refused",b"\xef\xbb\xbf"+wire(message()))
    require(code<out_size and json.loads(out[:code])["error"]["code"]==-32602,
        "HTTP HIA slot BOM refusal was lost")
    _,_,code,out,_=exchange("unknown-tool",message("hia_slot_statusx"))
    require(code<out_size and json.loads(out[:code])["error"]["code"]==-32602,
        "HTTP unknown tool reached dispatch")
    _,sdk,code,out,_=exchange("typed-arguments-refused",message(arguments=[]))
    require(word(sdk,16)==0 and code<out_size and json.loads(out[:code])["error"]["code"]==-32601,
        "typed SDK refusal became a service route")
    state=bytes(work_size)
    meta={"io.modelcontextprotocol/protocolVersion":"2026-07-28",
          "io.modelcontextprotocol/clientCapabilities":{}}
    raw,sdk,code,out,after=exchange("stateless-modern-slot",message(meta=meta),expected=DISPATCH)
    require(word(after,state_offset)==2 and out[:8]==b"HIAMSQ01" and word(out,8)==2
        and word(out,32)==16 and word(out,56)==1 and word(sdk,104)==0 and word(sdk,112)==5,
        "native stateless SDK metadata to session differs")
    return rows

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","hepta","bootstrap","consumer","bridge","source-owner","projection","compiled","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args();require(not sys.flags.optimize,"native SDK gate requires assertions")
    names=("runtime","hepta","bootstrap","consumer","bridge","source_owner","projection","compiled")
    paths={name:getattr(args,name).resolve(strict=True) for name in names}
    out=args.output.resolve();out.mkdir(mode=0o700,parents=True,exist_ok=False)
    runtime=paths["runtime"]
    transport=imported("slot_sdk_transport",runtime/"authoring/public_hia_slot_status_v1/qualify_native.py")
    loader,loader_proof=transport.admitted_loader(runtime,out);inputs=loader.Inputs()
    source=inputs.read(Path(__file__).resolve())
    support_path=runtime/"authoring/public_hia_slot_status_v1/qualify_output_schema.py"
    require(pin(inputs.read(support_path))["sha256"]==SUPPORT_SHA,"native caller support differs")
    support=imported("slot_sdk_guard_support",support_path)
    bootstrap=transport.admit_bootstrap(inputs,paths["bootstrap"],
        inputs.read(paths["hepta"]/"examples/hia_bootstrap/selfhost.hepta"))
    compile_raw=inputs.read(paths["compiled"]/"REPORT.json");compiled=json.loads(compile_raw)
    row=compiled["images"]["http_session"]
    require(compiled["status"]=="B3_COMPILED_UNEXECUTED" and compiled["errors"]=={}
        and row["source_sha256"]=="f7bcd2b38bd0bad55e643062cec3eca6601c1f853f7a2556d58a024930a0a891"
        and row["image_sha256"]=="01f1c4bb4d0c15ac5fdabb2a2e70bcacf1fb9a1fce4ffe05ad9efd15216bfc31",
        "selected complete HTTP session differs")
    images={};runner=None;error=None;started=time.monotonic()
    report={"schema":"hepta.runtime.complete-recursive-sdk.native-behavior.v1","status":"HOLD",
        "source_author":pin(source),"caller_support_sha256":SUPPORT_SHA,"loader_derivation":loader_proof,
        "compiler":bootstrap,"session_compile_report":pin(compile_raw),
        "original_v9_source_sha256":ORIGINAL_SHA,"explicit_v8_projection_sha256":SOURCE_SHA,
        "direct_v9_workspace_compilation":False,"complete_sdk_functions":61,
        "native_SDK_descriptors_used_by_session":True,"controlled_session_phase":False,
        "controlled_response_documents":False,"native_dispatch_input_schema_chain":False,
        "installed_worker_business_observed":False,"native_journal_ledger_chain_qualified":False,
        "durable_embedded_service_qualified":False,"public_route_qualified":False,
        "cold_qualified":False,"default_route_enabled":False,"old_stack_removed":False,
        "target_case_guards":{"CPU_seconds":2,"alarm_seconds":3,"parent_wall_seconds":5,"cleanup_seconds":3},
        "target_case_guards_are_compiler_cold_qualification":False}
    try:
        images["sdk"]=SDKImage(inputs,support,paths["consumer"],paths["bridge"],paths["source_owner"],paths["projection"])
        images["http_session"]=loader.Image(row,inputs)
        report["SDK_producer_custody"]=images["sdk"].proof
        runner=Runner(images,out/"cases",support)
        report["SDK_cases"]=sdk_cases(runner)
        report["session_chain_cases"]=session_cases(runner)
        images["sdk"].recheck();inputs.recheck()
        report.update(status="PASS",complete_f0_executed=True,native_SDK_behavior_qualified=True,
            native_sdk_session_chain=True,actual_handshake_observed=True,
            complete_caller_buffers_retained=True,all_guarded_native_cases_passed=True)
    except BaseException as exc:
        error={"type":type(exc).__name__,"message":str(exc),"traceback":traceback.format_exc()}
        report.update(status="FAIL",native_SDK_behavior_qualified=False);raise
    finally:
        report.update(error=error,elapsed_seconds=time.monotonic()-started,
            native_calls=0 if runner is None else len(runner.rows),observations=[] if runner is None else runner.rows)
        (out/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        for image in images.values():image.close()
        print(json.dumps({key:report.get(key) for key in ("status","native_calls","elapsed_seconds",
            "native_SDK_behavior_qualified","native_sdk_session_chain","public_route_qualified","cold_qualified","error")},
            sort_keys=True),flush=True)

if __name__=="__main__":main()
