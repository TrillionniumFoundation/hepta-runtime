#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Run complete native input diagnostics against unchanged original Rust functions.

The input is the explicit v9 word64-to-v8 projection. Its complete bool/recursive
owners and ABI packer were produced by HIA under their original owner budgets.
This diagnostic does not select a production service or grant cold qualification.
"""
from __future__ import annotations
import argparse, copy, ctypes, fcntl, gzip, hashlib, importlib.util, inspect, json, mmap, os
from pathlib import Path
import re, struct, subprocess, sys, time, traceback, types

SOURCE_SHA="96b78b152216505fa8b95bcf8661eb78cdfe58fbfcc5d9da492828332f41a2b2"
ORIGINAL_SHA="c0ebfdf28e942ca605d5f1ccff899092618fa5536bc2c814543a4300e8e4f017"
PROJECTION_SHA="cb543ad2f082f4599e7f6dda00c7e918cd52b61107f1f3e5c6193f3a7051f9fb"
CONSUMER_SHA="5fac76f3b25ec022ee8cc2324868ca2af0f924b9a043191c6e486d2ace26b6b3"
OWNERS_SHA="b7c419e24bf2f2803f313269a6d46d1afcbdf6a70747379c7827ef1ad361fee6"
SELECTION_SHA="887b827cc06423fa0d03b8d30d0da5d4db9053777c21bb3d2b6cc424795842fe"
BRIDGE_SHA="4e36e19e713a95698b1e6d96c19534dd85150802bc6ef863ad1634b60f1e1b3d"
PACKER_SHA="10c4d8f8d906a3d379183329950127c3d1ed2990967864014b2f54c00f4367e9"
CHAIN_SHA="644735acba403a4ab640bdb4b210a8e401bf1cc69df097f4100d0e6116341de3"
ELF_SHA="05a7d1edf470978782e2b701b90d28ef937e5256f8eff66c98effaa59d78f0d3"
IMAGE_SHA="1d36b7bba3b62083a1f33fd9da908114ba19db9a6e383ea96fb700381e847504"
CATALOG_SHA="96718468897a64b9518bb886ce846f23319c9f446d4f87f97e67d57607abe771"
RUST_SHA="3a0d664d50d432065e994fb9cd549b9a9de81771c777527162c69480f375591a"
SUPPORT_SHA="ac84e6e0e2b22047f955d46cd240398fcdbcbadcb7fab143a8c57697c56ea544"
BRIDGE_SOURCE_SHA="4408edfe429c85f4f590c315d520f185c619f64bb3f08eec8661be4626b2baff"
INVALID=0xfffffffd
OUT_BYTES=8389120
WORK_BYTES=33554432
BUDGETS={"CPU_seconds":10,"cleanup_seconds":3,"wall_seconds":20}

def require(ok,message):
    if not ok:raise ValueError(message)
def pin(raw):return {"bytes":len(raw),"sha256":hashlib.sha256(raw).hexdigest()}
def wire(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False,allow_nan=False).encode()
def imported(name,path):
    sp=importlib.util.spec_from_file_location(name,path);m=importlib.util.module_from_spec(sp)
    sys.modules[name]=m
    sp.loader.exec_module(m);return m

class Inputs:
    def __init__(self,selection):self.selection,self.files=selection,{}
    def read(self,path,limit=16<<20):
        path=Path(path).resolve(strict=True)
        if path not in self.files:self.files[path]=self.selection.capture_file(path,limit)
        item=self.files[path];require(len(item.raw)<=limit,"capture exceeds requested bound");item.recheck();return item.raw
    def recheck(self):
        for item in self.files.values():item.recheck()
    def records(self):
        return [{"path":str(p),**pin(c.raw)} for p,c in sorted(self.files.items())]

class InputImage:
    def __init__(self,a,support):
        compiler=a.compiler_root.resolve(strict=True)
        entry=compiler/"experiments/hia_compiler_owners_modular/run_source_slot_bridge.py"
        require(pin(entry.read_bytes())["sha256"]==BRIDGE_SOURCE_SHA,"source bridge implementation differs")
        sys.path.insert(0,str(compiler))
        from experiments.hia_compiler_owners_modular import run_source_slot_bridge as bridge_runner
        from experiments.hia_compiler_owners_modular import run_slot_bridge as legacy
        (a.output/"compiler-custody").mkdir(mode=0o700)
        observer,transport,selection,_pipeline,chain,behavior,consumer,bridge=bridge_runner.bootstrap(a.output/"compiler-custody")
        self.inputs=inputs=Inputs(selection)
        source_pins,self.sources=chain.snapshot(observer,selection)
        image,abi,self.consumer_captures=bridge_runner.admit_consumer(a.consumer,CONSUMER_SHA,
            a.chain,CHAIN_SHA,source_pins,observer,transport,selection,chain,behavior,consumer,bridge)
        packer,packer_abi,self.packer_captures=legacy.admit_consumer(a.packer,PACKER_SHA,
            a.chain,CHAIN_SHA,source_pins,observer,transport,selection,chain,behavior,consumer,bridge)
        cr=inputs.read(a.consumer/"report.json");c=json.loads(cr)
        require(pin(cr)["sha256"]==CONSUMER_SHA and c["source_sha256"]==SOURCE_SHA
            and c["selection_sha256"]==SELECTION_SHA and c["source_owner_report_sha256"]==OWNERS_SHA
            and c["completed_native_calls"]==10 and c["full_cold_qualification_passed"] is False,
            "complete bool input consumer selection differs")
        require(abi["callable_offset"]==518840 and abi["image_sha256"]==ELF_SHA
            and abi["parameters"]==["readbuf","mutbuf","mutbuf"] and abi["returns"]==["u32"],
            "complete input ABI differs")
        source=inputs.read(a.consumer/"input.hepta")
        require(pin(source)=={"bytes":453979,"sha256":SOURCE_SHA},"complete projected source differs")
        partition=json.loads(inputs.read(a.consumer/"partition.json"))
        require(len(partition["body_sha256"])==72 and partition["parts"]==4
            and partition["original_function_bodies_changed"] is False
            and partition["unreachable_functions_removed"] is False
            and sum(row["ops"] for row in partition["budgets"])==8238
            and all(row["ops"]<=8192 and row["function_records_including_imports"]<=128
                    for row in partition["budgets"]),"actual complete lowered module budget differs")
        br=inputs.read(a.bridge/"bridge.json");b=json.loads(br);bc=b["child"]
        require(pin(br)["sha256"]==BRIDGE_SHA and b["schema"]=="hepta.audit.source-native-generic-HIA-slot-bridge.v1"
            and b["status"]=="HIA_BRIDGED_CONSUMER_UNEXECUTED" and b["completed_native_calls"]==25
            and b["accepted_native_calls"]==2 and b["rejected_native_calls"]==23
            and b["packer_report_sha256"]==PACKER_SHA and b["consumer_report_sha256"]==CONSUMER_SHA
            and b["chain_report_sha256"]==CHAIN_SHA and b["prefix_bytes"]==384
            and b["internal_entry_offset"]==518840 and b["classic_entry_offset"]==0
            and b["packer_source_compile_native_calls"]==6 and b["historical_classic_compiler_selected_for_packer"] is False
            and b["budgets_per_owned_process"]==BUDGETS and b["target_image_executed"] is False
            and b["target_image_loaded"] is False and b["full_cold_qualification_passed"] is False
            and b["original_consumer_custody_rechecked"] is True and b["original_packer_custody_rechecked"] is True,
            "source HIA bridge scope differs")
        support.owner_complete(b["owner"])
        require(pin(inputs.read(a.bridge/"owner.json"))["sha256"]==b["owner"]["receipt_sha256"],
            "source bridge owner bytes differ")
        for name,key in (("native-result.json","native_report_sha256"),("request.json","request_sha256"),
                         ("source-map.json","source_map_sha256"),("packer-selection.json","packer_selection_sha256"),
                         ("slot_bridge.hepta","bridge_source_sha256")):
            require(pin(inputs.read(a.bridge/name))["sha256"]==b[key],"source bridge custody differs: "+name)
        chosen=bridge_runner.packer_metadata(json.loads(inputs.read(a.packer/"report.json")),PACKER_SHA)
        require(json.loads(inputs.read(a.bridge/"packer-selection.json"))==chosen
            and inputs.read(a.bridge/"packer.selected.bin")==packer
            and b["bridge_compiler_image_sha256"]==pin(packer)["sha256"],"source packer product differs")
        for key in ("consumer_report_sha256","chain_report_sha256","packer_report_sha256",
                    "packer_selection_sha256","request_sha256","source_map_sha256","bridge_source_sha256"):
            require(bc[key]==b[key],"source bridge child binding differs: "+key)
        require(bc["error"] is None and bc["status"]==b["status"]
            and bc["retained_inputs_unchanged"] is True and bc["completed_native_calls"]==25,
            "source bridge child incomplete")
        packet=struct.pack("<4Q",bridge.MAGIC,1,len(image),abi["callable_offset"])+image
        require(inputs.read(a.bridge/"input.packet")==packet and bc["packet_sha256"]==pin(packet)["sha256"],
            "complete source bridge packet differs")
        classic=inputs.read(a.bridge/"consumer.classic.bin")
        prefix,hole=bridge.template();prefix=bytearray(prefix)
        struct.pack_into("<I",prefix,hole,384+abi["callable_offset"]-hole-4)
        require(pin(image)=={"bytes":520192,"sha256":ELF_SHA}
            and pin(classic)=={"bytes":520576,"sha256":IMAGE_SHA}
            and classic==bytes(prefix)+image and b["expected_prefix_sha256"]==pin(prefix)["sha256"],
            "complete classic target or HIA prefix differs")
        suite=bridge_runner.cases(packet,bridge)
        require(len(bc["observations"])==len(suite)==25 and bc["outcomes"]==
            [{"name":n,"result":r,"output_capacity":z} for n,_s,z,r in suite],"source bridge controls differ")
        observed=observer.reconcile_mutable_files(a.bridge,bc,
            behavior.call_selection(selection,{"slot_packer":pin(packer)["sha256"]}))
        require(observed==50,"source bridge mutable reconciliation differs")
        for index,(row,case) in enumerate(zip(bc["observations"],suite,strict=True)):
            name,raw,capacity,result=case
            out=inputs.read(a.bridge/row["output_storage"])
            work=inputs.read(a.bridge/row["workspace_storage"])
            require(inputs.read(a.bridge/("call-"+str(index).zfill(3)+".input.bin"))==raw
                and row["source_sha256"]==pin(raw)["sha256"] and row["source_bytes"]==len(raw)
                and row["C_status"]==0 and row["core_u32"]==result
                and row["entry_offset"]==packer_abi["callable_offset"]
                and row["owner_selection_sha256"]==b["packer_selection_sha256"]
                and all(row[k] is True for k in ("Core_result_zero_extended_u32","slots_unchanged",
                    "result_slot_guards_unchanged","actual_backings_disjoint","guards_unchanged",
                    "source_unchanged","RX_bytes_unchanged","full_RAX_zero_extended_u32"))
                and len(out)==capacity+32 and len(work)==(1<<20)+32 and work[16:-16]==bytes(1<<20)
                and out[16:-16]==(classic+b"\xa5"*(capacity-result) if result<0xfffffffe else b"\xa5"*capacity),
                "source bridge retained guarded case differs: "+name)
        self.projection=admit_projection(inputs,a.projection,source)
        self.raw,self.size=classic,len(classic)
        self.proof={"complete_functions":72,"original_functions":70,"actual_lowered_operations":8238,
            "complete_SCC_partition":pin(inputs.read(a.consumer/"partition.json")),
            "actual_module_budgets":partition["budgets"],"consumer_report":pin(cr),"source_owner_build":OWNERS_SHA,
            "selection":SELECTION_SHA,"bridge_report":pin(br),"source_native_packer_report":PACKER_SHA,
            "source_map":pin(source_pins),"bridge_native_calls":25,"input_producer_native_calls":10,
            "bool_owner_producer_native_calls":20,"packer_producer_native_calls":6,
            "classic_image":pin(classic),"slot_image":pin(image),"prefix":pin(prefix),
            "classic_entry_offset":0,"internal_slot_entry_offset":518840,"projection":self.projection,
            "cold_qualified":False,"historical_classic_compiler_selected_for_packer":False}
        self.observer,self.selection,self.chain=observer,selection,chain
        self.source_pins=source_pins
        libc=ctypes.CDLL(None,use_errno=True)
        libc.mmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_long]
        libc.mmap.restype=ctypes.c_void_p
        libc.munmap.argtypes=[ctypes.c_void_p,ctypes.c_size_t];libc.munmap.restype=ctypes.c_int
        self.libc=libc;fd=os.memfd_create("hia-complete-bool-input-schema",os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        try:
            at=0
            while at<len(classic):
                n=os.write(fd,classic[at:]);require(n>0,"sealed image write failed");at+=n
            seals=0x0008|0x0004|0x0002|0x0001
            fcntl.fcntl(fd,1033,seals);require(fcntl.fcntl(fd,1034)&seals==seals,"native image seals differ")
            address=libc.mmap(None,len(classic),mmap.PROT_READ|mmap.PROT_EXEC,mmap.MAP_PRIVATE,fd,0)
            require(address not in (None,ctypes.c_void_p(-1).value),"sealed RX map failed")
            self.address=address
            self.entry=ctypes.CFUNCTYPE(ctypes.c_uint64,*([ctypes.c_void_p,ctypes.c_uint64]*3))(address)
        finally:os.close(fd)
    def recheck(self):require(ctypes.string_at(self.address,self.size)==self.raw,"sealed input RX bytes changed")
    def recheck_producers(self):
        for c in (*self.sources,*self.consumer_captures,*self.packer_captures):c.recheck()
        self.inputs.recheck()
        require(self.chain.snapshot(self.observer,self.selection)[0]==self.source_pins,"source inventory changed")
    def close(self):
        self.entry=None;require(self.libc.munmap(self.address,self.size)==0,"sealed input unmap failed")

def admit_projection(inputs,folder,source):
    raw=inputs.read(folder/"PROJECTION.json");p=json.loads(raw)
    original=inputs.read(folder/"original.hepta");projected=inputs.read(folder/"projected.hepta")
    require(pin(raw)["sha256"]==PROJECTION_SHA and pin(original)=={"bytes":419601,"sha256":ORIGINAL_SHA}
        and projected==source and pin(projected)["sha256"]==SOURCE_SHA
        and p["complete_document_inverse_exact"] is True
        and p["complete_previous_helper_profile_inverse_exact"] is True
        and p["comparison_casts_added"]==8 and p["whole_eight_byte_precheck_order_preserved"] is True,
        "explicit original word64 lowering scope differs")
    from hepta.hia_agent_assembly import assemble_program
    initial=assemble_program(original).as_dict();lowered=assemble_program(projected).as_dict()
    inverse=copy.deepcopy(lowered);helpers=set(p["helper_functions"])
    require(helpers=={"f70","f71"} and len(initial["functions"])==70 and len(lowered["functions"])==72,
            "complete helper/function domain differs")
    inverse["functions"]=[f for f in inverse["functions"] if f["name"] not in helpers]
    inverse["schema"]="hepta.hia.program.v9";functions={f["name"]:f for f in inverse["functions"]}
    for row in p["operation_mapping"]:
        block=next(b for b in functions[row["function"]]["blocks"] if b["id"]==row["block"])
        require(block["ops"][row["op_index"]]==row["projected"],"original word operation map differs")
        block["ops"][row["op_index"]]=row["original"]
    require(inverse==initial,"complete original v9 function inverse differs")
    previous=copy.deepcopy(lowered);functions={f["name"]:f for f in previous["functions"]}
    for row in reversed(p["helper_comparison_changes"]):
        block=next(b for b in functions[row["function"]]["blocks"] if b["id"]==row["block"])
        index=row["projected_op_index"]
        require(block["ops"][index:index+3]==row["casts"]+[row["projected"]],"pure helper comparison inverse differs")
        block["ops"][index:index+3]=[row["original"]]
    # The caller passes the exact version directory. Never infer another input by a filename search.
    prior_folder=folder.parent.parent/"word64-projection-source-v4"/"input_schema"
    prior=inputs.read(prior_folder/"projected.hepta")
    require(pin(prior)==p["previous_helper_effect_profile_source"]
        and previous==assemble_program(prior).as_dict(),"complete prior helper profile inverse differs")
    return {"original_v9":pin(original),"projected_v8":pin(projected),"projection":pin(raw),
        "word_operation_mappings":len(p["operation_mapping"]),"comparison_casts":8,
        "whole_original_inverse_exact":True,"whole_previous_helper_inverse_exact":True,
        "direct_v9_native_frontend":False,"target_word_profile_native_cases_inherited":False}

def target_runner(support):
    original=inspect.getsource(support.Runner)
    old='            print("NATIVE_SCHEMA_CASE",label,code,flush=True)'
    new=old+'\n            return code, actual_out, actual_work'
    require(original.count(old)==1,"retained guarded runner return site differs")
    derived=original.replace(old,new,1)
    require(derived.replace(new,old,1)==original,"guarded runner inverse differs")
    scope=dict(vars(support));exec(compile(derived,"<input-target-runner>","exec"),scope)
    return scope["Runner"],{"original":pin(original.encode()),"derived":pin(derived.encode()),
        "only_change":"return already observed status and complete buffers after every original guard",
        "original_budgets":{"CPU_seconds":2,"alarm_seconds":3,"parent_wall_seconds":5,"cleanup_seconds":3}}

def fixtures():
    profile={"id":"test-profile","sha256":"a"*64}
    artifact={"id":"test-artifact","sha256":"b"*64,"uri":"hia://artifacts/test-artifact"}
    base={"catalog_sha256":CATALOG_SHA,"request_key":"native-input"}
    context={**base,"compiler_profile":profile,"target_profile":profile,"baseline_program":None,
        "workload":artifact,"objective":artifact,"budget":{"max_candidates":1,"max_model_tokens":0,
        "max_total_wall_ms":1,"max_native_wall_ms":1,"max_memory_bytes":"0","cost_policy":artifact}}
    return [
        {"section":"manifest"},
        {**base,"artifact_profile":profile,"source":{"kind":"utf8","text":""}},
        {"catalog_sha256":CATALOG_SHA,"artifact":artifact},context,
        {"catalog_sha256":CATALOG_SHA,"context":profile,"program":artifact,"view":"summary"},
        {**base,"context":profile,"change":{"kind":"import","format":"hia-asm.v1","source":artifact}},
        {**base,"context":profile,"candidate":artifact,"base_program":None,"validation_profile":profile,
         "subject":{"kind":"core"},"claims":["core_admission"]},
        {**base,"context":profile,"candidate":artifact,"backend_profile":profile,"output_kind":"object",
         "codegen":{"kind":"canonical","lowering_profile":profile},"verification_receipts":[]},
        {**base,"context":profile,"baseline_artifact":artifact,"candidate_artifact":artifact,
         "build_receipt":artifact,"verification_receipts":[artifact]},
        {**base,"context":profile,"target_slot":"service:primary","expected_current":{"generation":"0","epoch":"0"},
         "candidate_artifact":artifact,"evaluation_receipt":artifact,"verification_receipts":[artifact]},
        {**base,"context":profile,"target_slot":"service:primary","expected_current":{"generation":"0","epoch":"0"},
         "retained_generation":"0","reason":"explicit request"},
        {**base,"target_slot":"service:primary"}]

def cases():
    rows=[];valid=fixtures()
    def add(name,role,value,mode=1,raw=None):
        raw=wire(value) if raw is None else raw
        rows.append({"name":name,"role":role,"mode":mode,"raw":raw,"kind":"contract"})
    # Start with the real new public tool; failures preserve their exact first result.
    add("slot-valid-first",12,valid[11])
    for role,value in enumerate(valid,1):
        add("tool-"+str(role)+"-canonical",role,value,0)
        reverse=dict(reversed(list(value.items())))
        add("tool-"+str(role)+"-raw-order",role,value,1,
            json.dumps(reverse,ensure_ascii=False,indent=1).encode())
        for kind,bad in (("missing",{}),("bool",True),("array",[])):
            add("tool-"+str(role)+"-"+kind,role,bad)
    slot=valid[11]
    for field in ("catalog_sha256","request_key","target_slot"):
        bad=dict(slot);del bad[field];add("slot-missing-"+field,12,bad)
    for field in ("request_key","target_slot"):
        values=["A", "x"*192, "a/b:c.d_e-f", "", "x"*193, "_bad", "a\n", "汉", None, False, 9, [], {}]
        for index,value in enumerate(values):
            add("slot-"+field+"-"+str(index),12,{**slot,field:value})
    for index,value in enumerate(("0"*64,"A"*64,"a"*63,"a"*65,"g"*64,"a"*63+"\n",None,5)):
        add("slot-catalog-"+str(index),12,{**slot,"catalog_sha256":value})
    for index,key in enumerate(("host","owner","generation","lease_count","artifact","write","extra\"\n\x01","汉")):
        add("slot-forbidden-authority-"+str(index),12,{**slot,key:{"nested":[True,None,3.5]}})
    for index,value in enumerate((None,0,0.0,"text",[],False)):
        add("slot-root-kind-"+str(index),12,value)
    for index,value in enumerate((512,65536,511,65537,512.0,512.5,True,-0.0,(1<<64)-1,(1<<64),1e100)):
        add("describe-number-"+str(index),1,{**valid[0],"max_bytes":value})
    for index,token in enumerate((b"5.12e2",b"512.0000000000000001",b"-0",b"18446744073709551615")):
        add("describe-number-spelling-"+str(index),1,None,raw=b'{"section":"manifest","max_bytes":'+token+b'}')
    for index,value in enumerate(("0",str((1<<64)-1),str(1<<64),"01","-1","9"*21)):
        bad=copy.deepcopy(valid[9]);bad["expected_current"]["epoch"]=value
        add("adopt-u64-"+str(index),10,bad)
    for index,value in enumerate(([],["core_admission","core_admission"],["bogus"],["behavior_equivalence"],["encoding_check"],None)):
        add("verify-claims-"+str(index),7,{**valid[6],"claims":value})
    for index,value in enumerate(("", "雪🙂\n\t\"\\", "x"*65536, "x"*65537)):
        add("artifact-unicode-bound-"+str(index),2,{**valid[1],"source":{"kind":"utf8","text":value}})
    add("artifact-path",2,{**valid[1],"source":{"kind":"path","path":"/isolated/fixture",
         "expected_sha256":None,"max_bytes":8388608}})
    add("candidate-patch",6,{**valid[5],"change":{"kind":"patch","base_program":valid[5]["change"]["source"],
         "patch_schema":"hepta.hia.patch.v2","patch":valid[5]["change"]["source"]}})
    for index,depth in enumerate((16,100)):
        value=None
        for _ in range(depth):value=[value]
        add("slot-nested-rejection-"+str(index),12,{**slot,"extra":value})
    dup=[b'{"catalog_sha256":"bad","catalog_sha256":"'+CATALOG_SHA.encode()+b'","request_key":"x","target_slot":"s"}',
         b'{"catalog_sha256":"'+CATALOG_SHA.encode()+b'","catalog_sha256":"bad","request_key":"x","target_slot":"s"}',
         b'{"section":"wrong","section":"manifest"}',b'{"section":"manifest","section":"wrong"}']
    for index,raw in enumerate(dup):
        role=12 if index<2 else 1
        add("duplicate-raw-"+str(index),role,None,raw=raw)
        rows.append({"name":"duplicate-canonical-"+str(index),"role":role,"mode":0,
            "raw":raw,"kind":"malformed"})
    for index,raw in enumerate((b"",b"{",b"[1,]",b'{"x":NaN}',b"{} x",b'"\\uD800"',b"\xff",b"["*129+b"0"+b"]"*129)):
        rows.append({"name":"malformed-"+str(index),"role":12,"mode":1,"raw":raw,"kind":"malformed"})
    for name,options in (("output-zero",{"out_size":0}),("output-short",{"out_size":OUT_BYTES-1}),
            ("workspace-zero",{"work_size":0}),("workspace-word",{"work_size":8}),
            ("workspace-short",{"work_size":WORK_BYTES-1}),("catalog-pin",{"catalog":"0"*64}),
            ("role-zero",{"role":0}),("role-next",{"role":13}),("raw-selector",{"mode":2})):
        rows.append({"name":"preflight-"+name,"role":12,"mode":1,"raw":wire(slot),
            "kind":"preflight",**options})
    rows.append({"name":"preflight-source-over-bound","role":12,"mode":1,
        "raw":b" "*(8388609-len(wire(slot)))+wire(slot),"kind":"preflight"})
    require(len({r["name"] for r in rows})==len(rows),"case names collide")
    return rows

def oracle_expectations(inputs,folder,catalog,rows,tools,output):
    report_raw=inputs.read(folder/"REPORT.json");report=json.loads(report_raw)
    require(report["build_returncode"]==0 and report["source"]["sha256"]==RUST_SHA
        and report["catalog"]["sha256"]==CATALOG_SHA and report["original_semantics_modified"] is False
        and report["tests_only"] is True and report["deployed"] is False
        and set(report["unchanged_functions"])=={"parse_catalog_with_tools","validate_vocabulary",
            "matches_type","check_with_catalog","validate_input_with_catalog","valid_uri"},
        "original Rust oracle scope differs")
    executable=folder/"oracle.bin"
    require(pin(inputs.read(executable))==report["executable"]
        and pin(inputs.read(folder/"src/main.rs"))==report["generated"]
        and pin(inputs.read(folder/"Cargo.lock"))==report["cargo_lock"]
        and inputs.read(folder/"catalog.json")==catalog,"original Rust oracle custody differs")
    cases=[r for r in rows if r["kind"]=="contract"]
    packet=b"\n".join(wire({"tool":tools[r["role"]-1],"raw":r["raw"].decode()}) for r in cases)+b"\n"
    result=subprocess.run([str(executable),str(folder/"catalog.json")],input=packet,
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30)
    (output/"legacy-oracle-input.jsonl").write_bytes(packet)
    (output/"legacy-oracle-output.jsonl").write_bytes(result.stdout)
    (output/"legacy-oracle-stderr.txt").write_bytes(result.stderr)
    require(result.returncode==0 and result.stderr==b"","original Rust oracle failed")
    answers=[json.loads(line) for line in result.stdout.splitlines()]
    require(len(answers)==len(cases),"original Rust oracle answer count differs")
    for row,answer in zip(cases,answers,strict=True):
        require(set(answer)=={"accepted","diagnostic","error_json"},"contract fixture is not original Rust JSON")
        row["oracle"]=answer
    return {"report":pin(report_raw),"executable":report["executable"],"cases":len(cases),
        "stdin":pin(packet),"stdout":pin(result.stdout),"stderr":pin(result.stderr),
        "returncode":result.returncode,"only_used_for_test_expectations":True}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("runtime","compiler-root","chain","consumer","bridge","packer","projection","oracle","catalog","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    a=parser.parse_args()
    for name,value in vars(a).items():
        if name!="output":setattr(a,name,value.resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(mode=0o700,parents=True,exist_ok=False)
    require(sys.flags.isolated==1 and sys.dont_write_bytecode,"isolated interpreter without bytecode writes required")
    require(not any(k.startswith("HEPTA_HIA_") for k in os.environ),"ambient native selector refused")
    support_path=a.runtime/"authoring/public_hia_slot_status_v1/qualify_output_schema.py"
    support_raw=support_path.read_bytes();require(pin(support_raw)["sha256"]==SUPPORT_SHA,"qualified guard source differs")
    support=imported("_slot_input_guard_support",support_path)
    Runner,runner_proof=target_runner(support)
    report={"schema":"hepta.runtime.public-hia-slot-complete-input-native.v1","status":"HOLD",
        "cold_qualified":False,"direct_v9_native_frontend":False,"production_selector_changed":False,
        "ordinary_public_service_qualified":False,"full_service_transaction_composed":False,
        "source_native_bool_consumer_profile":True,"target_guard_source":pin(support_raw),"runner":runner_proof}
    started=time.monotonic();image=None;run=None
    try:
        image=InputImage(a,support);inputs=image.inputs
        report["image"]=image.proof
        inputs.read(Path(__file__).resolve());inputs.read(support_path)
        catalog=inputs.read(a.catalog);require(pin(catalog)["sha256"]==CATALOG_SHA,"complete catalog differs")
        tools=[r["name"] for r in json.loads(catalog)["tools"]]
        require(len(tools)==12 and tools[-1]=="hia_slot_status","complete public tool order differs")
        rows=cases();oracle=oracle_expectations(inputs,a.oracle,catalog,rows,tools,a.output)
        report.update(image=image.proof,oracle=oracle,planned_cases=len(rows))
        run=Runner(image,a.output/"cases")
        for row in rows:
            kind=row["kind"];expected=INVALID if kind!="contract" else (0 if row["oracle"]["accepted"] else len(row["oracle"]["error_json"].encode()))
            code,out,work=run.call(row["name"],row["raw"],expected,role=(row["mode"]<<32)|row["role"],
                out_size=row.get("out_size",OUT_BYTES),work_size=row.get("work_size",WORK_BYTES),
                catalog=row.get("catalog",CATALOG_SHA),unchanged=kind=="preflight",malformed=kind=="malformed")
            observation=run.rows[-1]
            observation.update(public_tool=tools[row["role"]-1] if 1<=row["role"]<=12 else None,
                raw_value_mode=row["mode"],case_kind=kind)
            if kind=="contract":
                observation["legacy_oracle"]=row["oracle"]
                if not row["oracle"]["accepted"]:
                    actual=out[:code];wanted=row["oracle"]["error_json"].encode()
                    observation["entire_error_JSON_bytes_equal"]=actual==wanted
                    observation["error_JSON"]=actual.decode("utf-8","replace")
                    require(actual==wanted,"complete original error bytes differ: "+row["name"])
                else:observation["accepted_by_original_and_HIA"]=True
        image.recheck_producers()
        report.update(status="PASS",complete_f0_executed=True,completed_native_calls=len(run.rows),
            accepted_contract_cases=sum(r["kind"]=="contract" and r["oracle"]["accepted"] for r in rows),
            rejected_contract_cases=sum(r["kind"]=="contract" and not r["oracle"]["accepted"] for r in rows),
            malformed_refusals=sum(r["kind"]=="malformed" for r in rows),
            preflight_no_partial_write_cases=sum(r["kind"]=="preflight" for r in rows),
            complete_diagnostic_bytes_compared=True,all_retained_producer_bytes_rechecked=True,
            retained_inputs=inputs.records())
    except BaseException as error:
        report["error"]={"type":type(error).__name__,"message":str(error),"traceback":traceback.format_exc()}
        raise
    finally:
        report["elapsed_seconds"]=time.monotonic()-started
        if run is not None:report["observations"]=run.rows;report["completed_native_calls"]=len(run.rows)
        (a.output/"REPORT.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
        if image is not None:image.close()
        print(json.dumps({k:v for k,v in report.items() if k not in ("observations","image","retained_inputs")},sort_keys=True),flush=True)
if __name__=="__main__":main()

