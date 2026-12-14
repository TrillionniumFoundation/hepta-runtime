#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare request/indexed owned stage 1 with original core refusals and resource boundaries."""
import argparse,gzip,hashlib,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
U=lambda b,i:struct.unpack_from("<Q",b,i*8)[0]
SOURCE=dict(bytes=387855,sha256="c27920162a07fa4a9cbf9fb25600af03d060016a6a3f7d093748f5b12032fab1")
IMAGE=dict(bytes=451856,sha256="93556e4ac8805e6b296b84bd41ff7223d2abfd8ee833198c196730d1f409b0bb")
SECOND=dict(bytes=464144,sha256="9588fe8913176b90647878f3cc93f101f677a1fa3dadb431298820939a36097b")
PROBE="03d6360adecde088d4bfb267bd9f98ba9c466dfc58c7b50cebf43803b9257b75"
SECOND_PROBE="6ee45e343b53bc97035f5a39da729c329c445ee3a518ffa580fbe4ee8f68aa99"
DEPS="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d"
FIXTURES=dict(bytes=118130,sha256="85d857149e6cd409f397b1890e2def0300aee2e8a3f188ed6db216aaf3bfd99b")
OLD_GATE=dict(bytes=160110,sha256="058e15e1f023e8f977a79fe958077f826562a2f0acd422ee5c736a004d266aaf")
ERRORS={16:"source-map offset exceeds selected collection",
17:"source-map query has more than 256 coincident mappings",
18:"source-map response exceeds 1 MiB; reduce the selected page"}
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","source","build","reference","request-reference","observer","output"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("hepta","source","build","reference","request_reference","observer"):
        setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        identity=PIN(raw);require(path not in captured or captured[path]==identity,"input drift")
        captured[path]=identity;return raw
    script=read(Path(__file__))
    raw=read(here/"HEPTA_LEDGER_INPUTS.json");require(PIN(raw)["sha256"]==DEPS,"official ledger manifest")
    deps=json.loads(raw);require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"official source closure")
    for n,r in deps["files"].items():
        path=(a.hepta/n).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path))==r["identity"],"official file "+n)
    source=read(a.source);require(PIN(source)==SOURCE,"source")
    build=json.loads(read(a.build));require(build["status"]=="PASS" and build["source"]==SOURCE and build["image"]==IMAGE
        and build["object_inventory"]["undefined_symbols"]==["calloc","free"],"closed indexed stage1 build")
    image=Path(build["image_path"]).resolve(strict=True)
    require(PIN(read(image))==IMAGE and PIN(read(a.observer))["sha256"]==PROBE,"owned stage1 identity")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    rows=[]
    def native(directory,incoming,capacity,workspace):
        directory.mkdir();(directory/"input.bin").write_bytes(incoming)
        artifact=image;artifact_pin=IMAGE
        observer=a.observer;observer_pin=PROBE
        request=dict(format="linked-x86-64-owned-application-v1",source=str(directory/"input.bin"),
            source_sha256=PIN(incoming)["sha256"],image=str(artifact),image_sha256=artifact_pin["sha256"],
            capacity=capacity,workspace_size=workspace,output=str(directory/"output.bin"),workspace=str(directory/"workspace.bin"))
        (directory/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(observer),str(directory/"request.json")],capture_output=True,timeout=30)
        (directory/"stdout.log").write_bytes(child.stdout);(directory/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("owned observer",directory.name,child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout);out=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
        require(receipt["status"]=="returned" and receipt["abi_status"]==0 and receipt["core_u32"]==receipt["result_u64"]
            and 0<=receipt["core_u32"]<=0xffffffff,"owned ABI")
        require(receipt["runner_sha256"]==observer_pin and receipt["artifact_sha256"]==artifact_pin["sha256"]
            and receipt["input_sha256"]==PIN(incoming)["sha256"] and receipt["output_sha256"]==PIN(out)["sha256"]
            and receipt["workspace_sha256"]==PIN(work)["sha256"],"observation identities")
        require(len(out)==capacity and len(work)==workspace and receipt["source_unchanged"]
            and receipt["readonly_source"] and receipt["inaccessible_buffer_boundary_pages"] and receipt["sealed_elf_bytes"]
            and receipt["forbidden_compiler_modules_loaded"]==[] and not receipt["compiler_qualification_granted"]
            and not receipt["production_loader_admitted"],"observer scope")
        return receipt,out,work,PIN(child.stdout)

    manifest_raw=read(a.reference/"MANIFEST.json");manifest=json.loads(manifest_raw)
    require(PIN(manifest_raw)==dict(bytes=687576,sha256="f5ea218bf7e014350ff017a2bbfa0c6a2f35810ef43cc2c9c3ceba8380f74053"),"exact archive-bound fixture manifest")
    require(manifest["fixture_count"]==438 and len(manifest["rows"])==438
        and manifest["source_manifest"]==dict(bytes=6644,sha256="194211b6ad9fe6d2d813f8415bfbdcc959bb413e33313dd335dbe0bfd469caf6")
        and manifest["new_native_calls"]==manifest["new_rust_calls"]==0,"bound original core fixtures")
    original_raw=read(a.reference/"ORIGINAL_QUALIFICATION.json")
    require(PIN(original_raw)==dict(bytes=594641,sha256="c01d062eae0630fcfe14be6a837b5d5b3a24df93053b4c9d866e77afd613b6d8"),"original core qualification")
    original_qualification=json.loads(original_raw)
    old_rows={r["case"]:r for r in original_qualification["observations"] if r.get("original_request") is not None}
    require(len(old_rows)==438,"original core semantic scope")
    trace_raw=read(a.reference/"original-rust.jsonl.gz")
    require(PIN(trace_raw)==manifest["original_rust_trace"]==dict(bytes=587060,sha256="c9cb544a7ebd9ccc3b14a81e1a73ca40a8d62c0b6e8dc26e39b460acb461ad94"),"original raw Rust trace")
    original=[]
    for number,line in enumerate(gzip.decompress(trace_raw).splitlines()):
        record=json.loads(line);require(record["index"]==number,"original trace sequence")
        request=json.loads(record["request"]);response=json.loads(record["response"])
        require(request["op"]=="indexed" and isinstance(request["text"],str),"original trace request")
        original.append(dict(text=PIN(request["text"].encode()),ok=response["ok"],stage=response["stage"],
            error=response.get("error"),request=PIN(record["request"].encode()),response=PIN(record["response"].encode())))
    require(len(original)==439,"438 semantic calls plus one original capacity calibration")
    request_manifest_raw=read(a.request_reference/"MANIFEST.json")
    require(PIN(request_manifest_raw)==dict(bytes=46362,sha256="16911bf82f4acf239d2030d8f3b8377175ea8dfaac0008a629a6e8fb6e2856e0"),"original request-negative manifest")
    request_manifest=json.loads(request_manifest_raw)
    request_original_raw=read(a.request_reference/"request-original-results.json")
    require(PIN(request_original_raw)["sha256"]=="69175b9fe02003a4f9a1cfeafaeb676e94fae4806901eea794423a2dd499d8b2","original request outcomes")
    request_original=json.loads(request_original_raw)
    request_cases=[]
    for record in request_manifest["rows"]:
        if record["kind"]!="request":continue
        directory=(a.request_reference/record["path"]).resolve(strict=True)
        require(directory.is_relative_to(a.request_reference),"request fixture containment")
        incoming=read(directory/"input.bin");require(PIN(incoming)==record["input"],"request fixture bytes")
        receipt_raw=read(directory/"component-receipt.json");require(PIN(receipt_raw)==record["files"]["component-receipt.json"],"original request receipt")
        receipt=json.loads(receipt_raw);code=receipt["core_u32"];prior=request_original[record["metadata"]["original_reference_index"]]
        require(not prior["ok"] and prior["error"]==record["metadata"]["original_error"] and 16<=code<=22,"original request refusal")
        request_cases.append(dict(label=record["label"],input=incoming,code=code,original=record["metadata"],receipt=PIN(receipt_raw)))
    require(len(request_cases)==12 and any(r["code"]==16 and r["original"]["original_error"]=="source map exceeds 8 MiB" for r in request_cases),"request size precedence observation")
    NONE=(1<<64)-1
    def diagnostic(phase,code,position=NONE,field=NONE,item=NONE):
        return b"HSPERR01"+Q(phase,code,position,field,item,0,0)
    def vm_call(incoming,capacity,workspace,fail_at=None):
        owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*workspace))]
        machine=_Machine(program,10000000,128<<20,fail_at,128)
        budget=False;code=None
        try:values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
        except HIAProgramBudgetExceeded as error:
            require(fail_at is None and error.code=="steps","only recorded original step limit")
            budget=True;ledger=machine.report("f0","budget_exceeded",error=error,external_roots=tuple(owners))
        else:
            require(bytes(owners[0].data)==incoming and not machine.owners and not machine.chains
                and machine.loans_started==machine.loans_ended,"VM complete return resource cleanup")
            code=values[0];ledger=machine.report("f0","returned",values=values,external_roots=tuple(owners))
        return code,bytes(owners[1].data),bytes(owners[2].data),ledger,budget
    def execute(label,incoming,capacity,workspace,expected_code,expected_diagnostic,run_vm,expected_packet=None,smix=None):
        directory=a.output/("%04d"%len(rows));directory.mkdir()
        receipt,out,work,receipt_pin=native(directory/"native",incoming,capacity,workspace)
        require(receipt["core_u32"]==expected_code,("original outcome",label,receipt["core_u32"],expected_code))
        if expected_code:
            require(out==b"\xa5"*capacity,("caller output atomicity",label))
        else:
            require(out[:8]==b"HSIX0001" and [U(out,i) for i in (1,3,7,8,9,10)]==[1,1,0,256,192,448]
                and out[96:256]==bytes(160),"HSIX invariant")
            extent=U(out,2);require(448<=extent<=capacity and U(out,11)==extent-448,"HSIX exact length")
            require(out[extent:]==b"\xa5"*(capacity-extent),"caller output suffix")
            require([U(out,i) for i in (4,5,6)]==[U(incoming,i) for i in (9,10,11)],"position transport")
            require(out[256:264]==b"HSRO0001" and U(out,33)==U(out,34)==1,"actual request-result prefix")
            if smix is not None:require(out[448:extent]==smix,("actual original native SMIX bytes",label))
            if expected_packet is not None:require(out[:extent]==expected_packet,"exact success packet")
        if workspace<256:require(work==b"\x5a"*workspace,"short workspace unchanged")
        else:
            require(work[256:]==b"\x5a"*(workspace-256),"workspace suffix")
            if expected_diagnostic is not None:require(work[:64]==expected_diagnostic,("original component diagnostics",label))
        ledger=None;budget=False;complete=False
        if run_vm:
            vm_code,vm_out,vm_work,ledger,budget=vm_call(incoming,capacity,workspace)
            if not budget:
                require(vm_code==receipt["core_u32"] and vm_out==out and vm_work==work,("complete native VM",label));complete=True
            else:
                (directory/"budget-output.bin").write_bytes(vm_out);(directory/"budget-workspace.bin").write_bytes(vm_work)
            (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        row=dict(label=label,input=PIN(incoming),output=PIN(out),workspace=PIN(work),native_receipt=receipt_pin,
            code=receipt["core_u32"],diagnostic=work[:64].hex(),native_elapsed_ns=receipt["native_elapsed_ns"],
            vm_attempted=run_vm,vm_complete_buffers=complete,vm_budget_exceeded=budget,original_vm_ledger_checked=run_vm,vm=ledger)
        rows.append(row)
        if len(rows)%20==0:print(json.dumps({"completed":len(rows),"label":label,"vm":complete,"budget":budget}),flush=True)
        return out,work,row
    minimal=None;preemptions=0;domain_codes=set();json_codes=set()
    for record in manifest["rows"]:
        label=record["label"];old=old_rows[label];directory=(a.reference/record["path"]).resolve(strict=True)
        require(directory.is_relative_to(a.reference),"core fixture containment")
        for k in ("original_request","original_ok","original_stage","original_error"):
            require(record[k]==old[k],"original metadata "+k)
        incoming=read(directory/"input.bin");require(PIN(incoming)==record["input"],"incoming transport bytes")
        raw=read(directory/"component-input.bin");component=read(directory/"component-output.bin")
        receipt_raw=read(directory/"component-native.stdout")
        require(PIN(raw)==old["input"] and PIN(component)==old["output"] and PIN(receipt_raw)==old["native_receipt"],"actual archived native references")
        require(incoming[:8]==b"HSRQ0001" and len(incoming)==128+U(incoming,3)
            and incoming[128:]==raw[64:] and [U(incoming,i) for i in range(1,16)]==[1,1,len(raw)-64,0,0,64]+[0]*9,"raw JSON framing only")
        prior=original[record["original_request"]]
        require(prior["text"]==PIN(raw[64:]) and prior["ok"]==record["original_ok"]
            and prior["stage"]==record["original_stage"] and prior["error"]==record["original_error"],"original Rust trace linkage")
        native_original=json.loads(receipt_raw);extent=old["core_u32"]
        require(native_original["core_u32"]==extent and native_original["output_sha256"]==PIN(component)["sha256"]
            and native_original["artifact_sha256"]=="a36af52afb92c3d07d10aabd3405dff4156d7b7f2663f76f37f3af94127fcab7"
            and component[:8]==b"SMIXOUT1" and 256<=extent<=len(component),"original native SMIX")
        stage=U(component,1);preempt=U(incoming,3)>8388608
        require(preempt==record["request_size_preempts_decoder"],"request-size precedence classification")
        if preempt:
            require(stage==2 and U(component,2)==70 and prior["error"]=="source map exceeds 8 MiB","original request/SMIX size precedence")
            phase=1;code=16;position=field=item=NONE;capacity=1055;expected=diagnostic(phase,code);preemptions+=1
        elif stage:
            require(stage in (1,2) and not prior["ok"] and extent==256,"original component refusal")
            phase=stage+1;code=U(component,2);position=U(component,3);field=U(component,4);item=U(component,5)
            capacity=1055;expected=diagnostic(phase,code,position,field,item)
            (json_codes if stage==1 else domain_codes).add(code)
        else:
            require(prior["ok"],"original successful map");phase=code=0;capacity=448+extent+31;expected=None
        run_vm=old["vm_complete_buffers_compared"]
        out,work,row=execute(label,incoming,capacity,264,(phase<<16)|(code&65535),expected,run_vm,
            smix=None if phase else component[:extent])
        row.update(kind="core",original_request=record["original_request"],original_trace=prior,
            original_component_input=old["input"],original_component_output=old["output"],original_component_receipt=old["native_receipt"],
            original_component_extent=extent,request_size_preempts_decoder=preempt,
            component_payload_equal=not phase,component_diagnostic_forwarded=bool(stage and not preempt))
        if minimal is None and phase==0 and extent==256 and len(incoming)<256:
            minimal=(incoming,out[:704],work)
    require(minimal is not None and len(rows)==438,"semantic corpus and minimal baseline")
    for case in request_cases:
        out,work,row=execute("request-"+case["label"],case["input"],1055,264,(1<<16)|case["code"],
            diagnostic(1,case["code"]),len(case["input"])<=65536)
        row.update(kind="request",original_reference=case["original"],retained_component_receipt=case["receipt"])
    base,packet,base_work=minimal
    def changed(word,value):
        raw=bytearray(base);raw[word*8:word*8+8]=Q(value);return bytes(raw)
    controls=[]
    def add(label,data,phase,code,capacity=1055,workspace=264,expected=None):
        controls.append(dict(label="private-"+label,input=data,code=(phase<<16)|code if phase else code,
            diagnostic=None if workspace<256 or expected is not None else diagnostic(phase,code),
            capacity=capacity,workspace=workspace,expected=expected))
    add("empty",b"",14,2);add("short-header",base[:127],14,2);add("mode-zero",changed(2,0),14,3)
    add("version",changed(1,2),1,225);add("magic",b"\0"+base[1:],1,225)
    add("truncated",base[:-1],1,225);add("trailer",base+b"\0",1,225);add("reserved",changed(12,1),1,225)
    for size in (0,1,255):add("workspace-"+str(size),base,0,917505,workspace=size)
    for size in (0,703):add("output-"+str(size),base,14,9,capacity=size)
    add("exact-success-capacities",base,0,0,capacity=704,workspace=256,expected=packet)
    for case in controls:
        out,work,row=execute(case["label"],case["input"],case["capacity"],case["workspace"],case["code"],
            case["diagnostic"],True,expected_packet=case["expected"])
        row["kind"]="private"
    require(len(rows)==464 and len(controls)==14 and preemptions==1,"438 core, 12 original request, 14 private controls")
    require(domain_codes==set(original_qualification["domain_error_codes"])-{70},"all reachable original domain codes")
    code,out,work,baseline,budget=vm_call(base,735,264)
    require(not budget and code==0 and out==packet+b"\xa5"*31 and work==base_work
        and baseline["resources"]["allocation_attempts"]==6,"three owned scopes allocation baseline")
    (a.output/"allocation-baseline.VM.json").write_text(json.dumps(baseline,sort_keys=True,indent=2)+"\n")
    local_ordinals=[1,2,1,2,3,1];faults=[]
    for fail_at,ordinal in enumerate(local_ordinals,1):
        code,out,work,ledger,budget=vm_call(base,735,264,fail_at)
        require(not budget and code==(15<<16)|1 and out==b"\xa5"*735 and work[256:]==b"\x5a"*8
            and work[:64]==diagnostic(15,1,field=ordinal),"allocation refusal and complete atomicity")
        resources=ledger["resources"]
        require(resources["allocation_attempts"]==fail_at and resources["allocations"]==resources["frees"]==fail_at-1
            and resources["live_owners"]==resources["live_local_loans"]==0,"original VM allocation-failure cleanup")
        directory=a.output/("allocation-fail-%02d"%fail_at);directory.mkdir()
        (directory/"output.bin").write_bytes(out);(directory/"workspace.bin").write_bytes(work)
        (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        faults.append(dict(fail_at=fail_at,local_ordinal=ordinal,code=code,output=PIN(out),workspace=PIN(work),vm=ledger,native_fault_injection=False))
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));pin=PIN(read(path))
                require(name in deps["files"] and pin==deps["files"][name]["identity"],"undeclared official module");loaded[name]=pin
    for path,pin in captured.items():require(PIN(path.read_bytes())==pin,"terminal input drift")
    result=dict(schema="hepta.runtime.source-map-stage1-indexed.core-refusals.v1",status="PASS",source=SOURCE,image=IMAGE,
        qualifier=PIN(script),reference_manifest=PIN(manifest_raw),request_reference_manifest=PIN(request_manifest_raw),
        dependency_manifest=PIN(read(here/"HEPTA_LEDGER_INPUTS.json")),hepta_loaded_inputs=loaded,
        native_calls=len(rows),core_semantic_cases=438,original_request_refusal_cases=12,private_controls=14,
        full_native_vm=sum(r["vm_complete_buffers"] for r in rows),vm_budget_exceeded=sum(r["vm_budget_exceeded"] for r in rows),
        vm_not_attempted=sum(not r["vm_attempted"] for r in rows),
        original_vm_ledger_checks=sum(r["original_vm_ledger_checked"] for r in rows)+7,
        vm_allocation_failure_cases=6,vm_allocation_baseline_cases=1,native_allocation_fault_injection_performed=False,
        vm_steps_limit=10000000,vm_heap_limit=128<<20,budgets_overridden=False,
        original_rust_calls=0,standalone_native_component_calls=0,retained_rust_semantic_references=450,
        forwarded_domain_codes=sorted(domain_codes),forwarded_json_codes=sorted(json_codes),request_size_preemptions=preemptions,
        rows=rows,allocation_failure_rows=faults,allocation_baseline=baseline,
        terminal_inputs_rechecked=True,host_generated_semantic_rows_or_hashes=False,
        production_qualified=False,public_route_registered=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","full_native_vm","vm_budget_exceeded","vm_not_attempted","original_vm_ledger_checks")}),flush=True)
if __name__=="__main__":main()
