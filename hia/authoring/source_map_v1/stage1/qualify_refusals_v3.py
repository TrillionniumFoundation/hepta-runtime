#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check phase diagnostics, output atomicity, and original VM allocation failures."""
import argparse,hashlib,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda *v:struct.pack("<"+"Q"*len(v),*v)
U=lambda b,i:struct.unpack_from("<Q",b,i*8)[0]
NONE=(1<<64)-1
SOURCE={"bytes":410010,"sha256":"9d662cd3c4783cf2a3a252b24c831453c87e535df1a761875a7e00c4ab2b3886"}
IMAGE={"bytes":496912,"sha256":"6241bf3249c2e75138ae0664f45d695fde840371d35d3bcc423c8918ddf58fe6"}
PROBE="03d6360adecde088d4bfb267bd9f98ba9c466dfc58c7b50cebf43803b9257b75"
DEPS="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d"
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","source","build","reference","pipeline-reference","observer","output"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("hepta","source","build","reference","pipeline_reference","observer"):
        setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(p):
        p=Path(p).resolve(strict=True);b=p.read_bytes()
        require(p not in captured or captured[p]==b,"input drift")
        captured[p]=b;return b
    script=read(Path(__file__));depraw=read(here/"HEPTA_LEDGER_INPUTS.json")
    require(PIN(depraw)["sha256"]==DEPS,"dependency manifest")
    deps=json.loads(depraw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"official dependency closure")
    for n,r in deps["files"].items():
        path=(a.hepta/n).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path))==r["identity"],"official file "+n)
    source=read(a.source);require(PIN(source)==SOURCE,"source")
    build=json.loads(read(a.build));require(build["status"]=="PASS" and build["source"]==SOURCE and build["image"]==IMAGE,"build")
    image=Path(build["image_path"]).resolve(strict=True)
    require(PIN(read(image))==IMAGE and PIN(read(a.observer))["sha256"]==PROBE,"image/observer")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    manifest_raw=read(a.reference/"MANIFEST.json")
    require(PIN(manifest_raw)=={"bytes":46362,"sha256":"16911bf82f4acf239d2030d8f3b8377175ea8dfaac0008a629a6e8fb6e2856e0"},"frozen refusal fixture manifest")
    manifest=json.loads(manifest_raw)
    require(manifest["fixture_count"]==49 and len(manifest["rows"])==49,"49 retained semantic cases")
    original=json.loads(read(a.reference/"request-original-results.json"))
    require(PIN(read(a.reference/"request-original-results.json"))["sha256"]=="69175b9fe02003a4f9a1cfeafaeb676e94fae4806901eea794423a2dd499d8b2","original request responses")
    cases=[]
    for record in manifest["rows"]:
        directory=(a.reference/record["path"]).resolve(strict=True)
        require(directory.is_relative_to(a.reference),"fixture path")
        data=read(directory/"input.bin");require(PIN(data)==record["input"],"fixture input")
        files={}
        for name,pin in record["files"].items():
            raw=read(directory/name);require(PIN(raw)==pin,"retained component bytes");files[name]=raw
        kind=record["kind"];position=field=item=NONE
        if kind=="request":
            observed=json.loads(files["component-receipt.json"]);phase=1;code=observed["core_u32"]
            old=original[record["metadata"]["original_reference_index"]]
            require(not old["ok"] and old["error"]==record["metadata"]["original_error"] and 16<=code<=22,"request original refusal")
        elif kind=="admission":
            component=files["component-output.bin"];stage=U(component,1)
            require(component[:8]==b"SMADOUT1" and stage in (1,2,3),"admission frame")
            if stage==3:phase=4;code=1
            else:phase=stage+1;code=U(component,2);position=U(component,3);field=U(component,4);item=U(component,5)
        else:
            require(kind=="mappings","component kind")
            component=files["component-output.bin"]
            require(component[:8]==b"SMAPOUT1" and U(component,1)>0,"mapping frame")
            phase=5;code=U(component,1);position=U(component,3)
        diagnostic=b"HSPERR01"+Q(phase,code,position,field,item,0,0)
        cases.append(dict(label=record["label"],input=data,code=(phase<<16)|(code&65535),
            diagnostic=diagnostic,capacity=1024,workspace=264,kind=kind,
            metadata=record["metadata"],retained_component=record["files"]))

    base=read(a.pipeline_reference/"upstream/base/minimal/request/input.bin")
    require(PIN(base)["sha256"]=="94976a2250e67cedd8e0f894683b761cdc0ad9ed48194cb8152b1e0b893b51aa","minimal request")
    packet=read(a.pipeline_reference/"fixtures/base/minimal/report-input.bin")
    require(PIN(packet)["sha256"]=="98fcc2771b31e8c55266752bfe02661a4ad2124a9b6c031c308edc1b3695a577","minimal native packet")
    def changed(word,value):
        raw=bytearray(base);raw[word*8:word*8+8]=Q(value);return bytes(raw)
    def private(label,data,phase,code,capacity=1024,workspace=264,expected=None):
        cases.append(dict(label="private-"+label,input=data,code=(phase<<16)|code if phase else code,
            diagnostic=None if workspace<256 or expected is not None else b"HSPERR01"+Q(phase,code,NONE,NONE,NONE,0,0),
            capacity=capacity,workspace=workspace,kind="private",metadata={},retained_component={},expected=expected))
    private("empty",b"",14,2)
    private("short-header",base[:127],14,2)
    private("mode-zero",changed(2,0),14,3)
    private("version",changed(1,2),1,225)
    private("magic",b"\0"+base[1:],1,225)
    private("truncated",base[:-1],1,225)
    private("trailer",base+b"\0",1,225)
    private("reserved",changed(12,1),1,225)
    for size in (0,1,255):private("workspace-"+str(size),base,0,917505,workspace=size)
    for size in (0,671):private("output-"+str(size),base,14,14,capacity=size)
    private("exact-success-capacities",base,0,0,capacity=672,workspace=256,expected=packet)
    observations=[]
    def vm_call(data,capacity,workspace,fail_at=None):
        owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*workspace))]
        machine=_Machine(program,10000000,128<<20,fail_at,128)
        values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
        require(bytes(owners[0].data)==data,"VM input unchanged")
        require(not machine.owners and not machine.chains and machine.loans_started==machine.loans_ended,"VM resources escaped")
        report=machine.report("f0","returned",values=values,external_roots=tuple(owners))
        return values[0],bytes(owners[1].data),bytes(owners[2].data),report
    for index,case in enumerate(cases):
        label=case["label"];data=case["input"];capacity=case["capacity"];workspace=case["workspace"]
        expected=case.get("expected")
        if expected is None:expected=b"\xa5"*capacity
        run_vm=len(data)<=65536;ledger=None;code=case["code"]
        if run_vm:
            code,vm_out,vm_work,ledger=vm_call(data,capacity,workspace)
            require(code==case["code"] and vm_out==expected,("VM outcome",label,code,case["code"]))
        directory=a.output/("%03d"%index);directory.mkdir()
        (directory/"input.bin").write_bytes(data)
        if run_vm:(directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        request=dict(format="linked-x86-64-owned-application-v1",source=str(directory/"input.bin"),source_sha256=PIN(data)["sha256"],
            image=str(image),image_sha256=IMAGE["sha256"],capacity=capacity,workspace_size=workspace,
            output=str(directory/"output.bin"),workspace=str(directory/"workspace.bin"))
        (directory/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(a.observer),str(directory/"request.json")],capture_output=True,timeout=30)
        (directory/"stdout.log").write_bytes(child.stdout);(directory/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("native observer",label,child.returncode,child.stderr.decode(errors="replace")))
        native=json.loads(child.stdout);out=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
        require(native["abi_status"]==0 and native["core_u32"]==native["result_u64"]==code,"native code")
        require(out==expected,"native output atomicity or exact success bytes")
        if run_vm:require(out==vm_out and work==vm_work,"complete native/VM buffers")
        if workspace<256:require(work==b"\x5a"*workspace,"short workspace atomicity")
        else:
            require(work[256:]==b"\x5a"*(workspace-256),"workspace suffix")
            if case["diagnostic"] is not None:require(work[:64]==case["diagnostic"],("original diagnostic forwarding",label,work[:64].hex(),case["diagnostic"].hex()))
        require(native["source_unchanged"] and native["readonly_source"] and native["sealed_elf_bytes"]
                and native["inaccessible_buffer_boundary_pages"] and native["forbidden_compiler_modules_loaded"]==[]
                and not native["compiler_qualification_granted"] and not native["production_loader_admitted"],"observer scope")
        require(native["input_sha256"]==PIN(data)["sha256"] and native["artifact_sha256"]==IMAGE["sha256"]
                and native["runner_sha256"]==PROBE and native["output_sha256"]==PIN(out)["sha256"]
                and native["workspace_sha256"]==PIN(work)["sha256"],"native identities")
        observations.append(dict(label=label,kind=case["kind"],input=PIN(data),code=code,diagnostic_hex=work[:64].hex(),
            output=PIN(out),workspace=PIN(work),receipt=PIN(child.stdout),native_ns=native["native_elapsed_ns"],
            vm=ledger,complete_buffers_equal=run_vm,independent_vm=run_vm,output_unchanged=code!=0,retained_component=case["retained_component"],
            metadata=case["metadata"]))
        if (index+1)%10==0:print(json.dumps({"completed_native_refusal_controls":index+1}),flush=True)

    require(len(observations)==63,"49 original observations plus 14 private controls")
    mapping_positions=[U(bytes.fromhex(r["diagnostic_hex"]),3) for r in observations if r["kind"]=="mappings"]
    require(any(x>0 and x!=NONE for x in mapping_positions),"nonzero original SMAP offsets actually forwarded")
    mapped=read(a.pipeline_reference/"upstream/base/mapped-page/request/input.bin")
    require(PIN(mapped)["sha256"]=="528b9f42e48248758a3fee97114544aafd71e70dd8ae605f6a86327a779f0519","mapped request identity")
    base_code,base_out,base_work,baseline=vm_call(mapped,8192,264)
    require(base_code==0 and baseline["resources"]["allocation_attempts"]==20,"all six owned scopes baseline")
    (a.output/"allocation-baseline.VM.json").write_text(json.dumps(baseline,sort_keys=True,indent=2)+"\n")
    allocation_rows=[]
    # The absent-query branch has lexical allocation site 1 (size zero).
    local_ordinals=[1,2,1,2,3,1,2,3,4,5,2,3,4,1,1,2,3,4,5,6]
    for fail_at in range(1,baseline["resources"]["allocation_attempts"]+1):
        code,out,work,ledger=vm_call(mapped,8192,264,fail_at)
        require(code==(15<<16)|1 and out==b"\xa5"*8192 and work[256:]==b"\x5a"*8,"allocation refusal atomicity")
        require(work[:64]==b"HSPERR01"+Q(15,1,NONE,local_ordinals[fail_at-1],NONE,0,0),"exact local allocation diagnostic")
        require(ledger["resources"]["allocation_attempts"]==fail_at and ledger["resources"]["allocations"]==fail_at-1
                and ledger["resources"]["frees"]==fail_at-1 and ledger["resources"]["live_owners"]==0
                and ledger["resources"]["live_local_loans"]==0,"injected failure cleanup")
        row=dict(fail_at=fail_at,code=code,output=PIN(out),workspace=PIN(work),vm=ledger,native_fault_injection=False)
        allocation_rows.append(row)
        directory=a.output/("allocation-fail-%02d"%fail_at);directory.mkdir()
        (directory/"output.bin").write_bytes(out);(directory/"workspace.bin").write_bytes(work)
        (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));identity=PIN(read(path))
                require(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared official module")
                loaded[name]=identity
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift")
    result=dict(schema="hepta.runtime.source-map-stage1.refusal-qualification.v1",status="PASS",source=SOURCE,image=IMAGE,
        qualifier=PIN(script),fixture_manifest=PIN(manifest_raw),ledger_manifest=PIN(depraw),hepta_loaded_inputs=loaded,
        native_calls=len(observations),complete_native_vm=sum(r["independent_vm"] for r in observations),
        full_vm_not_attempted=sum(not r["independent_vm"] for r in observations),vm_allocation_failure_cases=len(allocation_rows),
        vm_allocation_baseline_cases=1,original_vm_ledger_checks=sum(r["independent_vm"] for r in observations)+1+len(allocation_rows),
        original_rust_calls=0,retained_original_rust_references=49,retained_native_component_references=49,
        private_boundary_controls=14,native_allocation_fault_injection_performed=False,original_budgets_overridden=False,
        nonzero_mapping_offsets_from_actual_component_bytes=mapping_positions,observations=observations,
        allocation_failure_rows=allocation_rows,allocation_baseline=baseline,terminal_inputs_rechecked=True,
        host_generated_semantic_rows_or_hashes=False,production_qualified=False,public_route_registered=False,
        whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","vm_allocation_failure_cases","original_vm_ledger_checks")}),flush=True)
if __name__=="__main__":main()
