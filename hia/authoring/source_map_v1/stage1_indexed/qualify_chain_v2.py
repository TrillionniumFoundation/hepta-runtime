#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare both owned HIA stages with retained HIA frames and original Rust JSON."""
import argparse,hashlib,json,struct,subprocess,sys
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
    for n in ("hepta","source","build","fixtures","second-reference","second-image","second-observer","observer","output"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("hepta","source","build","fixtures","second_reference","second_image","second_observer","observer"):
        setattr(a,n,getattr(a,n).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input drift")
        captured[path]=raw;return raw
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
    require(PIN(read(a.second_image))==SECOND and PIN(read(a.second_observer))["sha256"]==SECOND_PROBE,"owned stage2 identity")
    fraw=read(a.fixtures/"RESULT.json");oldraw=read(a.second_reference/"RESULT.json")
    require(PIN(fraw)==FIXTURES and PIN(oldraw)==OLD_GATE,"retained native reference manifests")
    fixtures=json.loads(fraw);old=json.loads(oldraw)
    require(len(fixtures["fixtures"])==40 and len(old["rows"])==150 and old["image"]==SECOND,"retained scope")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    rows=[]
    def native(directory,incoming,capacity,workspace,second=False):
        directory.mkdir();(directory/"input.bin").write_bytes(incoming)
        artifact=a.second_image if second else image;artifact_pin=SECOND if second else IMAGE
        observer=a.second_observer if second else a.observer;observer_pin=SECOND_PROBE if second else PROBE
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
    for number,fixture in enumerate(fixtures["fixtures"]):
        label=fixture["label"];reference=old["rows"][number]
        require(reference["label"]==label and reference["original_reference"],"matching retained row")
        directory=a.output/("%04d-%s"%(number,label));directory.mkdir()
        olddir=a.second_reference/("%04d"%number)
        gold=read(olddir/"input.bin");require(PIN(gold)==reference["input"],"retained HSIX bytes")
        require(gold[:8]==b"HSIX0001" and [U(gold,i) for i in (1,2,3,7,8,9,10)]==[1,len(gold),1,0,256,192,448]
            and U(gold,11)==len(gold)-448 and gold[96:256]==bytes(160),"HSIX envelope")
        def component(which):
            case=fixture["native_indexed_case"] if which=="indexed" else label
            found=[r for r in fixtures["native_calls"] if r["label"]==which and r["directory"]==case+"/"+which]
            require(len(found)==1,"one retained "+which)
            row=found[0];base=a.fixtures/row["directory"]
            incoming=read(base/"input.bin");out=read(base/"output.bin");receipt=read(base/"stdout.log")
            require(PIN(incoming)==row["input"] and PIN(out)==row["output"] and PIN(receipt)==row["native_receipt"],"retained upstream bytes")
            return incoming,out,row
        incoming,request_output,request_row=component("request")
        indexed_input,indexed_output,indexed_row=component("indexed")
        require(request_row["result"]==0 and request_row["extent"]==192 and request_output[:192]==gold[256:448],"actual request payload")
        require(indexed_row["result"]==indexed_row["extent"]==U(gold,11)
            and indexed_output[:indexed_row["extent"]]==gold[448:],"actual SMIX payload")
        require(incoming[:8]==b"HSRQ0001" and U(incoming,2)==1
            and incoming[128+U(incoming,8):]==indexed_input[64:]
            and [U(gold,i) for i in (4,5,6)]==[U(incoming,i) for i in (9,10,11)],"raw map/position transport")
        capacity=len(gold)+31
        receipt,out,work,receipt_pin=native(directory/"stage1",incoming,capacity,264)
        require(receipt["core_u32"]==0 and out==gold+b"\xa5"*31 and work[256:]==b"\x5a"*8,("complete HSIX",label))
        packet=out[:U(out,2)]
        complete=False;budget=False;ledger=None
        attempted=len(incoming)<=65536 and len(packet)<=65536
        if attempted:
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*264))]
            machine=_Machine(program,10000000,128<<20,None,128)
            try:values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
            except HIAProgramBudgetExceeded as error:
                require(error.code=="steps","only explicitly recorded step limit")
                budget=True;ledger=machine.report("f0","budget_exceeded",error=error,external_roots=tuple(owners))
            else:
                require(values==[0] and bytes(owners[0].data)==incoming and bytes(owners[1].data)==out
                    and bytes(owners[2].data)==work,("complete original VM buffers",label))
                require(not machine.owners and not machine.chains and machine.loans_started==machine.loans_ended,"owned cleanup")
                ledger=machine.report("f0","returned",values=values,external_roots=tuple(owners));complete=True
            (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        second_receipt,second_out,second_work,second_pin=native(directory/"stage2",packet,reference["output"]["bytes"],256,True)
        old_out=read(olddir/"output.bin");old_work=read(olddir/"workspace.bin")
        require(PIN(old_out)==reference["output"] and PIN(old_work)==reference["workspace"],"retained complete stage2 buffers")
        require(second_receipt["core_u32"]==reference["code"] and second_out==old_out and second_work==old_work,("complete second image",label))
        original=read(a.fixtures/label/"original.stdout");require(PIN(original)==fixture["original_stdout"],"original serialized Rust observation")
        code=fixture["report_error_code"]
        if code==0:
            prefix=b'{"ok":true,"report":'
            require(original.startswith(prefix) and original.endswith(b"}\n"),"original raw report envelope")
            body=original[len(prefix):-2];require(PIN(body)==fixture["original_report"],"original raw report slice")
            expected=b"HSRJ0001"+Q(1,len(body),0)+body
            require(reference["code"]==0 and second_out==expected+b"\xa5"*(len(second_out)-len(expected)),"byte-identical original report")
        else:
            actual=json.loads(original);require(not actual["ok"] and actual["error"]==ERRORS[code],"original refusal family")
            require(reference["code"]==(9<<16)|code and second_out==b"\xa5"*len(second_out),"original priority and output atomicity")
        rows.append(dict(label=label,input=PIN(incoming),packet=PIN(packet),stage1_output=PIN(out),stage1_workspace=PIN(work),
            stage1_native_receipt=receipt_pin,stage1_native_ns=receipt["native_elapsed_ns"],
            actual_upstream_frames_equal=True,full_hsix_equal=True,vm_attempted=attempted,
            complete_native_vm=complete,vm_budget_exceeded=budget,original_vm_ledger_checked=attempted,vm=ledger,
            stage2_native_receipt=second_pin,stage2_output=PIN(second_out),stage2_workspace=PIN(second_work),
            stage2_native_ns=second_receipt["native_elapsed_ns"],original_report_code=code,original_stdout=PIN(original),
            complete_stage2_native_buffers_equal=True))
        (a.output/"PROGRESS.json").write_text(json.dumps({"completed":len(rows),"label":label})+"\n")
        print(json.dumps({"completed":len(rows),"label":label,"packet":len(packet),"vm":complete,"budget":budget}),flush=True)
    require(len(rows)==40 and sum(r["complete_native_vm"] for r in rows)>=24,"complete native scope and minimum VM coverage")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));pin=PIN(read(path))
                require(name in deps["files"] and pin==deps["files"][name]["identity"],"undeclared official module")
                loaded[name]=pin
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift")
    result=dict(schema="hepta.runtime.source-map-stage1-indexed.owned-chain.v1",status="PASS",
        source=SOURCE,image=IMAGE,second_image=SECOND,qualifier=PIN(script),
        dependency_manifest=PIN(read(here/"HEPTA_LEDGER_INPUTS.json")),hepta_loaded_inputs=loaded,
        fixture_manifest=FIXTURES,retained_stage2_native_manifest=OLD_GATE,
        old_stage2_vm_claims_not_inherited=True,native_calls=80,first_stage_native_calls=40,second_stage_native_calls=40,
        complete_first_stage_native_vm=sum(r["complete_native_vm"] for r in rows),
        full_vm_budget_exceeded=sum(r["vm_budget_exceeded"] for r in rows),
        full_vm_not_attempted=sum(not r["vm_attempted"] for r in rows),
        original_vm_ledger_checks=sum(r["original_vm_ledger_checked"] for r in rows),
        vm_steps_limit=10000000,vm_heap_limit=128<<20,budgets_overridden=False,
        original_rust_calls=0,retained_original_rust_reference_cases=40,standalone_upstream_calls=0,
        host_generated_semantic_rows_or_hashes=False,rows=rows,
        production_qualified=False,public_route_registered=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_first_stage_native_vm","full_vm_budget_exceeded","original_vm_ledger_checks")}),flush=True)
if __name__=="__main__":main()
