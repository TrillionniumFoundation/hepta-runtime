#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Replay regular regressions and a >16 MiB intermediate through both owned HIA images."""
import argparse,hashlib,json,struct,subprocess,sys,tarfile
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
    for n in ("hepta","source","build","reference","binding","large","second-image","second-observer","observer","output"):
        p.add_argument("--"+n,type=Path,required=True)
    a=p.parse_args()
    for n in ("hepta","source","build","reference","binding","large","second_image","second_observer","observer"):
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
    require(PIN(read(a.second_image))==SECOND and PIN(read(a.second_observer))["sha256"]==SECOND_PROBE,"owned stage2 identity")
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

    binding_raw=read(a.binding)
    require(PIN(binding_raw)==dict(bytes=68587,sha256="e1a04474e8220963575ec2d12c4af62214ec4bb9d28b149d0e8acf40b12321f5"),"original regular archive binding")
    binding=json.loads(binding_raw);require(binding["status"]=="PASS","original binding status")
    archive_proofs={}
    for name,record in binding["pipeline"].items():
        archive=a.reference/name;require(PIN(read(archive))==record["archive"],"fixed regular reference archive")
        extracted=a.reference/("fixtures" if name=="fixtures.tar.gz" else "upstream")
        wanted=record["referenced_files"];seen=set();found={};count=total=0
        with tarfile.open(archive,"r|gz") as tf:
            for member in tf:
                count+=1;total+=member.size;path=Path(member.name)
                require(member.isfile() and not path.is_absolute() and ".." not in path.parts
                    and member.name not in seen and count<=10000 and 0<=member.size<=128<<20
                    and total<=1<<30,"regular archive bounds")
                seen.add(member.name)
                if member.name not in wanted:continue
                raw=tf.extractfile(member).read();require(PIN(raw)==wanted[member.name],"fixed archived member")
                actual=read(extracted/member.name);require(actual==raw,"actual extracted file binding")
                found[member.name]=PIN(raw)
        require(set(found)==set(wanted),"all used regular references bound")
        archive_proofs[name]=dict(archive=record["archive"],all_members=count,expanded_bytes=total,referenced_files=found)
    cases=[]
    for group in ("base","extended"):
        fixture_raw=read(a.reference/"fixtures"/group/"RESULT.json");fixture=json.loads(fixture_raw)
        require(fixture["status"]=="PASS" and fixture["semantic_outputs_all_native"]
            and fixture["oracle"]["sha256"]=="e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e","original regular observations")
        for record in fixture["fixtures"]:
            label=record["label"];directory=a.reference/"fixtures"/group/label
            gold=read(directory/"report-input.bin");require(PIN(gold)==record["input"],"retained regular HSRP")
            request_rows=[r for r in fixture["native_calls"] if r["case"]==label and r["label"]=="request"]
            require(len(request_rows)==1,"actual original HSRQ reference")
            incoming=read(a.reference/"upstream"/group/label/"request/input.bin")
            require(PIN(incoming)==request_rows[0]["input"] and U(incoming,2)==1,"actual retained request")
            original=read(directory/"original.stdout")
            if "original_stdout" in record:require(PIN(original)==record["original_stdout"],"original raw Rust envelope")
            code=record.get("report_error_code",0);body=b""
            if code==0:
                prefix=b'{"ok":true,"report":';require(original.startswith(prefix) and original.endswith(b"}\n"),"original Rust report framing")
                body=original[len(prefix):-2]
                require(PIN(body)==record["original_report"] and body==read(directory/"original-report.json"),"exact original report slice")
            else:
                prior=json.loads(original);require(not prior["ok"] and prior["error"]==ERRORS[code],"original report refusal")
            request_at=U(gold,8);require(U(gold,9)==192,"original request result extent")
            hsro=gold[request_at:request_at+192]
            cases.append(dict(label=label,group=group,input=incoming,hsro=hsro,smix=None,hsix=None,body=body,
                original_stdout=PIN(original),report_code=code,fixture_manifest=PIN(fixture_raw)))
    require(len(cases)==29,"all original regular regressions")
    large_raw=read(a.large/"RESULT.json")
    require(PIN(large_raw)==dict(bytes=6701,sha256="2eadc353651a74b2188f39ca56a5ebeaf521c5247c841e5f4bf191571497c3b5"),"large intermediate manifest")
    large=json.loads(large_raw);require(large["status"]=="PASS" and large["new_native_component_calls"]==2
        and large["original_rust_calls"]==1 and not large["host_semantic_rows_hashes_or_report"],"large native reference scope")
    incoming=read(a.large/"request/input.bin");hsix=read(a.large/"HSIX.bin")
    require(PIN(incoming)==large["hsrq"] and PIN(hsix)==large["hsix"]
        and 16<<20<len(hsix)<=64<<20 and U(incoming,3)<=8<<20,"actual large private boundary")
    payloads={}
    for component in large["native_calls"]:
        name=component["component"];directory=a.large/name
        cin=read(directory/"input.bin");cout=read(directory/"output.bin");receipt_raw=read(directory/"stdout.log")
        require(PIN(cin)==component["input"] and PIN(cout)==component["output"] and PIN(receipt_raw)==component["receipt"],"large actual native component identity")
        receipt=json.loads(receipt_raw)
        require(receipt["core_u32"]==component["result"] and receipt["source_unchanged"]
            and receipt["input_sha256"]==PIN(cin)["sha256"] and receipt["output_sha256"]==PIN(cout)["sha256"],"large retained native receipt")
        payloads[name]=cout[:192] if name=="request" else cout[:component["result"]]
    require(hsix[256:448]==payloads["request"] and hsix[448:]==payloads["indexed"],"large actual semantic payloads")
    original=read(a.large/"original.stdout");body=read(a.large/"original-report.json");original_input=read(a.large/"original-request.jsonl")
    require(PIN(original)==large["original_stdout"] and PIN(body)==large["original_report"]
        and PIN(original_input)==large["original_request"],"large original Rust observation")
    require(original==b'{"ok":true,"report":'+body+b"}\n","large original serialized report")
    cases.append(dict(label="intermediate-over-16mib",group="large",input=incoming,hsro=payloads["request"],
        smix=payloads["indexed"],hsix=hsix,body=body,original_stdout=PIN(original),report_code=0,fixture_manifest=PIN(large_raw)))
    for number,case in enumerate(cases):
        incoming=case["input"];n=U(incoming,3);label=case["label"]
        require(len(incoming)<=16<<20 and 0<=n<=8<<20,"admitted first-stage input")
        capacity=448+256+160*min(n,16384)+64*min(n,200000)+n+32768+31
        directory=a.output/("%04d-%s"%(number,label));directory.mkdir()
        receipt,out,work,receipt_pin=native(directory/"stage1",incoming,capacity,264)
        require(receipt["core_u32"]==0 and out[:8]==b"HSIX0001","first image success")
        extent=U(out,2);require(448<=extent<=capacity and U(out,11)==extent-448,"actual HSIX extent")
        packet=out[:extent]
        require([U(out,i) for i in (1,3,7,8,9,10)]==[1,1,0,256,192,448] and out[96:256]==bytes(160),"HSIX header")
        require([U(out,i) for i in (4,5,6)]==[U(incoming,i) for i in (9,10,11)],"original position transport")
        require(out[256:448]==case["hsro"] and out[extent:]==b"\xa5"*(capacity-extent) and work[256:]==b"\x5a"*8,"complete identity and output suffixes")
        if case["smix"] is not None:require(packet[448:]==case["smix"] and packet==case["hsix"],"large full actual native payload equality")
        else:require(U(packet,56+20)==0,"regular root remains indexed=false")
        complete=budget=False;ledger=None
        attempted=len(incoming)<=65536 and len(packet)<=65536 and len(case["body"])<=65536
        if attempted:
            owners=[_Owner(-1,bytearray(incoming)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*264))]
            machine=_Machine(program,10000000,128<<20,None,128)
            try:values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
            except HIAProgramBudgetExceeded as error:
                require(error.code=="steps","only recorded original VM step budget")
                budget=True;ledger=machine.report("f0","budget_exceeded",error=error,external_roots=tuple(owners))
                (directory/"budget-output.bin").write_bytes(owners[1].data);(directory/"budget-workspace.bin").write_bytes(owners[2].data)
            else:
                require(values==[0] and bytes(owners[0].data)==incoming and bytes(owners[1].data)==out
                    and bytes(owners[2].data)==work,"complete native VM buffers")
                require(not machine.owners and not machine.chains and machine.loans_started==machine.loans_ended,"original ledger resource cleanup")
                complete=True;ledger=machine.report("f0","returned",values=values,external_roots=tuple(owners))
            (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        body=case["body"];code=case["report_code"];second_capacity=min(1048608,32+len(body)+31) if code==0 else 4096
        receipt2,out2,work2,receipt_pin2=native(directory/"stage2",packet,second_capacity,256,True)
        expected_code=0 if code==0 else (9<<16)|code
        expected=b"HSRJ0001"+Q(1,len(body),0)+body if code==0 else b""
        require(receipt2["core_u32"]==expected_code and out2==expected+b"\xa5"*(second_capacity-len(expected)),"complete original Rust bytes/error atomicity")
        if code:
            require(work2[:48]==b"HSPERR01"+Q(9,code,(1<<64)-1,(1<<64)-1,(1<<64)-1),"original phase diagnostic")
        rows.append(dict(label=label,group=case["group"],input=PIN(incoming),packet=PIN(packet),
            stage1_output=PIN(out),stage1_workspace=PIN(work),stage1_native_receipt=receipt_pin,stage1_native_ns=receipt["native_elapsed_ns"],
            full_hsro_equal=True,full_smix_equal=case["smix"] is not None,full_hsix_equal=case["hsix"] is not None,
            vm_attempted=attempted,complete_native_vm=complete,vm_budget_exceeded=budget,original_vm_ledger_checked=attempted,vm=ledger,
            stage2_output=PIN(out2),stage2_workspace=PIN(work2),stage2_native_receipt=receipt_pin2,stage2_native_ns=receipt2["native_elapsed_ns"],
            original_stdout=case["original_stdout"],original_report=PIN(body) if code==0 else None,
            original_report_code=code,private_intermediate_over_16mib=len(packet)>16<<20,
            original_serialized_report_equal=code==0,original_report_refusal_equal=code!=0))
        print(json.dumps({"completed":len(rows),"label":label,"packet":len(packet),"vm":complete,"budget":budget}),flush=True)
    require(len(rows)==30 and sum(r["original_report_code"]!=0 for r in rows)==5
        and sum(r["private_intermediate_over_16mib"] for r in rows)>=1,"complete boundary scope")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));pin=PIN(read(path))
                require(name in deps["files"] and pin==deps["files"][name]["identity"],"undeclared official module");loaded[name]=pin
    for path,pin in captured.items():require(PIN(path.read_bytes())==pin,"terminal input drift")
    result=dict(schema="hepta.runtime.source-map-stage1-indexed.additional-chain.v1",status="PASS",source=SOURCE,image=IMAGE,second_image=SECOND,
        qualifier=PIN(script),native_calls=60,first_stage_native_calls=30,second_stage_native_calls=30,
        regular_regressions=29,large_intermediate_boundaries=1,complete_native_vm=sum(r["complete_native_vm"] for r in rows),
        vm_budget_exceeded=sum(r["vm_budget_exceeded"] for r in rows),vm_not_attempted=sum(not r["vm_attempted"] for r in rows),
        original_vm_ledger_checks=sum(r["original_vm_ledger_checked"] for r in rows),vm_steps_limit=10000000,vm_heap_limit=128<<20,
        original_rust_calls=0,retained_original_rust_observations=30,standalone_upstream_native_calls=0,
        dependency_manifest=PIN(read(here/"HEPTA_LEDGER_INPUTS.json")),hepta_loaded_inputs=loaded,regular_archive_binding=archive_proofs,
        large_reference_manifest=PIN(large_raw),rows=rows,terminal_inputs_rechecked=True,original_budgets_overridden=False,
        host_generated_semantic_rows_or_hashes=False,production_qualified=False,public_route_registered=False,
        whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","vm_budget_exceeded","original_vm_ledger_checks")}),flush=True)
if __name__=="__main__":main()
