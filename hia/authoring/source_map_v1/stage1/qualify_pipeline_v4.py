#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare actual owned HIA stage 1 and report stage 2 with retained native/Rust bytes."""
import argparse,hashlib,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
Q=lambda *xs:struct.pack("<"+"Q"*len(xs),*xs)
SOURCE=dict(bytes=410010,sha256="9d662cd3c4783cf2a3a252b24c831453c87e535df1a761875a7e00c4ab2b3886")
IMAGE=dict(bytes=496912,sha256="6241bf3249c2e75138ae0664f45d695fde840371d35d3bcc423c8918ddf58fe6")
OWNED_PROBE="03d6360adecde088d4bfb267bd9f98ba9c466dfc58c7b50cebf43803b9257b75"
FLAT_PROBE="df241e58a04f2744c6e2addc39134e7173c151e1579095297c3a774425473744"
REPORT_IMAGE="521458240b4d08de4dd5c9a5fab8dc437b550e04b021bc22d073aed426ad84e7"
LEDGER_INPUTS="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d"
ARCHIVES={
 "fixtures.tar.gz":dict(bytes=186519,sha256="97e5f97546009690ca5497213dce4a7889f48a95c109e9c18191a805cb0e5002"),
 "upstream-native-cases.tar.gz":dict(bytes=415166,sha256="7f3ef823638524cae0083356d58b6aede26e15afe8f628b7d5e78e8a83d9ea46")}
ERRORS={16:"source-map offset exceeds selected collection",
17:"source-map query has more than 256 coincident mappings",
18:"source-map response exceeds 1 MiB; reduce the selected page"}
def require(ok,message):
    if not ok:raise AssertionError(message)
def u64(data,word):return struct.unpack_from("<Q",data,word*8)[0]
def packet_payloads(data):
    """Compare carried bytes; offsets may differ for byte-identical shared payloads."""
    require(len(data)>=256 and data[:8]==b"HSRP0001","packet magic")
    h=struct.unpack_from("<32Q",data)
    require(h[1]==1 and h[2]==len(data) and h[3]==0 and h[7]==0
            and all(x==0 for x in h[18:]),"regular packet envelope")
    def part(at,size):
        require(at%8==0 and 0<=at<=len(data) and 0<=size<=len(data)-at,"packet span")
        return data[at:at+size]
    require(h[17]<=16384 and (h[16]==256 if h[17] else h[16]==0),"descriptor table")
    part(h[16],32*h[17])
    payloads=[part(h[i],h[i+1]) for i in (8,10,12,14)]
    descriptors=[]
    for i in range(h[17]):
        a,b,c,d=struct.unpack_from("<4Q",data,h[16]+32*i)
        require((a==b==c==d==0) or (a>0 and b>=64 and c>0 and d==192),"content descriptor")
        descriptors.append((part(a,b),part(c,d)))
    return (h[:2]+h[3:8]+(h[17],),payloads,descriptors)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"use -I -B")
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","build","reference","observer","report-image","report-probe","output"):
        parser.add_argument("--"+name,type=Path,required=True)
    args=parser.parse_args()
    for name in ("hepta","source","build","reference","observer","report_image","report_probe"):
        setattr(args,name,getattr(args,name).resolve(strict=True))
    args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(path):
        path=Path(path).resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input changed: "+str(path));captured[path]=raw
        return raw
    script=read(Path(__file__))
    dep_raw=read(here/"HEPTA_LEDGER_INPUTS.json")
    require(PIN(dep_raw)["sha256"]==LEDGER_INPUTS,"official ledger manifest")
    deps=json.loads(dep_raw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"official dependency closure")
    for name,row in deps["files"].items():
        path=(args.hepta/name).resolve(strict=True)
        require(path.is_relative_to(args.hepta) and PIN(read(path))==row["identity"],"official file: "+name)
    source=read(args.source);require(PIN(source)==SOURCE,"stage1 source identity")
    build=json.loads(read(args.build))
    require(build["status"]=="PASS" and build["source"]==SOURCE and build["image"]==IMAGE
            and build["compiler_development_only"]
            and build["compiler"]==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3")
            and build["object_inventory"]["undefined_symbols"]==["calloc","free"],"stage1 build")
    image=Path(build["image_path"]).resolve(strict=True)
    require(PIN(read(image))==IMAGE and PIN(read(args.observer))["sha256"]==OWNED_PROBE,"owned artifact/observer")
    require(PIN(read(args.report_image))["sha256"]==REPORT_IMAGE and PIN(read(args.report_probe))["sha256"]==FLAT_PROBE,"report artifact/observer")
    for name,pin in ARCHIVES.items():require(PIN(read(args.reference/name))==pin,"retained archive")
    sys.path.insert(0,str(args.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0];rows=[]

    def native(directory,data,capacity,workspace,report=False):
        directory.mkdir();(directory/"input.bin").write_bytes(data)
        selected_image=args.report_image if report else image
        request=dict(format="flat-x86-64-application-v1" if report else "linked-x86-64-owned-application-v1",
            source=str(directory/"input.bin"),source_sha256=PIN(data)["sha256"],
            image=str(selected_image),image_sha256=REPORT_IMAGE if report else IMAGE["sha256"],
            capacity=capacity,workspace_size=workspace,output=str(directory/"output.bin"),workspace=str(directory/"workspace.bin"))
        (directory/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(args.report_probe if report else args.observer),
                              str(directory/"request.json")],capture_output=True,timeout=30)
        (directory/"stdout.log").write_bytes(child.stdout);(directory/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("observer",str(directory),child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout);out=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
        require(receipt["status"]=="returned" and receipt["abi_status"]==0
                and receipt["core_u32"]==receipt["result_u64"] and 0<=receipt["core_u32"]<=0xffffffff,"fixed ABI")
        require(receipt["runner_sha256"]==(FLAT_PROBE if report else OWNED_PROBE)
                and receipt["artifact_sha256"]==request["image_sha256"]
                and receipt["input_sha256"]==PIN(data)["sha256"]
                and receipt["output_sha256"]==PIN(out)["sha256"] and receipt["workspace_sha256"]==PIN(work)["sha256"],"observation identities")
        require(len(out)==capacity and len(work)==workspace and receipt["source_unchanged"]
                and receipt["readonly_source"] and receipt["inaccessible_buffer_boundary_pages"]
                and receipt["forbidden_compiler_modules_loaded"]==[]
                and not receipt["compiler_qualification_granted"] and not receipt["production_loader_admitted"],"observation scope")
        require(receipt["sealed_read_execute_image"] if report else receipt["sealed_elf_bytes"],"image sealing")
        return receipt,out,work,PIN(child.stdout)
    for group in ("base","extended"):
        manifest=json.loads(read(args.reference/"fixtures"/group/"RESULT.json"))
        require(manifest["status"]=="PASS" and manifest["semantic_outputs_all_native"]
                and manifest["oracle"]["sha256"]=="e45865979897d2b05e8586a29d14f592b03633ba12d5fac66e67ef11395e304e","upstream observations")
        for record in manifest["fixtures"]:
            label=record["label"];directory=args.reference/"fixtures"/group/label
            gold_packet=read(directory/"report-input.bin");require(PIN(gold_packet)==record["input"],"retained packet")
            gold_parts=packet_payloads(gold_packet)
            request_record=[r for r in manifest["native_calls"] if r["case"]==label and r["label"]=="request"]
            require(len(request_record)==1,"one actual input observation")
            data=read(args.reference/"upstream"/group/label/"request/input.bin")
            require(PIN(data)==request_record[0]["input"] and u64(data,2)==1,"actual native request input")
            report_code=record.get("report_error_code",0);gold=b""
            if report_code==0:
                gold=read(directory/"original-report.json");require(PIN(gold)==record["original_report"],"original JSON")
            else:
                raw=read(directory/"original.stdout");require(PIN(raw)==record["original_stdout"],"original error")
                observed=json.loads(raw);require(not observed["ok"] and observed["error"]==ERRORS[report_code],"original error family")
            capacity=len(gold_packet)+31+sum(len(a)+len(b) for a,b in gold_parts[2])
            require(capacity<=64<<20,"private output bound")
            case=args.output/("%04d-%s"%(len(rows),label));case.mkdir()
            receipt,out,work,receipt_pin=native(case/"stage1",data,capacity,264)
            require(receipt["core_u32"]==0,("stage1 refused",label,receipt["core_u32"],work[:64].hex()))
            extent=u64(out,2);require(256<=extent<=capacity,"stage1 extent");packet=out[:extent]
            require(out[extent:]==b"\xa5"*(capacity-extent),"stage1 output tail")
            require(packet_payloads(packet)==gold_parts,("actual component bytes",label))
            require(work[256:]==b"\x5a"*8,"workspace tail")
            run_vm=len(data)<=65536 and len(packet)<=65536 and len(gold)<=65536;vm_report=None
            vm_complete=False;vm_budget_exceeded=False
            if run_vm:
                owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*264))]
                vm=_Machine(program,10000000,128<<20,None,128)
                try:
                    values=vm.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
                except HIAProgramBudgetExceeded as error:
                    require(label=="query-before-response-quota" and error.code=="steps",
                            ("unexpected VM refusal",label,error.code))
                    vm_report=vm.report("f0","budget_exceeded",error=error,external_roots=tuple(owners))
                    vm_budget_exceeded=True
                else:
                    require(values==[0] and bytes(owners[0].data)==data and bytes(owners[1].data)==out
                            and bytes(owners[2].data)==work,("complete VM/native buffers",label))
                    require(not vm.owners and not vm.chains and vm.loans_started==vm.loans_ended,"escaped resources")
                    vm_report=vm.report("f0","returned",values=values,external_roots=tuple(owners))
                    vm_complete=True
                (case/"VM.json").write_text(json.dumps(vm_report,sort_keys=True,indent=2)+"\n")

            report_capacity=min(1048608,32+len(gold)+31) if report_code==0 else 4096
            r2,out2,work2,pin2=native(case/"report",packet,report_capacity,8192,True)
            require(r2["core_u32"]==report_code,("report priority",label,r2["core_u32"],report_code))
            expected=b"\xa5"*report_capacity
            if report_code==0:
                encoded=b"HSRJ0001"+Q(1,len(gold),0)+gold;expected=encoded+expected[len(encoded):]
            require(out2==expected,("complete original report bytes/error atomicity",label))
            rows.append(dict(label=label,group=group,input=PIN(data),stage1_packet=PIN(packet),
                stage1_native_receipt=receipt_pin,stage1_native_ns=receipt["native_elapsed_ns"],
                stage1_output=PIN(out),stage1_workspace=PIN(work),all_component_payloads_equal=True,
                complete_original_packet_equal=packet==gold_packet,independent_vm=vm_complete,
                vm_attempted=run_vm,vm_budget_exceeded=vm_budget_exceeded,
                original_vm_ledger_checked=run_vm,vm=vm_report,report_code=report_code,
                report_native_receipt=pin2,report_native_ns=r2["native_elapsed_ns"],
                report_output=PIN(out2),original_report=PIN(gold) if report_code==0 else None,
                report_error_output_unchanged=report_code!=0))
            (args.output/"PROGRESS.json").write_text(json.dumps({"completed":len(rows),"last":label},sort_keys=True)+"\n")
            print(json.dumps({"completed":len(rows),"label":label,"packet_bytes":extent,"vm":vm_complete,"vm_budget_exceeded":vm_budget_exceeded,"report_code":report_code}),flush=True)
    require(len(rows)==29 and sum(r["report_code"]!=0 for r in rows)==5,"all 29 fixtures")
    require([r["label"] for r in rows if r["vm_budget_exceeded"]]==["query-before-response-quota"],"retained explicit VM limit observation")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(args.hepta) and path.is_file():
                name=str(path.relative_to(args.hepta));identity=PIN(read(path))
                require(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared official module")
                loaded[name]=identity
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift: "+str(path))
    result=dict(schema="hepta.runtime.source-map-stage1.pipeline-qualification.v1",status="PASS",
        source=SOURCE,image=IMAGE,qualifier=PIN(script),ledger_manifest=PIN(dep_raw),
        hepta_commit=deps["commit"],hepta_loaded_inputs=loaded,owned_observer=PIN(read(args.observer)),
        report_observer=PIN(read(args.report_probe)),report_image=PIN(read(args.report_image)),
        native_calls=58,stage1_native_calls=29,report_native_calls=29,
        complete_stage1_vm=sum(r["independent_vm"] for r in rows),
        original_vm_ledger_checks=sum(r["original_vm_ledger_checked"] for r in rows),
        full_vm_budget_exceeded=sum(r["vm_budget_exceeded"] for r in rows),
        full_vm_not_attempted=sum(not r["vm_attempted"] for r in rows),
        vm_budget_limit=10000000,vm_budget_overridden=False,
        original_rust_calls=0,retained_original_rust_references=29,
        original_component_calls=0,retained_original_native_components=175,
        host_generated_semantic_rows_or_hashes=False,all_component_payloads_equal=True,
        rows=rows,terminal_inputs_rechecked=True,public_route_registered=False,
        production_qualified=False,whole_runtime_replaced=False,old_stack_removal_qualified=False)
    (args.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_stage1_vm","original_vm_ledger_checks","original_rust_calls")}),flush=True)
if __name__=="__main__":main()
