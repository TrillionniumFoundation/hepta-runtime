#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Private capacity and atomic-output controls using retained raw-serde cases."""
import argparse,hashlib,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","build","gate","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    for name in ("hepta","source","build","gate"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(parents=True,exist_ok=False);captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes();pin=PIN(raw)
        need(path not in captured or captured[path]==pin,"input changed")
        captured[path]=pin;return raw
    script=read(Path(__file__));depraw=read(here/"HEPTA_LEDGER_INPUTS.json")
    need(PIN(depraw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","official manifest")
    deps=json.loads(depraw)
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        need(path.is_relative_to(a.hepta) and PIN(read(path))==row["identity"],"official source")
    gate_raw=read(a.gate/"RESULT.json");gate=json.loads(gate_raw)
    need(gate["status"]=="PASS" and gate["native_calls"]==gate["original_rust_calls"]==311
        and gate["complete_native_vm"]==gate["original_vm_ledger_checks"]==305
        and gate["native_only"]==6 and gate["budget_exclusions"]==[],"complete fresh original gate")
    need(gate["qualifier"]=={"bytes":14975,"sha256":"7f76d39b6a4d348b265157bfbce78b6aa99bddcac1de24c1c6040d59eaab3be1"}
        and gate["vectors"]=={"bytes":3796,"sha256":"16cbd20e04353e865172838cdec5d28d988b8d75161a9da0c301f8ac70081aa4"}
        and gate["oracle_provenance"]=={"bytes":7260,"sha256":"4d1dfd8342e26ccb8528ce757d5282f9ca51a7c88e4149225ddaf8828498cd17"},"fixed fresh qualification recipe")
    need(gate["source"]=={"bytes":155804,"sha256":"4c6083f22052288ad6d70a18ddbf1017d439a0bf73acbe89b60333a5b96764f2"}
        and gate["image"]=={"bytes":178648,"sha256":"1e45ed9e57929caa547e01d95cd1d463b8c0005516753fdf59f820877543e923"},"fixed qualified HIA implementation")
    source=read(a.source);build=json.loads(read(a.build))
    image=Path(build["image_path"]);need(PIN(source)==gate["source"] and PIN(read(image))==gate["image"]==build["image"],"qualified source/image")
    probe=here/"application_probe.py";need(PIN(read(probe))==gate["observer"],"same observer")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    labels=["minimal","type-expected_analysis_sha256-6","type-expected_analysis_sha256-8","collection-4",
        "sequence-6","position-4","number-offset-8","unicode-text-5"]
    records={r["label"]:r for r in gate["rows"]};rows=[];references=[]
    for label in labels:
        old=records[label];need(old["original_rust_ok"] and old["code"]==0,label+": original acceptance")
        original=a.gate/old["id"];data=read(original/"input.bin");rust=read(original/"oracle.stdout")
        need(PIN(data)==old["input"] and PIN(rust)==old["original_rust_response"],label+": original bytes")
        r=json.loads(rust)["request"];text=r["text"].encode();expected=r.get("expected_analysis_sha256")
        digest=b"" if expected is None else expected.encode();pos=r.get("generated_position")
        frame=struct.pack("<16Q",int.from_bytes(b"HSRQ0001","little"),1,1,len(text),
            ("summary","sources","names","mappings").index(r["collection"]),r["offset"],r["limit"],
            int(expected is not None),len(digest),int(pos is not None),0 if pos is None else pos["line"],
            0 if pos is None else pos["column"],0,0,0,0)+digest+text
        references.append({"label":label,"record":old,"frame":PIN(frame)})
        exact_work=512+len(data);extent=len(frame)
        controls=[("zero-output",0,exact_work,224),("short-header",127,exact_work,224),
            ("header-only",128,exact_work,224),("short-frame",extent-1,exact_work,224),
            ("zero-workspace",extent,0,224),("short-state",extent,511,224),
            ("short-pool",extent,exact_work-1,224),("exact",extent,exact_work,0),
            ("tails",extent+37,exact_work+37,0)]
        for name,capacity,size,code in controls:
            case=label+"--"+name;directory=a.output/("%04d"%len(rows));directory.mkdir()
            (directory/"input.bin").write_bytes(data)
            request={"format":"flat-x86-64-worker-json-v1","source":str(directory/"input.bin"),"source_sha256":PIN(data)["sha256"],
                "image":str(image),"image_sha256":gate["image"]["sha256"],"capacity":capacity,"workspace_size":size,
                "output":str(directory/"output.bin"),"workspace":str(directory/"workspace.bin")}
            (directory/"request.json").write_text(json.dumps(request,sort_keys=True)+"\n")
            child=subprocess.run([sys.executable,"-I","-B",str(probe),str(directory/"request.json")],capture_output=True,timeout=40)
            (directory/"native.stdout").write_bytes(child.stdout);(directory/"native.stderr").write_bytes(child.stderr)
            need(child.returncode==0 and not child.stderr,case+": native process")
            receipt=json.loads(child.stdout);output=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
            need(receipt["abi_status"]==0 and receipt["core_u32"]==receipt["result_u64"]==code,case+": native return")
            wanted=frame+b"\xa5"*(capacity-extent) if code==0 else b"\xa5"*capacity
            need(output==wanted and len(work)==size,case+": atomic output")
            if size<exact_work or capacity<128:need(work==b"\x5a"*size,case+": admission changed workspace")
            need(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
                and receipt["inaccessible_buffer_boundary_pages"] and receipt["forbidden_compiler_modules_loaded"]==[],case+": native guards")
            need(receipt["runner_sha256"]==gate["observer"]["sha256"] and receipt["artifact_sha256"]==gate["image"]["sha256"]
                and receipt["input_sha256"]==PIN(data)["sha256"] and receipt["output_sha256"]==PIN(output)["sha256"]
                and receipt["workspace_sha256"]==PIN(work)["sha256"],case+": native receipt")
            owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*size))]
            vm=_Machine(program,10000000,128<<20,None,128)
            values=vm.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
            need(len(values)==1 and values[0]==code and bytes(owners[0].data)==data
                and bytes(owners[1].data)==output and bytes(owners[2].data)==work,case+": complete VM buffers")
            ledger=vm.report("f0","returned",values=values,external_roots=tuple(owners))
            resources=ledger["resources"]
            need(not vm.owners and not vm.chains and resources["live_owners"]==resources["live_local_loans"]==0
                and resources["allocations"]==resources["frees"],case+": ownership")
            raw=(json.dumps(ledger,sort_keys=True,indent=2)+"\n").encode();(directory/"VM.json").write_bytes(raw)
            rows.append({"id":directory.name,"label":case,"original_reference":label,"input":PIN(data),"capacity":capacity,"workspace_size":size,
                "code":code,"output":PIN(output),"workspace":PIN(work),"native_receipt":PIN(child.stdout),"original_vm_ledger":PIN(raw),"steps":vm.steps})
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));pin=PIN(read(path))
                need(name in deps["files"] and pin==deps["files"][name]["identity"],"undeclared official input")
                loaded[name]=pin
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,"terminal input drift")
    need(len(rows)==72,"all private controls")
    result={"schema":"hepta.runtime.worker-json.private-capacity.v1","status":"PASS","source":gate["source"],"image":gate["image"],
        "qualifier":PIN(script),"observer":gate["observer"],"retained_gate":PIN(gate_raw),"retained_original_rust_references":8,
        "new_original_rust_calls":0,"native_calls":len(rows),"complete_native_vm":len(rows),"original_vm_ledger_checks":len(rows),
        "rows":rows,"references":references,"official_ledger_manifest":PIN(depraw),"official_loaded_inputs":loaded,
        "all_refusals_preserve_complete_output":True,"limits":{"steps":10000000,"heap_bytes":128<<20,"depth":128},
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","complete_native_vm","original_vm_ledger_checks","new_original_rust_calls")}),flush=True)
if __name__=="__main__":main()
