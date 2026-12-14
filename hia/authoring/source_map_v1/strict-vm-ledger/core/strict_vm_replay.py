#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Strict VM-only replay of retained native buffers; never execute native/Rust."""
import argparse,hashlib,json,sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","catalog","ledger-manifest","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args()
    for name in ("hepta","source","catalog","ledger_manifest"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        path=path.resolve(strict=True);b=path.read_bytes()
        require(path not in captured or captured[path]==b,"input changed")
        captured[path]=b;return b
    script=read(Path(__file__).resolve());depraw=read(a.ledger_manifest)
    require(PIN(depraw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","official manifest differs")
    deps=json.loads(depraw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"official closure differs")
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path))==row["identity"],"official input differs")
    source=read(a.source);catalog_raw=read(a.catalog);catalog=json.loads(catalog_raw)
    require(catalog["source"]==PIN(source),"source differs")
    for row in catalog["gates"]:
        require(PIN(read(Path(row["path"])))==row["identity"],"original gate differs")
    candidates=[r for r in catalog["rows"] if r["record"]["independent_vm"]]
    require(len(candidates)==catalog["expected_candidates"],"candidate set differs")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0];rows=[]
    for item in candidates:
        old=item["record"];directory=Path(item["directory"])
        data=read(directory/"input.bin");expected=read(directory/"output.bin");work=read(directory/"workspace.bin")
        receipt=read(directory/"stdout.log")
        require(PIN(data)==old["input"] and PIN(expected)==old["output"] and PIN(work)==old["workspace"] and PIN(receipt)==old["native_receipt"],"retained native bytes differ")
        native=json.loads(receipt)
        if catalog.get("legacy_fixed_mappings_receipt",False):
            require(native["status"]=="returned" and native["abi_status"]==0
                and 0<=native["core_u32"]<=0xffffffff and native["core_u32"]==old["code"]
                and native["runner_sha256"]=="924913cb8cf1bd21eeeba431f14ec92cb330344444f1ac39a196097d223bf473"
                and native["hia_source_sha256"]==catalog["source"]["sha256"]
                and native["image_sha256"]==catalog["image"]["sha256"],"fixed original mappings receipt differs")
        else:
            require(native["core_u32"]==native["result_u64"]==old["code"]
                and native["artifact_sha256"]==catalog["image"]["sha256"],"guarded application receipt differs")
        require(native["input_sha256"]==PIN(data)["sha256"] and native["output_sha256"]==PIN(expected)["sha256"]
            and native["workspace_sha256"]==PIN(work)["sha256"],"retained native buffer receipt differs")
        roots=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*len(expected))),_Owner(-3,bytearray(b"\x5a"*len(work)))]
        vm=_Machine(program,10000000,128<<20,None,128)
        destination=a.output/item["id"];destination.mkdir(parents=True)
        budget=None
        try:
            values=vm.invoke(entry,[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)])
        except HIAProgramBudgetExceeded as exc:
            require(exc.code=="steps" and vm.steps==10000001,"unexpected evaluator budget")
            budget={"code":exc.code,"message":str(exc)}
            ledger=vm.report("f0","budget_exceeded",error=exc,external_roots=tuple(roots))
            (destination/"partial-output.bin").write_bytes(roots[1].data)
            (destination/"partial-workspace.bin").write_bytes(roots[2].data)
        else:
            require(len(values)==1 and values[0]==old["code"],"VM return differs")
            require(bytes(roots[1].data)==expected and bytes(roots[2].data)==work,"complete native/VM bytes differ")
            ledger=vm.report("f0","returned",values=values,external_roots=tuple(roots))
            r=ledger["resources"]
            require(not vm.owners and not vm.chains and r["live_owners"]==r["live_local_loans"]==0
                and r["allocations"]==r["frees"],"completed VM ownership leaked")
        require(bytes(roots[0].data)==data,"readonly source changed")
        raw=(json.dumps(ledger,sort_keys=True,indent=2)+"\n").encode();(destination/"VM.json").write_bytes(raw)
        rows.append({"id":item["id"],"label":old["label"],"input":old["input"],"native_output":old["output"],
            "native_workspace":old["workspace"],"native_receipt":old["native_receipt"],"expected_code":old["code"],
            "ledger":PIN(raw),"steps":vm.steps,"budget_exclusion":budget,"complete_buffers_compared":budget is None,
            "resources":ledger["resources"],"original_reference":old["original_reference"]})
        if len(rows)%20==0:print(json.dumps({"vm_candidates_observed":len(rows)}),flush=True)
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));value=PIN(read(path))
                require(name in deps["files"] and value==deps["files"][name]["identity"],"undeclared official input")
                loaded[name]=value
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift")
    result={"schema":"hepta.runtime.source-map-strict-vm-replay.v1","status":"PASS","source":PIN(source),
        "image":catalog["image"],"observer":PIN(script),"catalog":PIN(catalog_raw),"original_gates":catalog["gates"],
        "official_input_manifest":PIN(depraw),"official_dependency_count":57,"loaded_official_inputs":loaded,
        "candidate_cases":len(rows),"complete_native_vm_buffers":sum(r["complete_buffers_compared"] for r in rows),
        "budget_exclusions":[{"id":r["id"],"label":r["label"],"budget":r["budget_exclusion"]} for r in rows if r["budget_exclusion"]],
        "rows":rows,"limits":{"steps":10000000,"heap_bytes":128<<20,"call_depth":128},
        "new_native_calls":0,"new_original_rust_calls":0,"compiler_invoked":False,
        "native_source_image_changed":False,"official_guards_changed":False,"original_records_rewritten":False,
        "all_completed_cases_original_resource_ledger":True,"terminal_inputs_rechecked":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","source","image","candidate_cases","complete_native_vm_buffers","budget_exclusions")}),flush=True)
if __name__=="__main__":main()
