#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Use the unchanged official Core VM allocator-failure mechanism and resource ledger."""
import argparse,hashlib,json,struct,sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
NONE=(1<<64)-1
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","qualification","output"):p.add_argument("--"+name,type=Path,required=True)
    a=p.parse_args();here=Path(__file__).resolve().parent
    for name in ("hepta","source","qualification"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input drift");captured[path]=raw;return raw
    observer=PIN(read(Path(__file__).resolve()))
    depraw=read(here/"HEPTA_LEDGER_INPUTS.json")
    require(PIN(depraw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","ledger dependencies differ")
    deps=json.loads(depraw);require(len(deps["files"])==57 and deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87","official closure differs")
    for name,row in deps["files"].items():require(PIN(read(a.hepta/name))==row["identity"],"official input differs")
    source=read(a.source);gate=json.loads(read(a.qualification/"RESULT.json"))
    require(gate["status"]=="PASS" and gate["source"]==PIN(source),"qualified source differs")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    baselines=[];failures=[]
    for label,local in (("complex-mappings",[2,3,4,1]+[1,2,3,4,5,6]*3+[2]),
                       ("complex-source-page",[1]+[1,2,3,4,5,6]*3+[2])):
        index=next(i for i,r in enumerate(gate["rows"]) if r["label"]==label);record=gate["rows"][index]
        data=read(a.qualification/("%04d"%index)/"input.bin")
        expected=read(a.qualification/("%04d"%index)/"output.bin")
        expected_work=read(a.qualification/("%04d"%index)/"workspace.bin")
        require(PIN(data)==record["input"] and PIN(expected)==record["output"] and PIN(expected_work)==record["workspace"],"baseline bytes differ")
        def run(fail_at=None):
            roots=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*len(expected))),_Owner(-3,bytearray(b"\x5a"*256))]
            vm=_Machine(program,10000000,128<<20,fail_at,128)
            values=vm.invoke(entry,[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)])
            require(bytes(roots[0].data)==data and not vm.owners and not vm.chains and vm.loans_started==vm.loans_ended,"VM ownership or input escaped")
            report=vm.report("f0","returned",values=values,external_roots=tuple(roots))
            return values[0],bytes(roots[1].data),bytes(roots[2].data),report
        code,out,work,ledger=run()
        require(code==0 and out==expected and work==expected_work,"baseline differs from actual native buffers")
        resources=ledger["resources"]
        require(resources["allocation_attempts"]==len(local) and resources["allocations"]==resources["frees"]==len(local),"allocation baseline count")
        baseline=a.output/(label+"-baseline.VM.json");baseline.write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        baselines.append({"label":label,"input":PIN(data),"ledger":PIN(baseline.read_bytes()),"allocation_attempts":len(local)})
        for fail_at,ordinal in enumerate(local,1):
            code,out,work,ledger=run(fail_at)
            require(code==(15<<16)|1 and out==b"\xa5"*len(expected),"allocation refusal output/status")
            require(work[:64]==b"HSPERR01"+Q(15,1,NONE,ordinal,NONE,0,0),"allocation diagnostic differs")
            r=ledger["resources"]
            require(r["allocation_attempts"]==fail_at and r["allocations"]==r["frees"]==fail_at-1 and r["live_owners"]==r["live_local_loans"]==0,"allocation-failure cleanup")
            directory=a.output/(label+"-fail-%02d"%fail_at);directory.mkdir()
            (directory/"output.bin").write_bytes(out);(directory/"workspace.bin").write_bytes(work)
            (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
            failures.append({"label":label,"fail_at":fail_at,"local_ordinal":ordinal,"code":code,"output":PIN(out),
                "workspace":PIN(work),"ledger":PIN((directory/"VM.json").read_bytes()),"resources":r,
                "native_fault_injection":False})
    inputs={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));value=PIN(read(path))
                require(name in deps["files"] and value==deps["files"][name]["identity"],"undeclared ledger module")
                inputs[name]=value
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift")
    result={"schema":"hepta.runtime.source-map-stage2-indexed.ownership.v1","status":"PASS","source":PIN(source),
        "vm_baseline_cases":len(baselines),"vm_allocation_failure_cases":len(failures),"baselines":baselines,
        "allocation_failure_rows":failures,"hepta_loaded_inputs":inputs,"native_allocation_fault_injection":False,
        "original_guards_changed":False,"observer":observer,
        "vm_limits":{"steps":10000000,"heap_bytes":128<<20,"call_depth":128},
        "zero_sized_owner_consumes_allocation_attempt":False,"public_route_registered":False,"production_qualified":False,
        "whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({"status":"PASS","vm_baselines":len(baselines),"vm_allocation_failure_cases":len(failures)}),flush=True)
if __name__=="__main__":main()
