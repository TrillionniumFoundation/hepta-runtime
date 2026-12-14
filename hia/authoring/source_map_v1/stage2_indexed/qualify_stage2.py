#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe HSIX to JSON owned HIA execution against retained original Rust bytes.
HSIX framing here copies the exact native HSRO and SMIX payloads from qualified
stage-2 fixtures. This is component qualification, not an executed first-stage
request-to-HSIX pipeline. No host builds query/content/hash/report semantics.
"""
import argparse,hashlib,importlib.util,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
U=lambda b,a:struct.unpack_from("<Q",b,a)[0]
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B without optimization")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","build","fixtures","output"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--smoke",action="store_true");p.add_argument("--private-controls",action="store_true")
    a=p.parse_args();here=Path(__file__).resolve().parent
    for name in ("hepta","source","build","fixtures"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes()
        require(path not in captured or captured[path]==raw,"input drift")
        captured[path]=raw;return raw
    read(Path(__file__).resolve())
    deps_raw=read(here/"HEPTA_LEDGER_INPUTS.json")
    require(PIN(deps_raw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","Hepta manifest differs")
    deps=json.loads(deps_raw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"Hepta scope differs")
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path))==row["identity"],"official input differs")
    source=read(a.source);build=json.loads(read(a.build))
    require(build["status"]=="PASS" and build["source"]==PIN(source) and
        build["object_inventory"]["undefined_symbols"]==["calloc","free"],"closed build differs")
    image=Path(build["image_path"]).resolve(strict=True)
    require(PIN(read(image))==build["image"],"image differs")
    probe=here/"owned_application_probe.py";probe_pin=PIN(read(probe))
    fixture_raw=read(a.fixtures/"RESULT.json");fixture=json.loads(fixture_raw)
    require(PIN(fixture_raw)["sha256"]=="85d857149e6cd409f397b1890e2def0300aee2e8a3f188ed6db216aaf3bfd99b"
        and fixture["status"]=="PASS" and fixture["kind"]==1,"fixed native fixture set differs")
    selected={"minimal","root-regular-named","complex-mappings","complex-sources","complex-names",
        "max-generated-line-column","depth-eight","query-257","offset-before-query-257"}
    cases=[]
    for row in fixture["fixtures"]:
        label=row["label"]
        if a.smoke and label not in selected:continue
        directory=a.fixtures/label
        old=read(directory/"report-input.bin");require(PIN(old)==row["input"],"native fixture packet differs")
        require(old[:8]==b"HSRP0001" and U(old,24)==1 and U(old,72)==192,"native carrier shape differs")
        hsro=old[U(old,64):U(old,64)+192];smix=old[U(old,80):U(old,80)+U(old,88)]
        data=b"HSIX0001"+Q(1,448+len(smix),1,U(old,32),U(old,40),U(old,48),0,256,192,448,len(smix),*([0]*20))+hsro+smix
        reference=b"";code=row["report_error_code"]
        original=read(directory/"original.stdout")
        require(PIN(original)==row["original_stdout"],"original Rust envelope differs")
        if code==0:
            reference=read(directory/"original-report.json")
            require(PIN(reference)==row["original_report"] and
                original.rstrip(b"\r\n")==b'{"ok":true,"report":'+reference+b"}","original report bytes differ")
        else:
            require(code in (16,17,18) and not json.loads(original)["ok"] and json.loads(original)["error"]=={16:"source-map offset exceeds selected collection",17:"source-map query has more than 256 coincident mappings",18:"source-map response exceeds 1 MiB; reduce the selected page"}[code],"original refusal differs")
            code=(9<<16)|code
        cases.append({"label":label,"input":data,"reference":reference,"code":code,
            "capacity":min(1048608,len(reference)+63) if code==0 else 4096,
            "workspace":256,"vm":len(data)<=131072 and len(reference)<=65536,
            "original_reference":True,"source_packet":row["input"]})
    if a.private_controls:
        path=here/"private_stage2_controls.py";read(path)
        spec=importlib.util.spec_from_file_location("private_stage2_controls",path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        cases.extend(module.controls(cases))
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0]
    vm_inputs={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));value=PIN(read(path))
                require(name in deps["files"] and value==deps["files"][name]["identity"],"undeclared VM input")
                vm_inputs[name]=value
    results=[]
    for i,case in enumerate(cases):
        data,capacity,workspace=case["input"],case["capacity"],case["workspace"]
        initial=bytes([0xa5])*capacity;work_initial=bytes([0x5a])*workspace
        expected=initial
        if case["code"]==0:
            encoded=b"HSRJ0001"+Q(1,len(case["reference"]),0)+case["reference"]
            require(len(encoded)<=capacity,"expected output exceeds capacity")
            expected=encoded+initial[len(encoded):]
        owners=None;vm_observation=None;vm_budget=None
        if case["vm"]:
            owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(initial)),_Owner(-3,bytearray(work_initial))]
            vm=_Machine(program,10000000,128<<20,None,128)
            try:
                code=vm.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])[0]
            except HIAProgramBudgetExceeded as exc:
                require(exc.code=="steps" and vm.steps==10000001,("unexpected VM budget",case["label"]))
                vm_budget={"code":exc.code,"message":str(exc)}
                vm_observation=vm.report("f0","budget_exceeded",error=exc,external_roots=tuple(owners))
            else:
                require(code==case["code"],("VM status",case["label"],code,case["code"]))
                require(bytes(owners[0].data)==data and bytes(owners[1].data)==expected,("VM bytes",case["label"]))
                require(not vm.owners and not vm.chains and vm.loans_started==vm.loans_ended,("owned state escaped",case["label"]))
                vm_observation=vm.report("f0","returned",values=[code],external_roots=tuple(owners))
                resources=vm_observation["resources"]
                require(resources["live_owners"]==0 and resources["live_local_loans"]==0 and
                    resources["allocations"]==resources["frees"],("original VM ownership ledger",case["label"]))
            require(bytes(owners[0].data)==data,"VM source changed")
        directory=a.output/("%04d"%i);directory.mkdir()
        (directory/"input.bin").write_bytes(data)
        if vm_observation is not None:(directory/"VM.json").write_text(json.dumps(vm_observation,sort_keys=True,indent=2)+"\n")
        if vm_budget is not None:
            (directory/"partial-VM-output.bin").write_bytes(owners[1].data)
            (directory/"partial-VM-workspace.bin").write_bytes(owners[2].data)
        request={"format":"linked-x86-64-owned-application-v1","source":str(directory/"input.bin"),
            "source_sha256":PIN(data)["sha256"],"image":str(image),"image_sha256":build["image"]["sha256"],
            "capacity":capacity,"workspace_size":workspace,"output":str(directory/"output.bin"),
            "workspace":str(directory/"workspace.bin")}
        (directory/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(probe),str(directory/"request.json")],capture_output=True,timeout=30)
        (directory/"stdout.log").write_bytes(child.stdout);(directory/"stderr.log").write_bytes(child.stderr)
        require(child.returncode==0,("owned observer",case["label"],child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout);out=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
        require(receipt["result_u64"]==case["code"] and receipt["core_u32"]==case["code"],("native status",case["label"],receipt["result_u64"],case["code"]))
        require(out==expected,("native report bytes/error atomicity",case["label"],out[:80]))
        if owners is not None and vm_budget is None:require(work==bytes(owners[2].data),("complete native/VM workspace",case["label"]))
        require(receipt["readonly_source"] and receipt["source_unchanged"] and receipt["sealed_elf_bytes"]
            and receipt["inaccessible_buffer_boundary_pages"] and not receipt["compiler_qualification_granted"]
            and not receipt["production_loader_admitted"] and receipt["elf"]["undefined_symbols"]==["calloc","free"],"closed observation scope differs")
        require(receipt["runner_sha256"]==probe_pin["sha256"] and receipt["output_sha256"]==PIN(out)["sha256"]
            and receipt["workspace_sha256"]==PIN(work)["sha256"] and receipt["artifact_sha256"]==build["image"]["sha256"],"native receipt identity differs")
        if case["code"]!=0 and workspace>=256:
            require(work[:8]==b"HSPERR01" and U(work,8)==case["code"]>>16 and U(work,16)==case["code"]&65535,"structured phase error differs")
        results.append({"label":case["label"],"input":PIN(data),"code":case["code"],"output":PIN(out),"workspace":PIN(work),
            "original_reference":case["original_reference"],"independent_vm":case["vm"] and vm_budget is None,
            "vm_requested":case["vm"],"vm_budget_exclusion":vm_budget,"vm_steps":None if vm_observation is None else vm_observation["steps"],
            "vm_ledger":None if vm_observation is None else PIN((directory/"VM.json").read_bytes()),"vm_ownership":None if vm_observation is None else vm_observation["resources"],
            "native_receipt":PIN(child.stdout),"native_elapsed_ns":receipt["native_elapsed_ns"],
            "complete_buffers_compared":case["vm"] and vm_budget is None,"complete_native_output_compared":True,"native_workspace_retained":True,"error_output_unchanged":case["code"]!=0})
        if (i+1)%10==0:print(json.dumps({"completed":i+1}),flush=True)
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));value=PIN(read(path))
                require(name in deps["files"] and value==deps["files"][name]["identity"],"undeclared VM ledger input")
                vm_inputs[name]=value
    for path,raw in captured.items():require(path.read_bytes()==raw,"terminal input drift")
    result={"schema":"hepta.runtime.source-map-stage2-indexed.qualification.v2","status":"PASS",
        "source":PIN(source),"image":build["image"],"observer":probe_pin,"fixture_manifest":PIN(fixture_raw),
        "native_calls":len(results),"native_vm_complete_buffers":sum(r["independent_vm"] for r in results),
        "vm_candidate_cases":sum(r["vm_requested"] for r in results),
        "vm_budget_exclusions":[{"label":r["label"],"error":r["vm_budget_exclusion"]} for r in results if r["vm_budget_exclusion"]],
        "original_reference_cases":sum(r["original_reference"] for r in results),
        "private_controls":sum(not r["original_reference"] for r in results),"rows":results,
        "vm_inputs":vm_inputs,"vm_limits":{"steps":10000000,"memory_bytes":128<<20,"call_depth":128},
        "original_rust_reexecuted":False,"first_owned_stage_executed":False,
        "retained_native_request_and_smix_payloads":True,"all_query_content_identity_report_logic_hia":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,
        "old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","source","image","native_calls","native_vm_complete_buffers","original_reference_cases","private_controls")}),flush=True)
if __name__=="__main__":main()
