#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Observe raw WorkerRequest JSON through three fixed native HIA images."""
import argparse,hashlib,importlib.util,json,struct,subprocess,sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
Q=lambda *x:struct.pack("<"+"Q"*len(x),*x)
U=lambda b,n:struct.unpack_from("<Q",b,n)[0]
def need(ok,message):
    if not ok:raise AssertionError(message)
def main():
    need(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("hepta","output"):p.add_argument("--"+n,type=Path,required=True)
    p.add_argument("--smoke",action="store_true")
    a=p.parse_args();a.hepta=a.hepta.resolve(strict=True);a.output=a.output.resolve();a.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(path):
        path=path.resolve(strict=True);b=path.read_bytes();identity=PIN(b)
        need(path not in captured or captured[path]==identity,"input changed")
        captured[path]=identity;return b
    observer=PIN(read(Path(__file__).resolve()))
    depraw=read(here/"HEPTA_LEDGER_INPUTS.json")
    need(PIN(depraw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","official closure")
    deps=json.loads(depraw);need(len(deps["files"])==57 and deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87","official revision")
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True);need(path.is_relative_to(a.hepta) and PIN(read(path))==row["identity"],"official input "+name)
    spec_path=Path("/home/qq/hia-source-map-cf09-indexed/publication/verify_indexed_oracle.py")
    need(PIN(read(spec_path))["sha256"]=="4b3f17d20688c0c7bc5d4a139f3d55a40cfd407eb88857a53c46578879f4ea44","original verifier")
    spec=importlib.util.spec_from_file_location("original_contract",spec_path);contract=importlib.util.module_from_spec(spec);spec.loader.exec_module(contract)
    oracle,inputs,oracle_evidence=contract.verify(Path("/home/qq/hia-source-map-cf09-indexed/oracle-v2/build/BUILD.json"),
        Path("/home/qq/hia-source-map-cf09-oracle/publication"))
    captured.update({path:PIN(raw) for path,raw in inputs.items()});del inputs
    component_raw=read(here/"COMPONENTS.json");components=json.loads(component_raw)
    need([r["name"] for r in components]==["framer","stage1","stage2"],"three component order")
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    programs={}
    for row in components:
        source=read(Path(row["source_path"]));build=json.loads(read(Path(row["build_path"])))
        need(PIN(source)==row["source"] and build["status"]=="PASS" and build["source"]==row["source"]
            and build["image"]==row["image"] and PIN(read(Path(row["image_path"])))==row["image"],"fixed native source/image")
        need(PIN(read(Path(row["probe_path"])))["sha256"]==row["probe_sha256"],"fixed observer")
        program=assemble_program(source);programs[row["name"]]=(program,program.as_dict()["functions"][0],row)
    root=Path("/home/qq/hia-source-map-cf09-stage1-indexed");cases=[];reference_manifests=[]
    for suite,pin in (("qualification-chain-v2","e83e0d2f1b48df40c8893d698d2c7f12250b14eef55b3f94bfc8aeb125f18be7"),
                      ("qualification-additional-v1","c1ea348afaf90ec327111acfd588c34d46555d6766cb493208ac9d7de0416dde")):
        directory=root/suite;raw=read(directory/"RESULT.json");need(PIN(raw)["sha256"]==pin,"fixed prior native chain")
        prior=json.loads(raw);need(prior["status"]=="PASS","prior chain not passed")
        reference_manifests.append({"path":str(directory/"RESULT.json"),"identity":PIN(raw)})
        for index,row in enumerate(prior["rows"]):
            dirs=[d for d in directory.glob("%04d-*"%index) if d.is_dir()];need(len(dirs)==1,"unique retained case")
            if suite=="qualification-chain-v2":
                original_dir=Path("/home/qq/hia-source-map-cf09-report-indexed/fixtures-v1")/row["label"]
                group="indexed"
            elif row["group"]=="large":
                original_dir=Path("/home/qq/hia-source-map-cf09-large-hsix/fixture-v1");group="large"
            else:
                original_dir=Path("/home/qq/hia-source-map-cf09-stage1/reference-v1/fixtures")/row["group"]/row["label"];group="regular-"+row["group"]
            cases.append({"group":group,"label":row["label"],"prior":row,"directory":dirs[0],"original_dir":original_dir})
    need(len(cases)==70,"fixed 40+29+1 corpus")
    if a.smoke:cases=[x for x in cases if x["label"] in ("minimal","complex-mappings","query-257","names-escaped") and x["group"]!="large"]
    native_rows=[];result_rows=[]
    def observe(stage,data,wanted,workspace,directory,expected_code,attempt_vm):
        program,entry,component=programs[stage];directory.mkdir()
        capacity=len(wanted);(directory/"input.bin").write_bytes(data)
        request={"format":component["format"],"source":str(directory/"input.bin"),"source_sha256":PIN(data)["sha256"],
            "image":component["image_path"],"image_sha256":component["image"]["sha256"],"capacity":capacity,"workspace_size":workspace,
            "output":str(directory/"output.bin"),"workspace":str(directory/"workspace.bin")}
        (directory/"request.json").write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",component["probe_path"],str(directory/"request.json")],capture_output=True,timeout=45)
        (directory/"stdout.log").write_bytes(child.stdout);(directory/"stderr.log").write_bytes(child.stderr)
        need(child.returncode==0,(stage,"native observer",child.returncode,child.stderr.decode(errors="replace")))
        receipt=json.loads(child.stdout);out=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
        need(receipt["abi_status"]==0 and receipt["core_u32"]==receipt["result_u64"]==expected_code,"native status")
        need(out==wanted and len(work)==workspace,"complete native output or workspace extent")
        need(receipt["readonly_source"] and receipt["source_unchanged"] and receipt["inaccessible_buffer_boundary_pages"]
            and receipt["forbidden_compiler_modules_loaded"]==[] and not receipt["compiler_qualification_granted"]
            and not receipt["production_loader_admitted"],"native isolation")
        need(receipt["runner_sha256"]==component["probe_sha256"] and receipt["artifact_sha256"]==component["image"]["sha256"]
            and receipt["input_sha256"]==PIN(data)["sha256"] and receipt["output_sha256"]==PIN(out)["sha256"]
            and receipt["workspace_sha256"]==PIN(work)["sha256"],"native receipt identity")
        if stage=="framer":need(receipt["sealed_read_execute_image"],"flat image seal")
        else:need(receipt["sealed_elf_bytes"] and receipt["elf"]["undefined_symbols"]==["calloc","free"],"closed owned image")
        complete=False;ledger=None;budget=None
        if attempt_vm:
            roots=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*workspace))]
            machine=_Machine(program,10000000,128<<20,None,128)
            try:values=machine.invoke(entry,[_View(roots[0],False),_View(roots[1],True),_View(roots[2],True)])
            except HIAProgramBudgetExceeded as exc:
                need(exc.code=="steps" and machine.steps==10000001,"unexpected VM budget")
                budget={"code":exc.code,"message":str(exc)}
                ledger=machine.report("f0","budget_exceeded",error=exc,external_roots=tuple(roots))
                (directory/"partial-VM-output.bin").write_bytes(roots[1].data)
                (directory/"partial-VM-workspace.bin").write_bytes(roots[2].data)
            else:
                need(len(values)==1 and values[0]==expected_code and bytes(roots[1].data)==out and bytes(roots[2].data)==work,"complete native/VM bytes")
                ledger=machine.report("f0","returned",values=values,external_roots=tuple(roots))
                resources=ledger["resources"]
                need(not machine.owners and not machine.chains and resources["live_owners"]==resources["live_local_loans"]==0
                    and resources["allocations"]==resources["frees"],"VM ownership")
                complete=True
            need(bytes(roots[0].data)==data,"VM changed source")
            (directory/"VM.json").write_text(json.dumps(ledger,sort_keys=True,indent=2)+"\n")
        row={"stage":stage,"directory":directory.relative_to(a.output).as_posix(),"input":PIN(data),"output":PIN(out),"workspace":PIN(work),
            "code":expected_code,"receipt":PIN(child.stdout),"native_elapsed_ns":receipt["native_elapsed_ns"],
            "vm_attempted":attempt_vm,"complete_native_vm":complete,"vm_budget_exclusion":budget,
            "vm_ledger":None if ledger is None else PIN((directory/"VM.json").read_bytes()),
            "vm_steps":None if ledger is None else ledger["steps"]}
        native_rows.append(row)
        return out,work,row
    current=None
    try:
        for index,case in enumerate(cases):
            label=case["group"]+"-"+case["label"];current=label;directory=a.output/("%04d-"%index+label);directory.mkdir()
            old=case["prior"];old_dir=case["directory"];original_dir=case["original_dir"]
            hsrq=read(old_dir/"stage1/input.bin");prior_output=read(old_dir/"stage1/output.bin")
            need(PIN(hsrq)==old["input"] and PIN(prior_output)==old["stage1_output"],"retained actual native input/output")
            extent=U(prior_output,16);expected_hsix=prior_output[:extent]
            need(PIN(expected_hsix)==old["packet"] and expected_hsix[:8]==b"HSIX0001","retained actual HSIX")
            rust_input=read(original_dir/"original-request.jsonl");retained=read(original_dir/"original.stdout")
            need(PIN(retained)==old["original_stdout"],"retained Rust envelope")
            body=json.loads(rust_input);need(body["op"]=="report" and isinstance(body["request"],dict),"original fixture shape")
            wire=json.dumps(body["request"],ensure_ascii=False,separators=(",",":"),allow_nan=False).encode()
            (directory/"worker-request.json").write_bytes(wire);(directory/"oracle.stdin").write_bytes(rust_input)
            rust=subprocess.run([str(oracle)],input=rust_input,capture_output=True,timeout=120)
            (directory/"oracle.stdout").write_bytes(rust.stdout);(directory/"oracle.stderr").write_bytes(rust.stderr)
            need(rust.returncode==0 and not rust.stderr and rust.stdout==retained,"fresh original Rust response differs")
            response=json.loads(rust.stdout);report=b"";code=old["original_report_code"]
            if response["ok"]:
                envelope=rust.stdout.rstrip(b"\r\n");prefix=b'{"ok":true,"report":'
                need(code==0 and envelope.startswith(prefix) and envelope.endswith(b"}"),"original success envelope")
                report=envelope[len(prefix):-1];need(json.loads(report)==response["report"],"unaltered original report slice")
                (directory/"original-report.json").write_bytes(report)
            else:
                errors={16:"source-map offset exceeds selected collection",17:"source-map query has more than 256 coincident mappings",
                    18:"source-map response exceeds 1 MiB; reduce the selected page"}
                need(code in errors and response["error"]==errors[code],"original report refusal class")
            output0,_,row0=observe("framer",wire,hsrq+b"\xa5"*31,512+len(wire)+32,directory/"framer",0,len(wire)<=65536)
            need(output0[:8]==b"HSRQ0001","actual HSRQ header")
            input1=output0[:128+U(output0,24)+U(output0,64)]
            need(input1==hsrq,"actual framer bytes differ from retained native HSRQ")
            output1,_,row1=observe("stage1",input1,expected_hsix+b"\xa5"*31,264,directory/"stage1",0,len(input1)<=65536)
            need(output1[:8]==b"HSIX0001","actual HSIX header")
            input2=output1[:U(output1,16)];need(input2==expected_hsix,"actual full native HSIX differs")
            expected=b"HSRJ0001"+Q(1,len(report),0)+report+b"\xa5"*min(31,1048576-len(report)) if code==0 else b"\xa5"*4096
            result=0 if code==0 else (9<<16)|code
            output2,work2,row2=observe("stage2",input2,expected,256,directory/"stage2",result,len(input2)<=131072 and len(report)<=65536)
            if code==0:
                need(output2[:8]==b"HSRJ0001" and output2[32:32+U(output2,16)]==report,"actual native serialized JSON")
            else:
                need(work2[:8]==b"HSPERR01" and U(work2,8)==9 and U(work2,16)==code,"native report refusal phase")
            result_rows.append({"id":directory.name,"group":case["group"],"label":case["label"],
                "raw_request":PIN(wire),"actual_hsrq":PIN(input1),"actual_hsix":PIN(input2),"report_code":code,
                "original_request":PIN(rust_input),"original_response":PIN(rust.stdout),"original_report":PIN(report),
                "complete_native_serialized_success":code==0,"structured_report_refusal_matches":code!=0,
                "full_rust_error_prose_encoded_by_hia":False,"all_stage_vm_complete":all(r["complete_native_vm"] for r in (row0,row1,row2)),
                "actual_native_bytes_only_between_stages":True,"hsix_over_16mib":len(input2)>16<<20})
            if (index+1)%10==0:print(json.dumps({"completed_cases":index+1,"native_calls":len(native_rows)}),flush=True)
    except BaseException as exc:
        (a.output/"FAILURE.json").write_text(json.dumps({"status":"FAIL","case":current,"error":repr(exc),"completed_cases":result_rows,
            "native_observations":native_rows},sort_keys=True,indent=2)+"\n")
        raise
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));identity=PIN(read(path))
                need(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared official input")
                loaded[name]=identity
    for path,pin in captured.items():need(PIN(path.read_bytes())==pin,"terminal input drift")
    by_stage={}
    for stage in ("framer","stage1","stage2"):
        rows=[r for r in native_rows if r["stage"]==stage]
        by_stage[stage]={"native_calls":len(rows),"vm_attempted":sum(r["vm_attempted"] for r in rows),
            "complete_native_vm":sum(r["complete_native_vm"] for r in rows),
            "original_ledger_checks":sum(r["vm_ledger"] is not None for r in rows),
            "native_only":sum(not r["vm_attempted"] for r in rows),
            "budget_exclusions":[{"case":r["directory"].split("/")[0],"error":r["vm_budget_exclusion"]} for r in rows if r["vm_budget_exclusion"]]}
    need(len(native_rows)==3*len(result_rows),"three actual native calls per request")
    result={"schema":"hepta.runtime.source-map-three-native-images.qualification.v1","status":"PASS","smoke_subset":a.smoke,
        "observer":observer,"components":components,"component_manifest":PIN(component_raw),"reference_manifests":reference_manifests,
        "case_count":len(result_rows),"native_calls":len(native_rows),"actual_original_rust_calls":len(result_rows),
        "native_successful_serialized_reports":sum(r["report_code"]==0 for r in result_rows),
        "native_structured_report_refusals":sum(r["report_code"]!=0 for r in result_rows),
        "complete_native_vm_calls":sum(r["complete_native_vm"] for r in native_rows),
        "original_vm_ledger_checks":sum(r["vm_ledger"] is not None for r in native_rows),
        "all_three_vm_complete_cases":sum(r["all_stage_vm_complete"] for r in result_rows),"stages":by_stage,
        "large_hsix_cases":sum(r["hsix_over_16mib"] for r in result_rows),
        "cases":result_rows,"native_observations":native_rows,"oracle":oracle_evidence,
        "official_manifest":PIN(depraw),"loaded_official_inputs":loaded,"vm_limits_per_image":{"steps":10000000,"heap_bytes":134217728,"call_depth":128},
        "source_image_or_guards_changed":False,"host_semantic_rows_hashes_content_indexes_or_success_report":False,
        "host_fixture_json_encoding_and_opaque_transport_only":True,"original_error_prose_encoded_by_hia":False,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","case_count","native_calls","actual_original_rust_calls","complete_native_vm_calls",
        "original_vm_ledger_checks","all_three_vm_complete_cases","native_successful_serialized_reports","native_structured_report_refusals","large_hsix_cases","stages")}),flush=True)
if __name__=="__main__":main()
