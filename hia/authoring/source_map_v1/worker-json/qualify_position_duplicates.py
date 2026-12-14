#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Compare raw WorkerRequest bytes against the actual unchanged Rust serde type."""
import argparse, hashlib, importlib.util, json, struct, subprocess, sys
from pathlib import Path
PIN=lambda b:{"bytes":len(b),"sha256":hashlib.sha256(b).hexdigest()}
SOURCE={"bytes":155804,"sha256":"4c6083f22052288ad6d70a18ddbf1017d439a0bf73acbe89b60333a5b96764f2"}
IMAGE={"bytes":178648,"sha256":"1e45ed9e57929caa547e01d95cd1d463b8c0005516753fdf59f820877543e923"}
PROBE="f4406592d27205199cf59e42736f30d94ce40bca2e7320080619384510c705ab"
VECTORS="023025e628e40789cee2f362d6105a1052c2aa9fd3d2fd48a6eeda151d18c74d"
ORACLE_PROVENANCE="4d1dfd8342e26ccb8528ce757d5282f9ca51a7c88e4149225ddaf8828498cd17"
def require(ok,message):
    if not ok:raise AssertionError(message)
def main():
    require(__debug__ and sys.flags.isolated and sys.dont_write_bytecode,"run -I -B")
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","source","build","oracle","output"):p.add_argument("--"+name,type=Path,required=True)
    p.add_argument("--small-only",action="store_true")
    a=p.parse_args()
    for name in ("hepta","source","build","oracle"):setattr(a,name,getattr(a,name).resolve(strict=True))
    a.output=a.output.absolute();a.output.mkdir(parents=True,exist_ok=False)
    here=Path(__file__).resolve().parent;captured={}
    def read(path):
        path=path.resolve(strict=True);raw=path.read_bytes();identity=PIN(raw)
        require(path not in captured or captured[path]==identity,"input changed: "+str(path))
        captured[path]=identity;return raw
    def write(path,data):
        path.write_bytes(data);return PIN(data)
    script=read(Path(__file__));depraw=read(here/"HEPTA_LEDGER_INPUTS.json")
    require(PIN(depraw)["sha256"]=="e504e8d14ad8cdef67ebd6033dcabcd5cb245ddcf91008bd5213f9c7ca34c49d","ledger dependency manifest")
    deps=json.loads(depraw)
    require(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==57,"official closure")
    for name,row in deps["files"].items():
        path=(a.hepta/name).resolve(strict=True)
        require(path.is_relative_to(a.hepta) and PIN(read(path))==row["identity"],"official source "+name)
    source=read(a.source);require(PIN(source)==SOURCE,"source identity")
    buildraw=read(a.build);build=json.loads(buildraw);image=Path(build["image_path"])
    require(build["status"]=="PASS" and build["source"]==SOURCE and build["image"]==IMAGE,"native build")
    require(PIN(read(image))==IMAGE,"image identity")
    probe=here/"application_probe.py"
    require(PIN(read(probe))["sha256"]==PROBE,"application observer")
    require(PIN(read(here/"position_duplicate_vectors.py"))["sha256"]==VECTORS,"qualification vectors")
    provenance_raw=read(here/"ORACLE_PROVENANCE.json")
    require(PIN(provenance_raw)["sha256"]==ORACLE_PROVENANCE,"fixed original Rust provenance")
    provenance=json.loads(provenance_raw);oracle_result=read(a.oracle/"RESULT.json")
    oracle=json.loads(oracle_result);obraw=read(a.oracle/"build/BUILD.json");ob=json.loads(obraw)
    require(oracle["status"]=="PASS" and oracle["base_manifest"]==provenance["base_manifest"]
        and ob["runtime_source_commit"]==provenance["runtime_commit"]
        and ob["source_files"]==provenance["source_files"] and ob["package_inputs"]==provenance["recipe_inputs"]
        and ob["test_names"]==provenance["test_names"],"original source/adapter/test identities")
    require(oracle["binary_path"]==ob["binary_path"]==str(a.oracle/"build/frozen/hia-source-map-oracle"),"isolated compiled oracle path")
    require(ob["dependency_lock"]["resolved_lock"]==provenance["recipe_inputs"]["oracle.Cargo.lock"]
        and ob["dependency_lock"]["original_lock"]==provenance["source_files"]["Cargo.lock"],"frozen source and resolved lock")
    require(PIN(obraw)==oracle["build"] and ob["status"]=="PASS" and ob["original_tests_passed"]==23
            and ob["dependency_lock"]["resolved_dependencies"]==110
            and ob["dependency_lock"]["every_dependency_exact_original_name_version_source_checksum"],"original oracle tests/dependencies")
    require(ob["runtime_source_commit"]=="8da8ca25a59c186c155d9456ae17bd3836e53dd5"
            and ob["original_tests_unchanged"] and ob["original_parent_prefix"] and ob["original_parser_prefix"],"original code ownership")
    for name,pin in ob["package_inputs"].items():
        require(PIN(read(a.oracle/"recipe"/name))==pin,"oracle recipe "+name)
    for name,pin in ob["source_files"].items():
        original=read(a.oracle/"build/original"/name)
        require(PIN(original)==pin,"original Rust source "+name)
        if name.endswith(".rs"):
            compiled=read(a.oracle/"build/project"/name)
            suffix=b""
            if name=="src/mcp/rea_source_map.rs":suffix=read(a.oracle/"recipe/adapter/parent-visibility.rs.append")
            if name=="src/mcp/rea_source_map_parser.rs":suffix=read(a.oracle/"recipe/adapter/parser-visibility.rs.append")
            require(compiled==original+suffix,"compiled original Rust prefix "+name)
    for destination,adapter in (("src/main.rs","adapter/main.rs"),("src/mcp/mod.rs","adapter/mcp-mod.rs"),("Cargo.toml","adapter/Cargo.toml")):
        require(read(a.oracle/"build/project"/destination)==read(a.oracle/"recipe"/adapter),"compiled exact test adapter "+destination)
    binary=Path(oracle["binary_path"]);require(PIN(read(binary))==oracle["binary"]==ob["binary"],"actual Rust binary")
    require(PIN(read(a.oracle/"build/project/Cargo.lock"))==ob["dependency_lock"]["resolved_lock"],"compiled locked dependencies")
    testout=read(a.oracle/"build/receipts/test-original-source-map.stdout")
    require(b"23 passed; 0 failed" in testout,"actual original test stdout")
    spec=importlib.util.spec_from_file_location("position_duplicate_vectors",here/"position_duplicate_vectors.py")
    vectors=importlib.util.module_from_spec(spec);spec.loader.exec_module(vectors)
    sys.path.insert(0,str(a.hepta))
    from hepta.hia_agent_assembly import assemble_program
    from hepta.hia_program_runtime import _Machine,_Owner,_View,HIAProgramBudgetExceeded
    program=assemble_program(source);entry=program.as_dict()["functions"][0];rows=[]
    def expected_frame(reference):
        r=reference["request"];text=r["text"].encode();expected=r.get("expected_analysis_sha256")
        digest=b"" if expected is None else expected.encode();pos=r.get("generated_position")
        words=[int.from_bytes(b"HSRQ0001","little"),1,1,len(text),
               ("summary","sources","names","mappings").index(r["collection"]),r["offset"],r["limit"],
               int(expected is not None),len(digest),int(pos is not None),
               0 if pos is None else pos["line"],0 if pos is None else pos["column"],0,0,0,0]
        return struct.pack("<16Q",*words)+digest+text
    current_case=None
    try:
        for index,(label,data) in enumerate(vectors.vectors(not a.small_only)):
            current_case=label;directory=a.output/("%04d"%index);directory.mkdir()
            write(directory/"input.bin",data)
            try:request={"op":"worker_request","wire":data.decode("utf-8")}
            except UnicodeDecodeError:request={"op":"worker_request","bytes":list(data)}
            raw=(json.dumps(request,ensure_ascii=False,separators=(",",":"))+"\n").encode()
            write(directory/"oracle.stdin",raw)
            original=subprocess.run([str(binary)],input=raw,capture_output=True,timeout=120)
            write(directory/"oracle.stdout",original.stdout);write(directory/"oracle.stderr",original.stderr)
            require(original.returncode==0 and not original.stderr and len(original.stdout.splitlines())==1,label+": original Rust process")
            reference=json.loads(original.stdout)
            require("ok" in reference and "adapter_error" not in reference,label+": raw serde response")
            expected=expected_frame(reference) if reference["ok"] else None
            capacity=max(128,len(expected or b""))+37
            work_size=min((64<<20)+512,len(data)+512+32)
            native_request={"format":"flat-x86-64-worker-json-v1","source":str(directory/"input.bin"),
                "source_sha256":PIN(data)["sha256"],"image":str(image),"image_sha256":IMAGE["sha256"],
                "capacity":capacity,"workspace_size":work_size,"output":str(directory/"output.bin"),
                "workspace":str(directory/"workspace.bin")}
            write(directory/"request.json",(json.dumps(native_request,sort_keys=True)+"\n").encode())
            child=subprocess.run([sys.executable,"-I","-B",str(probe),str(directory/"request.json")],capture_output=True,timeout=40)
            write(directory/"native.stdout",child.stdout);write(directory/"native.stderr",child.stderr)
            require(child.returncode==0 and not child.stderr,label+": native observer "+child.stderr.decode(errors="replace"))
            receipt=json.loads(child.stdout);output=(directory/"output.bin").read_bytes();work=(directory/"workspace.bin").read_bytes()
            code=receipt["core_u32"]
            require(len(output)==capacity and len(work)==work_size,label+": complete native buffer sizes")
            require(receipt["abi_status"]==0 and receipt["result_u64"]==code,label+": ABI")
            require(receipt["source_unchanged"] and receipt["readonly_source"] and receipt["sealed_read_execute_image"]
                and receipt["inaccessible_buffer_boundary_pages"] and receipt["forbidden_compiler_modules_loaded"]==[],label+": native isolation")
            require(receipt["runner_sha256"]==PROBE and receipt["artifact_sha256"]==IMAGE["sha256"]
                and receipt["input_sha256"]==PIN(data)["sha256"] and receipt["output_sha256"]==PIN(output)["sha256"]
                and receipt["workspace_sha256"]==PIN(work)["sha256"],label+": native identities")
            vm_complete=False;ledger_id=None;budget=None
            if len(data)<=65536:
                owners=[_Owner(-1,bytearray(data)),_Owner(-2,bytearray(b"\xa5"*capacity)),_Owner(-3,bytearray(b"\x5a"*work_size))]
                machine=_Machine(program,10000000,128<<20,None,128)
                try:values=machine.invoke(entry,[_View(owners[0],False),_View(owners[1],True),_View(owners[2],True)])
                except HIAProgramBudgetExceeded as exc:
                    require(exc.code=="steps" and machine.steps==10000001,label+": unexpected VM budget")
                    budget={"code":exc.code,"message":str(exc)}
                    ledger=machine.report("f0","budget_exceeded",error=exc,external_roots=tuple(owners))
                    write(directory/"partial-output.bin",owners[1].data);write(directory/"partial-workspace.bin",owners[2].data)
                else:
                    require(len(values)==1 and values[0]==code and bytes(owners[1].data)==output and bytes(owners[2].data)==work,label+": complete VM buffers")
                    ledger=machine.report("f0","returned",values=values,external_roots=tuple(owners))
                    require(not machine.owners and not machine.chains and ledger["resources"]["live_owners"]==0
                        and ledger["resources"]["live_local_loans"]==0,label+": VM resources")
                    vm_complete=True
                require(bytes(owners[0].data)==data,label+": VM readonly source")
                ledger_id=write(directory/"VM.json",(json.dumps(ledger,sort_keys=True,indent=2)+"\n").encode())
            require((code==0)==reference["ok"],label+": native/original serde acceptance differs")
            if expected is None:
                require(output==b"\xa5"*capacity,label+": refusal changed output")
            else:
                require(output==expected+b"\xa5"*(capacity-len(expected)),label+": complete typed frame differs")
            require(work[len(data)+512:]==b"\x5a"*max(0,work_size-len(data)-512),label+": workspace tail")
            rows.append({"id":"%04d"%index,"label":label,"input":PIN(data),"output":PIN(output),"workspace":PIN(work),
                "code":code,"original_rust_ok":reference["ok"],"original_rust_request":PIN(raw),"original_rust_response":PIN(original.stdout),
                "native_receipt":PIN(child.stdout),"native_elapsed_ns":receipt["native_elapsed_ns"],
                "complete_native_vm":vm_complete,"vm_ledger":ledger_id,"budget_exclusion":budget,"vm_attempted":len(data)<=65536})
            if len(rows)%25==0:print(json.dumps({"completed_cases":len(rows)}),flush=True)
    except BaseException as exc:
        (a.output/"FAILURE.json").write_text(json.dumps({"status":"FAIL","case":current_case,"error":repr(exc),"completed_rows":rows},sort_keys=True,indent=2)+"\n")
        raise
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(a.hepta) and path.is_file():
                name=str(path.relative_to(a.hepta));identity=PIN(read(path))
                require(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared official input")
                loaded[name]=identity
    for path,pin in captured.items():require(PIN(path.read_bytes())==pin,"terminal input drift: "+str(path))
    result={"schema":"hepta.runtime.source-map-worker-json.qualification.v1","status":"PASS","source":SOURCE,"image":IMAGE,
        "qualifier":PIN(script),"vectors":captured[here/"position_duplicate_vectors.py"],"observer":captured[probe],
        "native_calls":len(rows),"original_rust_calls":len(rows),"complete_native_vm":sum(r["complete_native_vm"] for r in rows),
        "original_vm_ledger_checks":sum(r["vm_ledger"] is not None for r in rows),
        "budget_exclusions":[r["label"] for r in rows if r["budget_exclusion"]],"native_only":sum(not r["vm_attempted"] for r in rows),
        "rows":rows,"oracle_provenance":PIN(provenance_raw),"oracle_build_result":PIN(oracle_result),"oracle_build":PIN(obraw),"oracle_binary":oracle["binary"],"original_tests_passed":23,
        "original_locked_dependencies":110,"official_ledger_manifest":PIN(depraw),"official_loaded_inputs":loaded,
        "vm_limits":{"steps":10000000,"heap_bytes":128<<20,"call_depth":128},"terminal_inputs_rechecked":True,
        "full_serde_diagnostic_prose":False,"serde_diagnostic_positions_qualified":False,
        "typed_request_framing_only":True,"source_map_semantics_owned_by_request_component":True,
        "public_route_registered":False,"production_qualified":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False}
    (a.output/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:result[k] for k in ("status","native_calls","original_rust_calls","complete_native_vm","original_vm_ledger_checks","native_only","budget_exclusions")}),flush=True)
if __name__=="__main__":main()
