#!/usr/bin/env python3
# Copyright 2026 TrillionniumFoundation; SPDX-License-Identifier: Apache-2.0
"""Check the owned application observer with unchanged official HIA witnesses."""
import argparse, hashlib, importlib.util, json, os, pathlib, subprocess, sys
P=pathlib.Path
PIN=lambda b:dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def need(ok,message):
    if not ok: raise AssertionError(message)
def main():
    need(sys.flags.isolated and sys.dont_write_bytecode and __debug__,"run -I -B")
    root=P(__file__).resolve().parent
    parser=argparse.ArgumentParser(description=__doc__)
    for name in ("hepta","compiler","output"):parser.add_argument("--"+name,type=P,required=True)
    args=parser.parse_args()
    hepta=args.hepta.resolve(strict=True)
    compiler=args.compiler.resolve(strict=True)
    need(not any(k.startswith("HEPTA_HIA_") and k.endswith("_MANIFEST") for k in os.environ),"explicit native selectors are outside this fixed reference gate")
    manifest=json.loads((root/"INPUTS.json").read_bytes())
    for name,pin in manifest["files"].items():
        need(PIN((root/name).read_bytes())==pin,"owned observer source differs: "+name)
    dep_path=root/"OFFICIAL_INPUTS.json"
    deps=json.loads(dep_path.read_bytes())
    need(PIN(dep_path.read_bytes())==manifest["official_inputs"],"fixed Hepta manifest differs")
    need(deps["commit"]=="09b54a915d22d268cb8912600b91783923da9c87" and len(deps["files"])==56,"original reference dependency scope differs")
    for name,row in deps["files"].items():
        need(PIN((hepta/name).read_bytes())==row["identity"],"fixed Hepta source differs: "+name)
    need(PIN(compiler.read_bytes())==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"),"development B3 differs")
    sys.path[:0]=[str(root/"reference"),str(hepta)]
    from tools.hia_selfhost_owned_elf_cases import cases, reference
    from tools.qualify_hia_selfhost import compile_stage,invoke,observe_native_tool
    selected={"move-nested-loan-and-drop","try-failure-9223372036854775808","new-2097169"}
    rows=[row for row in cases() if row["id"] in selected]
    need(len(rows)==3,"original witness set differs")
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    reports=[]
    for index,case in enumerate(rows):
        directory=out/("%02d"%index);directory.mkdir()
        core,vm=reference(case,include_program=True)
        (directory/"original-case.json").write_text(json.dumps(case,sort_keys=True,indent=2)+"\n")
        (directory/"original-vm.json").write_text(json.dumps(vm,sort_keys=True,indent=2)+"\n")
        (directory/"admitted-core.json").write_bytes(core.canonical_bytes)
        obj,build=compile_stage(directory,"owned",compiler,case["source"].encode(),output_extension=".o")
        so=directory/"owned.so"
        linked=observe_native_tool(directory,"link","ld",["-m","elf_x86_64","-shared","-z","defs","-z","noexecstack","-z","relro","-z","now","--build-id=none",obj,"-lc","-o",so])
        symbols=observe_native_tool(directory,"object-symbols","readelf",["-W","-h","-s","-r",obj])
        old,old_bytes=invoke(directory,"original-child",so,b"",image_format="linked-selfhost",capacity=8,workspace_size=0)
        need(old.get("status")=="returned" and old.get("core_u32")==case["expected_result"] and old.get("abi_status")==0,"original child witness differs")
        need(old_bytes==bytes.fromhex(case["expected_output_hex"]),"original child output differs")
        request={"format":"linked-x86-64-owned-application-v1","image":str(so),"image_sha256":PIN(so.read_bytes())["sha256"],
            "source":str(directory/"original-child.input.bin"),"source_sha256":PIN(b"")["sha256"],
            "capacity":8,"workspace_size":0,"output":str(directory/"application.output.bin"),"workspace":str(directory/"application.workspace.bin")}
        req=directory/"application.request.json";req.write_text(json.dumps(request,sort_keys=True,indent=2)+"\n")
        child=subprocess.run([sys.executable,"-I","-B",str(root/"owned_application_probe.py"),str(req)],capture_output=True,timeout=30)
        (directory/"application.stdout").write_bytes(child.stdout);(directory/"application.stderr").write_bytes(child.stderr)
        need(child.returncode==0,("owned observer",case["id"],child.stderr.decode(errors="replace")))
        observed=json.loads(child.stdout)
        need(observed["core_u32"]==case["expected_result"] and observed["abi_status"]==0 and observed["result_u64"]==case["expected_result"],"observer return differs")
        need((directory/"application.output.bin").read_bytes()==old_bytes and (directory/"application.workspace.bin").read_bytes()==b"","complete observer buffers differ")
        need(observed["readonly_source"] and observed["sealed_elf_bytes"] and observed["inaccessible_buffer_boundary_pages"],"application buffer protections differ")
        need(observed["elf"]["undefined_symbols"]==["calloc","free"] and observed["elf"]["needed"]==["libc.so.6"],"closed allocator binding differs")
        need(observed["runner_sha256"]==manifest["files"]["owned_application_probe.py"]["sha256"],"observer source drift")
        reports.append({"id":case["id"],"original_vm":PIN((directory/"original-vm.json").read_bytes()),"source":PIN(case["source"].encode()),
            "object":PIN(obj.read_bytes()),"linked":PIN(so.read_bytes()),"compilation":build,"link":linked,"original_child":old,
            "new_observer":observed,"whole_buffers_equal":True})
    for name,pin in manifest["files"].items():
        need(PIN((root/name).read_bytes())==pin,"terminal input drift")
    for name,row in deps["files"].items():
        need(PIN((hepta/name).read_bytes())==row["identity"],"terminal original reference drift: "+name)
    need(PIN(compiler.read_bytes())==dict(bytes=646696,sha256="6a36d0579215aa5be10caa52c1de632589e5a25003d7ac58dea6936b60d8c2d3"),"terminal compiler drift")
    loaded={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,"__file__",None)
        if filename:
            path=P(filename).resolve()
            if path.is_relative_to(hepta) and path.is_file():
                name=str(path.relative_to(hepta));identity=PIN(path.read_bytes())
                need(name in deps["files"] and identity==deps["files"][name]["identity"],"undeclared loaded reference: "+name)
                loaded[name]=identity
    result={"schema":"hepta.runtime.owned-application-observer.qualification.v1","status":"PASS",
        "official_hepta_commit":deps["commit"],"official_inputs":PIN(dep_path.read_bytes()),"loaded_official_inputs":loaded,
        "original_cases":3,"official_vm_cases":3,"original_child_calls":3,"application_observer_calls":3,
        "compiler_development_only":True,"compiler_limits_unchanged":True,"libc_allocator_dependency":True,
        "production_qualified":False,"public_route_registered":False,"whole_runtime_replaced":False,"old_stack_removal_qualified":False,
        "observer":manifest["files"]["owned_application_probe.py"],"rows":reports}
    (out/"RESULT.json").write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},sort_keys=True))
if __name__=="__main__":main()
